#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
恶意程序网络行为监控（Python 版，TCP + UDP + ICMP）

与 C 版（network_monitor_win.c / network_monitor_linux.c）行为对齐：
  - 全局模式（无 -t/-d）：统一表格，TCP + UDP 同一套列
  - 目标模式（-t/-d）：命中即打印 + 飞书推送，TCP/UDP 都覆盖
  - 飞书限流：同一远端 IP 每 -n 秒最多推一次，窗口内只计数，
    下一次推送把「本窗口累计命中 N 次」一起带出

UDP 对端地址获取：
  - Windows / macOS：UDP 端点表没有对端，需 scapy 抓包（Npcap / BPF 权限）
  - Linux：已 connect 的 UDP 可从 psutil 直接拿到 raddr；未 connect 的仍需抓包

依赖（见 requirements.txt）：
  pip install psutil            # 必需
  pip install scapy            # 可选：UDP 真实对端
  抓包需 root / 管理员权限（Windows 需 Npcap）
"""

import argparse
import json
import os
import socket
import sys
import threading
import time
import urllib.request

try:
    import psutil
except ImportError:
    sys.stderr.write("缺少依赖 psutil：pip install psutil\n")
    sys.exit(1)


# --------------------------------------------------------------------------
# 终端 / 通用工具
# --------------------------------------------------------------------------
CLEAR = "\033[2J\033[H"


def enable_utf8_console():
    """Windows 控制台切 UTF-8，避免中文乱码。"""
    if os.name == "nt":
        os.system("")  # 开启 VT 序列支持
        for stream in (sys.stdout, sys.stderr):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


def now_str():
    return time.strftime("%Y-%m-%d %H:%M:%S")


# --------------------------------------------------------------------------
# 进程信息（带缓存，避免高频调用）
# --------------------------------------------------------------------------
class ProcCache:
    def __init__(self, ttl=30.0):
        self.ttl = ttl
        self._cache = {}          # pid -> (ts, name, path)
        self._lock = threading.Lock()

    def get(self, pid):
        if not pid:
            return "未知进程", "无法获取路径"
        now = time.time()
        with self._lock:
            hit = self._cache.get(pid)
            if hit and now - hit[0] < self.ttl:
                return hit[1], hit[2]
        name, path = "未知进程", "无法获取路径"
        try:
            p = psutil.Process(pid)
            try:
                name = p.name()
            except Exception:
                pass
            try:
                path = p.exe()
            except Exception:
                try:
                    cl = p.cmdline()
                    if cl:
                        path = " ".join(cl)
                except Exception:
                    pass
        except Exception:
            pass
        with self._lock:
            self._cache[pid] = (now, name, path)
        return name, path


# --------------------------------------------------------------------------
# 本机地址表（用于判定报文方向）
# --------------------------------------------------------------------------
class LocalIPs:
    def __init__(self):
        self._ips = set()
        self._ts = 0.0
        self._lock = threading.Lock()
        self.refresh()

    def refresh(self):
        ips = set()
        try:
            for addrs in psutil.net_if_addrs().values():
                for a in addrs:
                    if a.family == socket.AF_INET and a.address:
                        ips.add(a.address)
        except Exception:
            pass
        ips.add("127.0.0.1")
        with self._lock:
            self._ips = ips
            self._ts = time.time()

    def __contains__(self, ip):
        with self._lock:
            if time.time() - self._ts > 30:
                need = True
            else:
                need = False
        if need:
            self.refresh()
        with self._lock:
            return ip in self._ips


NOISE_NET = ("0.", "127.", "169.254.")


def is_noise_peer(ip):
    if not ip or ip.startswith(NOISE_NET):
        return True
    try:
        first = int(ip.split(".")[0])
        last = int(ip.split(".")[-1])
    except Exception:
        return True
    if 224 <= first <= 239:          # 组播
        return True
    if first == 255:
        return True
    if last in (0, 255):             # 网络地址 / 广播
        return True
    return False


# --------------------------------------------------------------------------
# 连接行表（TCP/UDP 共用）
# --------------------------------------------------------------------------
class RowStore:
    def __init__(self, limit=2048):
        self.limit = limit
        self.rows = {}                     # key -> dict
        self.lock = threading.Lock()

    @staticmethod
    def tcp_key(local_ip, local_port, remote_ip, remote_port):
        return ("TCP", local_ip, local_port, remote_ip, remote_port)

    @staticmethod
    def udp_key(local_ip, local_port, remote_ip, remote_port):
        return ("UDP", local_ip, local_port, remote_ip, remote_port)

    def upsert(self, key, pid):
        name, path = proc_cache.get(pid)
        with self.lock:
            row = self.rows.get(key)
            if row is None:
                if len(self.rows) >= self.limit:
                    oldest = min(self.rows, key=lambda k: self.rows[k]["last"])
                    self.rows.pop(oldest, None)
                row = {
                    "pid": pid, "name": name, "path": path,
                    "pkts": 1, "first": time.time(), "last": time.time(),
                }
                self.rows[key] = row
            else:
                row["pkts"] += 1
                row["last"] = time.time()
                if row["pid"] == 0 and pid:
                    row["pid"] = pid
                if row["name"] in ("", "未知进程") and name != "未知进程":
                    row["name"], row["path"] = name, path
            return row

    def snapshot(self):
        with self.lock:
            return [(k, dict(v)) for k, v in self.rows.items()]


proc_cache = ProcCache()
store = RowStore()
local_ips = LocalIPs()


# --------------------------------------------------------------------------
# TCP / UDP 采集
# --------------------------------------------------------------------------
def collect_tcp():
    try:
        conns = psutil.net_connections(kind="tcp4")
    except Exception:
        return
    for c in conns:
        if not c.raddr:
            continue
        rip, rport = c.raddr.ip, c.raddr.port
        if rip in ("0.0.0.0", "127.0.0.1"):
            continue
        lip, lport = (c.laddr.ip, c.laddr.port) if c.laddr else ("", 0)
        key = RowStore.tcp_key(lip, lport, rip, rport)
        store.upsert(key, c.pid or 0)


def collect_udp_endpoints(include_listen=True):
    """UDP 端点表：Windows/macOS 无对端，Linux 已 connect 的有 raddr。"""
    try:
        conns = psutil.net_connections(kind="udp4")
    except Exception:
        return
    for c in conns:
        if not c.laddr:
            continue
        lip, lport = c.laddr.ip, c.laddr.port
        if not include_listen and lip == "0.0.0.0":
            continue
        if c.raddr:
            rip, rport = c.raddr.ip, c.raddr.port
            if not is_noise_peer(rip):
                store.upsert(RowStore.udp_key(lip, lport, rip, rport), c.pid or 0)
        else:
            store.upsert(RowStore.udp_key(lip, lport, "", 0), c.pid or 0)


# --------------------------------------------------------------------------
# UDP 抓包（scapy，可选）
# --------------------------------------------------------------------------
class PortPidMap:
    """本地 IP:端口 -> PID，供抓包报文归因；0.2 秒刷新一次。"""

    def __init__(self):
        self.map = {}
        self.lock = threading.Lock()
        self._stop = False

    def start(self):
        t = threading.Thread(target=self._run, daemon=True)
        t.start()

    def _run(self):
        while not self._stop:
            self.refresh()
            time.sleep(0.2)

    def refresh(self):
        new = {}
        try:
            for c in psutil.net_connections(kind="inet"):   # 含 tcp + udp，便于 TCP/SNI 归因
                if not c.laddr or not c.pid:
                    continue
                new[(c.laddr.ip, c.laddr.port)] = c.pid
                new.setdefault(("*", c.laddr.port), c.pid)
        except Exception:
            return
        with self.lock:
            self.map = new

    def lookup(self, ip, port):
        with self.lock:
            pid = self.map.get((ip, port))
            if pid is None:
                pid = self.map.get(("*", port), 0)
            return pid or 0

    def stop(self):
        self._stop = True


port_map = PortPidMap()


# ---- TLS SNI 解析（用于按域名匹配，规避 CDN/GeoDNS 解析 IP 与实际连接 IP 不一致）----
def _domain_match(sni, domain):
    sni = (sni or "").lower().rstrip(".")
    domain = (domain or "").lower().rstrip(".")
    if not sni or not domain:
        return False
    return sni == domain or sni.endswith("." + domain)


def _parse_sni(payload):
    """从 TCP 载荷中解析 TLS ClientHello 的 server_name（SNI）。"""
    try:
        if len(payload) < 6 or payload[0] != 0x16:      # TLS handshake
            return None
        rec_len = (payload[3] << 8) | payload[4]
        data = payload[5:5 + rec_len]
        if len(data) < 4 or data[0] != 0x01:            # ClientHello
            return None
        p = data[4:]
        p = p[2 + 32:]                                  # client_version + random
        p = p[1 + p[0]:]                                # session_id
        p = p[2 + ((p[0] << 8) | p[1]):]                # cipher_suites
        p = p[1 + p[0]:]                                # compression_methods
        p = p[2:]                                       # extensions 总长
        end = len(p)
        i = 0
        while i + 4 <= end:
            etype = (p[i] << 8) | p[i + 1]
            elen = (p[i + 2] << 8) | p[i + 3]
            i += 4
            if etype == 0x0000 and i + elen <= len(p):  # server_name
                sn = p[i:i + elen]
                if len(sn) >= 5:
                    nlen = (sn[3] << 8) | sn[4]
                    return sn[5:5 + nlen].decode("utf-8", "ignore")
                return None
            i += elen
    except Exception:
        return None
    return None


SNIFF_ERROR = {"msg": None}


def start_sniff():
    """启动 scapy 抓包：UDP 真实对端 + TCP/TLS 的 SNI 域名匹配。不可用时返回 False。"""
    try:
        from scapy.all import IP, UDP, TCP, ICMP, sniff  # noqa
    except Exception:
        SNIFF_ERROR["msg"] = "未安装 scapy"
        return False

    def handle_udp(pkt, src, dst):
        sport, dport = int(pkt[UDP].sport), int(pkt[UDP].dport)
        if src in local_ips:
            lip, lp, rip, rp = src, sport, dst, dport
        elif dst in local_ips:
            lip, lp, rip, rp = dst, dport, src, sport
        else:
            return
        if is_noise_peer(rip):
            return
        pid = port_map.lookup(lip, lp)
        store.upsert(RowStore.udp_key(lip, lp, rip, rp), pid)

    def handle_tcp(pkt, src, dst):
        # 解析出站 TLS ClientHello 的 SNI，按域名匹配（与 IP 无关，规避 CDN 边缘 IP 偏差）
        if not targets.domain:
            return
        tcp = pkt[TCP]
        if int(tcp.dport) != 443 or src not in local_ips:
            return
        sni = _parse_sni(bytes(tcp.payload))
        if not sni:
            return
        matched = _domain_match(sni, targets.domain)
        seen = getattr(handle_tcp, "_seen", None)
        if seen is None:
            seen = set()
            handle_tcp._seen = seen
        first = sni not in seen
        if first:
            seen.add(sni)
        debug = os.environ.get("MONITOR_SNI_DEBUG", "") in ("1", "true", "yes", "on")
        if first and debug:
            sys.stderr.write("[SNI] %s -> %s  (%s)\n"
                             % (sni, dst, "匹配目标" if matched else "不匹配"))
        if matched:
            lip, lp, rip, rp = src, int(tcp.sport), dst, int(tcp.dport)
            pid = port_map.lookup(lip, lp)
            targets.register_domain_ip(rip)             # 让 scan_targets 认这个 IP
            store.upsert(RowStore.tcp_key(lip, lp, rip, rp), pid)
            if first:
                sys.stderr.write("[SNI命中] %s -> %s\n" % (sni, dst))

    def handle_icmp(pkt, src, dst):
        # ICMP（如 ping）：无端口/无 SNI，只能按「对端 IP」匹配目标
        try:
            itype = int(pkt[ICMP].type)
        except Exception:
            return
        if src in local_ips:
            lip, rip = src, dst
        elif dst in local_ips:
            lip, rip = dst, src
        else:
            return
        if is_noise_peer(rip):
            return
        if not targets.match(rip):
            return
        store.upsert(("ICMP", lip, 0, rip, 0), 0)

    def handle(pkt):
        try:
            if IP not in pkt:
                return
            src, dst = pkt[IP].src, pkt[IP].dst
            if UDP in pkt:
                handle_udp(pkt, src, dst)
            elif TCP in pkt:
                handle_tcp(pkt, src, dst)
            elif ICMP in pkt:
                handle_icmp(pkt, src, dst)
        except Exception:
            return

    def run():
        try:
            # 抓 UDP + TCP/443（解析 SNI，按域名命中）+ ICMP（ping 目标 IP 命中）
            sniff(filter="udp or (tcp port 443) or icmp", prn=handle, store=False)
        except Exception as e:
            SNIFF_ERROR["msg"] = str(e)
            sys.stderr.write("[抓包] 启动失败：%s\n" % e)

    threading.Thread(target=run, daemon=True).start()
    time.sleep(0.5)          # 给抓包线程一点时间暴露权限/驱动错误
    return SNIFF_ERROR["msg"] is None


# --------------------------------------------------------------------------
# 目标清单
# --------------------------------------------------------------------------
class TargetList:
    def __init__(self):
        self.static = []
        self.domain = None
        self.domain_ips = []
        self.extra = set()          # 由 TLS SNI 动态补入的远端 IP
        self.pattern = None
        self._re = None
        self.lock = threading.Lock()

    def add_ip(self, ip):
        if ip not in self.static:
            self.static.append(ip)

    def set_wildcard(self, pattern):
        self.pattern = pattern
        regex = "^" + r"\.".join("\\d+" if p == "*" else p for p in pattern.split(".")) + "$"
        import re
        self._re = re.compile(regex)

    def set_domain(self, domain):
        self.domain = domain
        self.refresh_domain()

    def refresh_domain(self):
        if not self.domain:
            return []
        ips = []
        try:
            for info in socket.getaddrinfo(self.domain, None, socket.AF_INET):
                ip = info[4][0]
                if ip not in ips:
                    ips.append(ip)
        except Exception:
            return self.domain_ips
        with self.lock:
            self.domain_ips = ips
        return ips

    def match(self, ip):
        if not ip:
            return False
        if ip in self.static:
            return True
        with self.lock:
            if ip in self.domain_ips or ip in self.extra:
                return True
        if self._re is not None and self._re.match(ip):
            return True
        return False

    def register_domain_ip(self, ip):
        """TLS SNI 命中时，把该连接的远端 IP 补入域名匹配集合。"""
        if not ip:
            return
        with self.lock:
            self.extra.add(ip)

    def empty(self):
        return not self.static and not self.domain and self.pattern is None

    def describe(self):
        lines = []
        if self.pattern:
            lines.append("- %s (通配符)" % self.pattern)
        for ip in self.static:
            lines.append("- %s" % ip)
        with self.lock:
            for ip in self.domain_ips:
                lines.append("- %s (域名 %s)" % (ip, self.domain))
        return "\n".join(lines)


targets = TargetList()


# --------------------------------------------------------------------------
# 飞书推送 + 限流（同 IP 窗口去重 + 计数）
# --------------------------------------------------------------------------
class NotifyGate:
    def __init__(self, window=60):
        self.window = window
        self.keys = {}          # ip -> {"start": ts, "hits": n, "sent": n}
        self.lock = threading.Lock()
        self.suppressed = 0

    def gate(self, ip, count_only=False):
        """返回 (should_send, window_hits, sent_total)"""
        if not ip:
            return True, 1, 1
        now = time.time()
        with self.lock:
            rec = self.keys.get(ip)
            if rec is None:
                if len(self.keys) >= 256:
                    victim = min(self.keys, key=lambda k: self.keys[k]["start"] or 0)
                    self.keys.pop(victim, None)
                rec = {"start": 0.0, "hits": 0, "sent": 0}
                self.keys[ip] = rec
            rec["hits"] += 1
            if count_only:
                return False, rec["hits"], rec["sent"]
            if rec["start"] == 0.0 or (now - rec["start"]) >= self.window:
                hits = rec["hits"]
                rec["start"] = now
                rec["hits"] = 0
                rec["sent"] += 1
                return True, hits, rec["sent"]
            self.suppressed += 1
            return False, rec["hits"], rec["sent"]

    def take_suppressed(self):
        with self.lock:
            n = self.suppressed
            self.suppressed = 0
            return n


def send_feishu(webhook, text):
    if not webhook:
        return
    body = json.dumps({"msg_type": "text", "content": {"text": text}},
                      ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        webhook, data=body,
        headers={"Content-Type": "application/json; charset=utf-8"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", "replace")
            if resp.status != 200:
                print("发送飞书通知失败: HTTP %s, 响应: %s" % (resp.status, raw[:300]))
            else:
                try:
                    data = json.loads(raw)
                    code = data.get("code", data.get("StatusCode", 0))
                    if code not in (0, None):
                        print("发送飞书通知失败: %s" % raw[:300])
                except Exception:
                    pass
    except Exception as e:
        print("发送飞书通知失败: %s" % e)


# --------------------------------------------------------------------------
# 输出
# --------------------------------------------------------------------------
HEADER = "协议 源地址:端口              -> 目的地址:端口            PID      进程名称                 进程路径"


def fmt_endpoint(ip, port):
    if not ip:
        return "*:*"
    return "%s:%d" % (ip, port)


def print_table(snapshot):
    tcp_rows = [(k, r) for k, r in snapshot if k[0] == "TCP"]
    udp_rows = [(k, r) for k, r in snapshot if k[0] == "UDP"]
    tcp_rows.sort(key=lambda kr: kr[1]["last"], reverse=True)
    udp_rows.sort(key=lambda kr: kr[1]["last"], reverse=True)

    def dump(rows):
        print(HEADER)
        print("-" * 118)
        if not rows:
            print("（无）")
            return
        for key, row in rows:
            proto, lip, lport, rip, rport = key
            print("%-4s %-26s -> %-26s %-9s %-24s %s" % (
                proto,
                fmt_endpoint(lip, lport),
                fmt_endpoint(rip, rport),
                row["pid"],
                row["name"],
                row["path"],
            ))

    print("================ TCP（%d） ================" % len(tcp_rows))
    dump(tcp_rows)
    print()
    print("================ UDP（%d） ================" % len(udp_rows))
    dump(udp_rows)


# --------------------------------------------------------------------------
# 目标模式：命中判定 + 告警
# --------------------------------------------------------------------------
alerted = {}                  # key -> last alert ts
alerted_lock = threading.Lock()
REARM_SEC = 600               # 同一端点 10 分钟无活动后再现，重新告警

stats = {"hits": 0, "endpoints": 0, "udp_pkts": 0}
stats_lock = threading.Lock()


def build_hit_message(proto, row, key, window_hits, sent_total, window_sec):
    _, lip, lport, rip, rport = key
    return (
        "检测到与目标地址的连接\n"
        "时间: %s\n"
        "协议: %s\n"
        "进程ID: %s\n"
        "进程名称: %s\n"
        "进程路径: %s\n"
        "本地地址: %s:%d\n"
        "远程地址: %s:%d\n"
        "本窗口累计命中: %s 次（同一 IP 每 %s 秒最多推一次）\n"
        "该 IP 累计推送: %s 次"
    ) % (now_str(), proto, row["pid"], row["name"], row["path"],
         lip, lport, rip, rport, window_hits, window_sec, sent_total)


def scan_targets(args, gate):
    snapshot = store.snapshot()
    for key, row in snapshot:
        proto, lip, lport, rip, rport = key
        if not rip or not targets.match(rip):
            continue
        now = time.time()
        with alerted_lock:
            last = alerted.get(key, 0)
            if last and now - last < REARM_SEC:
                continue
            alerted[key] = now
            if len(alerted) > 4096:
                for k in [k for k, ts in alerted.items() if now - ts >= REARM_SEC]:
                    alerted.pop(k, None)

        with stats_lock:
            stats["hits"] += 1
            stats["endpoints"] += 1
            if proto == "UDP":
                stats["udp_pkts"] += 1

        # 控制台：统一五元组格式
        print("\n%-4s %-15s %-5d -> %-15s %-8d %-6s %-25s %s" % (
            proto, lip, lport, rip, rport, row["pid"], row["name"], row["path"]))

        if not args.webhook:
            continue

        should, hits, sent = gate.gate(rip)
        if not should:
            print("      ↳ 同一目标 IP [%s] 已在 %s 秒窗口内推送过，本次仅计数（窗口累计 %s 次）"
                  % (rip, gate.window, hits))
            continue
        send_feishu(args.webhook,
                    build_hit_message(proto, row, key, hits, sent, gate.window))


def summary(args, gate, last_summary):
    now = time.time()
    if now - last_summary < args.summary:
        return last_summary
    with stats_lock:
        hits, endpoints, udp_pkts = stats["hits"], stats["endpoints"], stats["udp_pkts"]
        stats["hits"] = stats["endpoints"] = stats["udp_pkts"] = 0
    suppressed = gate.take_suppressed()
    if hits:
        text = ("最近 %s 秒：新增命中端点 %s 个，UDP 命中 %s 次，飞书限流抑制 %s 次"
                % (args.summary, endpoints, udp_pkts, suppressed))
        print("\n" + text)
        if args.webhook:
            send_feishu(args.webhook, text)
    else:
        print("\n最近 %s 秒内未检测到与目标地址的连接" % args.summary)
        if not args.no_udp and not SNIFF_OK:
            print("提示: 未启用 scapy 抓包，UDP 仅能看到已 connect 的对端")
    print("=" * 42)
    return now


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------
SNIFF_OK = False


def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        description="恶意程序网络行为监控（TCP + UDP），支持飞书告警与同 IP 限流",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    ap.add_argument("-t", "--target", action="append", default=[],
                    metavar="IP", help="监控 IPv4，可重复；支持通配符 115.*.*.134")
    ap.add_argument("-d", "--domain", metavar="DOMAIN", help="监控域名（周期解析刷新）")
    ap.add_argument("-a", "--all", type=float, metavar="SEC",
                    help="全局模式：每 SEC 秒刷新整表（不给 -t/-d 时默认 5 秒）")
    ap.add_argument("-w", "--webhook", metavar="URL", help="飞书 webhook 地址")
    ap.add_argument("-n", "--notify-window", type=int, default=60, metavar="SEC",
                    help="同一目标 IP 的推送间隔，默认 60 秒（窗口内只计数）")
    ap.add_argument("-s", "--summary", type=int, default=30, metavar="SEC",
                    help="周期汇总通知间隔，默认 30 秒")
    ap.add_argument("-q", "--quiet", action="store_true", help="静默模式：只输出命中/汇总")
    ap.add_argument("--no-udp", action="store_true", help="目标模式下不监控 UDP")
    ap.add_argument("--no-listen", action="store_true", help="全局模式隐藏 0.0.0.0 的 UDP 监听端点")
    return ap.parse_args(argv)


def main(argv=None):
    global SNIFF_OK
    enable_utf8_console()
    args = parse_args(argv)

    for item in args.target:
        if "*" in item:
            targets.set_wildcard(item)
            print("使用通配符IP模式: %s" % item)
        else:
            try:
                socket.inet_pton(socket.AF_INET, item)
            except Exception:
                print("错误: %s 不是有效的 IPv4 或通配符格式" % item)
                return 1
            targets.add_ip(item)
            print("监控目标 IP: %s" % item)

    if args.domain:
        targets.set_domain(args.domain)
        if not targets.domain_ips:
            print("错误: 无法解析域名 %s" % args.domain)
            return 1
        print("域名 %s 解析到: %s" % (args.domain, ", ".join(targets.domain_ips)))

    gate = NotifyGate(window=max(1, args.notify_window))
    args.summary = max(1, args.summary)

    # UDP 抓包（可选）
    if not args.no_udp:
        SNIFF_OK = start_sniff()
        if not SNIFF_OK:
            print("[UDP] 未启用 scapy 抓包（未安装 / 无权限）：UDP 只能看到端点，"
                  "看不到未 connect 的对端。安装：pip install scapy")
    if SNIFF_OK:
        port_map.start()

    global_mode = targets.empty()
    if global_mode and args.all is None:
        args.all = 5.0

    if global_mode:
        print("\n全局模式：每 %.1f 秒刷新一次（TCP + UDP）" % args.all)
        print("采集方式: TCP=psutil 连接表 | UDP=%s" % (
            "scapy 抓包（真实对端）" if SNIFF_OK else "端点表（对端未知，显示 *:*）"))
        last_dns = time.time()
        last_print = 0.0
        try:
            while True:
                collect_tcp()
                if SNIFF_OK:
                    collect_udp_endpoints(include_listen=False)
                else:
                    collect_udp_endpoints(include_listen=not args.no_listen)
                if time.time() - last_dns >= 30:
                    local_ips.refresh()
                    last_dns = time.time()

                # 采集 200ms 一次，界面按 -a 节奏刷新
                if not args.quiet and time.time() - last_print >= args.all:
                    print(CLEAR)
                    print("采集方式: TCP=psutil 连接表 | UDP=%s" % (
                        "scapy 抓包（真实对端）" if SNIFF_OK else "端点表（对端未知，显示 *:*）"))
                    print_table(store.snapshot())
                    print("\n按 Ctrl+C 停止监控...")
                    last_print = time.time()
                time.sleep(0.2)
        except KeyboardInterrupt:
            print("\n停止监控")
            return 0

    # 目标模式
    print("\n开始监控以下目标（TCP%s）..." % (" + UDP" if not args.no_udp else ""))
    print(targets.describe())
    print("使用Ctrl+C停止监控")
    print("=" * 42)

    if args.webhook:
        send_feishu(args.webhook,
                    "开始监控以下目标:\n%s\n协议: TCP%s"
                    % (targets.describe(), " + UDP" if not args.no_udp else "（仅 TCP）"))
    print("等待检测到与目标的连接...")

    last_summary = time.time()
    last_dns = time.time()

    try:
        while True:
            collect_tcp()
            if not args.no_udp and not SNIFF_OK:
                collect_udp_endpoints(include_listen=False)

            if targets.domain and time.time() - last_dns >= 5:
                old = list(targets.domain_ips)
                new = targets.refresh_domain()
                if new and new != old:
                    print("\n域名 %s 解析结果已刷新: %s" % (targets.domain, ", ".join(new)))
                    print("=" * 42)
                last_dns = time.time()

            scan_targets(args, gate)
            last_summary = summary(args, gate, last_summary)
            time.sleep(0.2)
    except KeyboardInterrupt:
        print("\n停止监控")
    finally:
        port_map.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
