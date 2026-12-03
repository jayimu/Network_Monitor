# 恶意程序网络行为监控

面向应急响应场景的一体化轻量工具，实时捕获本机 IPv4 连接并按「远程 IP+端口」去重，支持对指定恶意 IP/域名进行秒级定位，可迅速锁定潜伏后门、时间触发式木马或任何可疑进程；同时持续记录异常外联日志，并通过飞书实时推送告警，帮助一线人员压缩响应窗口，实现分钟级闭环清除。

监控协议：**TCP（连接表）+ UDP（端点表/抓包）+ ICMP（ping）**。域名监控按 **TLS SNI** 匹配，规避 CDN/GeoDNS「解析 IP ≠ 实际连接 IP」造成的漏报。



## Windows 编译运行

# 编译
gcc -o network_monitor.exe network_monitor_win.c -lws2_32 -liphlpapi -lwinhttp

# 运行 (管理员权限，UDP/SNI/ICMP 抓包需安装 Npcap)
network_monitor.exe -t 恶意IP                          # 支持 IPv4，支持通配符，如 '115.*.*.134'
network_monitor.exe -d 恶意域名                        # 域名监控（含 TLS SNI 匹配）
network_monitor.exe -a 5                               # 全局监控
network_monitor.exe -t 恶意IP -w 飞书webhook地址 -s 10  # -s 默认 30s


## Linux 编译运行

# 编译
sudo apt update
sudo apt install -y gcc libpcap-dev libcurl4-openssl-dev
gcc -o network_monitor network_monitor_linux.c -lpcap -lcurl

# 运行 (root)
sudo ./network_monitor -t 恶意IP
sudo ./network_monitor -d 恶意域名


## Python 版本

```bash
# 安装依赖
pip install -r requirements.txt

# 运行（需 root/管理员：抓包要权限）
sudo python3 Network_Monitoring.py -t 恶意IP
```

## 快速用法（精简版）

- 监控 IP（含通配符）：`sudo ./network_monitor -t '115.*.*.134' [-w webhook] [-s 30]`
- 监控域名：`sudo ./network_monitor -d example.com [-w webhook] [-s 30]`（解析出的全部 IPv4 自动加入监控并周期刷新；并按 TLS SNI 命中 CDN 实际连接）
- 全局模式：`sudo ./network_monitor -a 5`（去重显示所有 IPv4 连接）
- `-w` 飞书 webhook：命中立即推送一条，后续按 `-s` 秒汇总（默认 30）
- 协议覆盖：TCP / UDP / ICMP（ping）；`--no-udp` 关闭 UDP，`--no-listen` 隐藏 0.0.0.0 监听端点，`-n` 同 IP 推送间隔（默认 60s）
- 抓包（UDP 真实对端 / TLS SNI / ICMP）需管理员或 root；Windows 需安装 Npcap
- Windows / Linux / Python 版本参数一致；使用通配符请加引号
