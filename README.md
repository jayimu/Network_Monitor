# 恶意程序网络行为监控

用于在客户主机上排查恶意 IOC（IP / 域名）对应的外联进程：给定可疑 IP 或域名，工具持续监控本机连接，命中时给出进程 ID、进程名与可执行路径，便于判断是哪个程序在活动，是后门还是定时触发的木马。

也适合长时间值守：目标模式命中即打印并可推送飞书，配合周期汇总持续跟踪异常外联；全局模式周期性快照全部外联，用于整体观察。

功能覆盖 TCP / UDP / ICMP，按远程 IP+端口去重；域名模式按 TLS SNI 命中，规避 CDN 解析 IP 与实际连接 IP 不一致导致的漏报。

## 编译

Windows
```
gcc -o network_monitor.exe network_monitor_win.c -lws2_32 -liphlpapi -lwinhttp
```

Linux
```
sudo apt install -y gcc libpcap-dev libcurl4-openssl-dev
gcc -o network_monitor network_monitor_linux.c -lpcap -lcurl
```

## 运行

参数在 Windows / Linux / macOS 上一致；Windows 用 `network_monitor.exe`（管理员），Linux / macOS 用 `./network_monitor`（root）。

```
network_monitor -t 1.2.3.4                               # 单个 IP
network_monitor -t 1.2.3.4 -t 5.6.7.8 -t '115.*.*.134'   # 多个 IP，-t 可重复叠加
network_monitor -d example.com                           # 域名
network_monitor -a 5                                     # 全局模式
network_monitor -t 1.2.3.4 -w <webhook> -s 30            # 命中推送飞书
```

## 参数

| 参数 | 说明 |
| --- | --- |
| -t IP | 监控 IPv4，可重复，支持通配符 `115.*.*.134` |
| -d 域名 | 监控域名，TLS SNI 匹配，周期刷新解析 |
| -a 秒 | 全局模式刷新间隔 |
| -w URL | 飞书 webhook |
| -s 秒 | 汇总间隔，默认 30 |
| -n 秒 | 同一 IP 推送间隔，默认 60 |
| --no-udp | 目标模式不监控 UDP |
| --no-listen | 全局模式隐藏 0.0.0.0 监听端点 |
| -q | 静默，仅输出命中与汇总 |

UDP 真实对端、TLS SNI、ICMP 需管理员或 root；Windows 需安装 Npcap 1.90（[下载](https://npcap.com/dist/npcap-1.90.exe)）。
