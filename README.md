# 恶意程序网络行为监控

监控本机 IPv4 外联（TCP / UDP / ICMP），按远程 IP+端口去重，支持对指定 IP / 域名定位并推送飞书告警。

域名模式按 TLS SNI 命中，规避 CDN 解析 IP 与实际连接 IP 不一致。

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

Windows（管理员）
```
network_monitor.exe -t 1.2.3.4
network_monitor.exe -t '115.*.*.134'
network_monitor.exe -d example.com
network_monitor.exe -a 5
network_monitor.exe -t 1.2.3.4 -w <webhook> -s 30
```

Linux（root）
```
sudo ./network_monitor -t 1.2.3.4
sudo ./network_monitor -d example.com
sudo ./network_monitor -a 5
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
