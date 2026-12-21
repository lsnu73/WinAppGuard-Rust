# 抓包snaplen截断导致大包不计入速率

- 影响范围：`crates/npcap/src/packet.rs:parse_packet`、`crates/svc/src/traffic.rs` 抓包统计与 `TrafficStatusDto.rate_in_bps/rate_out_bps`、流量页速率与 10 分钟曲线。
- 复现条件：抓包会话使用 `CAPTURE_SNAPLEN=192` 截断负载，同时线上报文声明长度大于实际捕获字节数，测速时存在大量 1500 字节 TCP/UDP 报文。

## 表象

浏览器测速时任务管理器显示 MB/s，WinAppGuard 流量页上传/下载速率仍只有 KB/s，实时曲线峰值明显偏小。

## 根因

`parse_ipv4`/`parse_ipv6` 要求声明的 IP 总长/负载长度不超过捕获缓冲区长度，UDP 分支也要求 `udp_len <= l4.len()`；snaplen 192 下全尺寸报文只捕获到前 192 字节，解析直接返回 None 被丢弃，只剩 ACK 与小包计入统计。

## 已采用的修复

`crates/npcap/src/packet.rs` 放宽截断容忍：IPv4 只要求 `total_len >= ihl` 并按 `total_len.min(data.len())` 截取传输层头；IPv6 按 `IPV6_HEADER_LEN + payload_len` 与捕获长度取较小值；UDP 只校验最小头长度 `udp_len >= 8`，允许声明长度大于捕获长度；TCP/UDP 头部本身不完整时仍返回 None。

## 复发防护

`crates/npcap/src/packet.rs` 单测 `snaplen_truncated_large_packets_keep_parsing_headers` 覆盖 1500 字节 TCP/UDP/IPv6 截断到 192 字节仍解析端口，`truncated_or_invalid_frames_return_none` 覆盖头部不完整仍返回 None；`crates/traffic/src/aggregator.rs` 单测 `rates_from_full_size_packets_report_megabytes_per_second` 覆盖 1500 字节包聚合速率换算。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../流量统计.md](../流量统计.md)
- 触发位置：`crates/npcap/src/packet.rs:parse_packet`、`crates/svc/src/traffic.rs:CAPTURE_SNAPLEN`、`crates/svc/src/traffic.rs:capture_loop`
