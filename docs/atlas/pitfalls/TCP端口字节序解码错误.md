# TCP 端口字节序解码错误

- 影响范围：`crates/corelib/src/tcp.rs` 的 TCP 端口解析与相关测试，以及界面连接页本地/远端端口显示。
- 复现条件：按主机字节序直接解释 `MIB_TCPROW_OWNER_PID.dwLocalPort` / `dwRemotePort`，或测试按 `u32::from_le_bytes([80, 0, 0, 0])` 之类主机序构造端口输入。

## 表象

端口解码测试失败，断言输出类似：

```text
assertion `left == right` failed
  left: 20480
 right: 80
```

20480 正是把端口 80 的字节 `00 50` 当主机小端低 16 位读取得到的值。

## 根因

`MIB_TCPROW_OWNER_PID` 的端口字段低 16 位按网络字节序存放：端口 80 在内存字节为 `00 50`，小端机器把该 u32 低字节序值读成 `0x00005000`。解码必须取低 16 位后做 `u16::from_be`；测试构造输入也必须按同一内存布局，使用 `u32::from_le_bytes([0, 80, 0, 0])` 表示端口 80。

## 已采用的修复

`crates/corelib/src/tcp.rs:port_from_raw` 使用 `u16::from_be((raw & 0xFFFF) as u16)` 解码；测试 `port_and_address_decoding` 改为按小端 u32 中的网络字节序构造端口 80 与 8080 的输入，并覆盖 IPv4/IPv6 地址解析。

## 复发防护

`crates/corelib/src/tcp.rs` 单测 `port_and_address_decoding` 固定验证端口 80、8080、0 与地址解码；`scan_returns_connections_without_error` 验证真实 TCP 表扫描结构不变量；CI 运行 `cargo test --workspace` 覆盖。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/界面外壳与连接扫描/README.md](../features/界面外壳与连接扫描/README.md)
- 触发位置：`crates/corelib/src/tcp.rs:port_from_raw`、`crates/corelib/src/tcp.rs:sockaddr_v4`
- 同模块的 `query_process_path` 已公开导出，供 DNS ETW 在事件发生时刻解析进程路径以及流量 `PortOwnerTable` 归属程序，修改进程路径解析需同时关注连接页、DNS 记录与流量程序归属。
