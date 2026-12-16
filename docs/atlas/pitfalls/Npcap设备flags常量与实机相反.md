# Npcap设备flags常量与实机相反

- 影响范围：`crates/npcap/src/library.rs` 的设备过滤与 `TrafficService` 网卡选择；常量颠倒时所有真实网卡都会被判定为非活动而流量页无采集。
- 复现条件：在安装 Npcap 的 Windows 机器上枚举 `pcap_findalldevs` 设备并打印 `flags`；真实回环设备 `\Device\NPF_Loopback` 的 flags 为 `0x37`，物理/虚拟网卡为 `0x16`/`0x1e`/`0x26`/`0x2e`。

## 表象

按错误规格 `PCAP_IF_UP=0x1`、`PCAP_IF_LOOPBACK=0x2` 过滤后，活动网卡列表为空：物理网卡 flags `0x16` 与 `PCAP_IF_LOOPBACK` 按位相与非零被误判为回环；回环设备 flags `0x37` 同样包含 `0x2`。`TrafficService` 无法为任何网卡启动抓包线程。

## 根因

Windows Npcap/libpcap 的实际位定义为 `PCAP_IF_LOOPBACK=0x00000001`、`PCAP_IF_UP=0x00000002`、`PCAP_IF_RUNNING=0x00000004`（其余连接状态位为 `0x30`）。实现初期沿用了颠倒的常量顺序，导致 `(flags & PCAP_IF_UP) != 0 && (flags & PCAP_IF_LOOPBACK) == 0` 对真实设备全部为假。

## 已采用的修复

在 `crates/npcap/src/library.rs` 将常量改为 `PCAP_IF_LOOPBACK=0x1`、`PCAP_IF_UP=0x2`、新增 `PCAP_IF_RUNNING=0x4` 并由 `crates/npcap/src/lib.rs` 导出；`is_active_non_loopback` 保持 `UP 且非 LOOPBACK` 判定。

## 复发防护

`crates/npcap/src/library.rs` 单测 `is_active_non_loopback_requires_up_without_loopback` 使用实机采样值 `0x16`/`0x1e`/`0x26` 断言活动、`0x37` 断言回环排除；实机控制台模式启动日志验证 `WAG-TRAFFIC-001 流量统计已启动（11 张网卡）`。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/流量统计/README.md](../features/流量统计/README.md)
- 触发位置：`crates/npcap/src/library.rs:PCAP_IF_UP`、`crates/npcap/src/library.rs:NpcapDevice::is_active_non_loopback`
