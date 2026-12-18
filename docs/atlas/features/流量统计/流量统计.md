# 流量统计

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：通过 Npcap 抓包统计各活动网卡的 TCP/UDP 字节与包数、按程序汇总上传/下载与最后活动时间、查看实时速率和最近 10 分钟曲线；支持暂停/继续、清空统计并提示 Npcap 缺失原因。
- 解决的问题：没有统一口径的流量数据时，界面无法回答“哪个程序用得最多”；跨重启累计需要持久化，而 10 分钟曲线不应无限增长；Npcap 可能未安装、驱动未启用或网卡打开失败，需要如实降级而不是伪造数据。
- 成功标准：Npcap 可用时多网卡采集并可查询程序/网卡累计；服务重启后累计值恢复而曲线重置；清空后累计与曲线归零并更新统计起点；Npcap 缺失/暂停时状态明确、界面显示原因且不崩溃。

## 2. 入口与调用链

- 采集封装：`crates/npcap/src/info.rs:npcap_info` 定位 `System32\Npcap\wpcap.dll` 并读取版本（最低 1.80，读不到版本按 Unknown 可用）；`crates/npcap/src/library.rs:NpcapLibrary::load` 通过 `LoadLibraryW`/`GetProcAddress` 动态解析 `pcap_*` 函数，`list_devices` 枚举设备并用 `NpcapDevice::is_active_non_loopback` 过滤活动非回环网卡；`crates/npcap/src/session.rs:NpcapSession::open` 打开实时抓包会话、设置 snaplen=192 与 BPF 过滤器，`next_packet` 返回包头信息与数据。
- 报文解析：`crates/npcap/src/packet.rs:parse_packet` 支持 Ethernet/VLAN/IPv4/IPv6 与 TCP/UDP 头，只提取协议、源/目的 IP 与端口，不读取 payload；非首分片、截断或未知协议返回 None。
- 服务抓包：`crates/svc/src/traffic.rs:TrafficService::start` 在未暂停时检查 Npcap，若可用则按 `TrafficSettingsState.device_name`/`default_route_only` 选择设备（默认全部活动非回环网卡），为每张网卡启动线程循环 `next_packet` → `parse_packet` → 写入聚合器；打开失败记录 adapter state=failed 与 last_error，全部失败则 `collecting=false`。Npcap 缺失时设置 `last_error` 而不报错退出。
- 端口归属：`crates/traffic/src/owner.rs:PortOwnerTable::refresh` 枚举 TCP/UDP 本地端口表并用 `corelib::query_process_path` 解析进程路径；`resolve_endpoint` 根据报文源/目的端口判断上传或下载并返回 `PortOwner`，无法归属的包进入 `unattributed` 仍计入网卡总量。
- 聚合与曲线：`crates/traffic/src/aggregator.rs:TrafficAggregator` 按程序路径小写键、`pid:<pid>` 与 `unattributed` 聚合字节/包数、TCP/UDP 分项、最后活动时间；`tick` 维护 600 个 1 秒桶的 10 分钟曲线、3 秒滑动平均速率与 1 秒 PPS；`series` 返回旧到新 600 点数组（缺秒补 0）。
- 持久化：`TrafficService` 每秒刷新端口表与曲线，每 5 秒把程序/网卡累计写入 `HistoryDb` 的 `traffic_programs`/`traffic_adapters` 表，停止时再保存；`started_unix_ms` 与暂停/设备设置保存在 traffic-settings.json schema 1；10 分钟曲线仅驻留内存。
- IPC 与模块：`crates/svc/src/builtin.rs:TrafficModule`（order 60）启停服务；`crates/svc/src/router.rs` 注册 `query.traffic`（Read）、`write.traffic.clear` 与 `write.traffic.configure`（Write，需提权）。`configure` 更新暂停/设备设置并在需要时重启抓包；`clear` 清空内存与数据库累计、重置起点与曲线。
- 界面：`crates/ui/src/app.rs:traffic_page` 由 `spawn_traffic_query` 拉取 `TrafficView`，顶部显示 Npcap 状态、实时速率、网卡数量与网卡选择下拉菜单（全部网卡、默认路由网卡或具体网卡）；流量图左侧为字节 Y 轴刻度、X 轴显示 `-10m/-5m/现在`，图下方居中显示下载/上传峰值、蓝下载/红上传图例与 PPS/丢包信息；程序流量与网卡统计并排各占一半宽度，各自使用通用可排序/列显示/横向滚动表格，程序表搜索框位于表格上方；暂停/继续与清空经提权写路径。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/npcap/src/info.rs` | Npcap 定位与可用性 | `NpcapInfo`、`npcap_info`、`find_wpcap_path`、`read_version` | 注册表读版本，缺失/过旧/未知判定 |
| `crates/npcap/src/library.rs` | 动态加载与设备枚举 | `NpcapLibrary`、`NpcapDevice`、`PCAP_IF_*` | `LoadLibraryW` 动态绑定，不静态链接 wpcap |
| `crates/npcap/src/session.rs` | 可复用抓包会话 | `NpcapSession::open`、`next_packet`、`stats`、`PcapStats` | 活跃会话独占句柄，Drop 调 `pcap_close` |
| `crates/npcap/src/packet.rs` | 报文头解析 | `parse_packet`、`ParsedPacket`、`TransportProtocol` | 支持 Ethernet/VLAN/IPv4/IPv6/TCP/UDP，只读头 |
| `crates/traffic/src/owner.rs` | 本地端口归属表 | `PortOwnerTable`、`PortOwner`、`resolve_endpoint` | 枚举 TCP/UDP 表并缓存进程路径 |
| `crates/traffic/src/aggregator.rs` | 流量聚合、速率与曲线 | `TrafficAggregator`、`series`、`programs_sorted` | 纯内存，600 点曲线，支持加载/清空 |
| `crates/svc/src/traffic.rs` | 流量服务与持久化 | `TrafficService`、`TrafficSettingsState`、`ingest_for_test` | 多网卡线程、维护线程、5 秒落盘 |
| `crates/history/src/lib.rs` | 流量累计表 | `load_traffic_programs`、`save_traffic_programs`、`load_traffic_adapters`、`clear_traffic` | 新增 `traffic_programs`/`traffic_adapters` 表 |
| `crates/svc/src/router.rs` | 流量 IPC 命令 | `QUERY_TRAFFIC`、`CLEAR_TRAFFIC`、`CONFIGURE_TRAFFIC` | 读命令交互用户可读，写命令需提权 |
| `crates/ui/src/app.rs` | 流量页与曲线绘制 | `traffic_page`、`spawn_traffic_query`、`traffic_series_chart`、`traffic_chart_summary`、`format_bytes`、`filtered_traffic_programs` | 刷新任务 5000ms，Npcap 缺失横幅与网卡下拉选择 |

## 4. 数据流 / 关键流程

1. 服务启动时 `TrafficModule` 调 `TrafficService::start`：加载已持久化的程序/网卡累计与设置；按配置打开各活动网卡抓包线程与 1 秒维护线程。
2. 每张网卡线程收到包后只解析包头，按本地端口归属表判定进程与方向，更新内存聚合器与网卡统计；无法归属计入 `unattributed`。
3. 维护线程每秒刷新端口表、推进曲线与速率，每 5 秒把累计写回 SQLite；`stop` 停止线程并保存。
4. 界面轮询 `query.traffic` 显示累计、速率与曲线；暂停/继续/清空通过提权写命令修改服务状态与持久化数据。

## 5. 对外接口

- IPC 命令：`query.traffic`、`write.traffic.clear`、`write.traffic.configure`，DTO 定义见 `crates/contracts/src/traffic.rs`。
- Rust 库：`npcap` crate 提供 `npcap_info`、`NpcapLibrary`、`NpcapSession`、`parse_packet` 供未来 P5/P6 复用；`traffic` crate 提供 `PortOwnerTable` 与 `TrafficAggregator`。
- 数据：`traffic_programs`、`traffic_adapters` 表存在 `winappguard.db`；设置在 traffic-settings.json。

## 6. 配置与依赖

- 环境变量：无新增；沿用 `WAG_SERVICE_DATA_DIR` 覆盖数据目录。
- 第三方：Npcap 运行时动态加载（需安装 Npcap，默认兼容 WinPcap 模式；不随包分发驱动）；Windows API 使用 IpHelper 与本地端口表。
- 数据表：`traffic_programs`（程序键/路径/名称/PID/字节/包数/分协议/最后活动）、`traffic_adapters`（设备/名称/状态/字节/包数/丢包）。

## 7. 已知限制与注意事项

- 只统计 TCP/UDP 头，不读取载荷内容；IP 分片非首片、未知协议与非 Ethernet 链路返回 None；短连接或内核旁路流量可能漏计。
- 归属依赖本地端口表刷新（约 1 秒间隔），端口关闭/复用时可能短暂归属到旧 PID 或 `unattributed`；同端口多 PID 取最小 PID 稳定结果。
- `default_route_only=true` 当前取第一张活动非回环网卡而非真实系统默认路由；未按 VPN/虚拟网卡过滤，界面可按网卡查看统计。
- 10 分钟曲线只存在内存，服务重启或清空后重置；程序/网卡累计值跨重启保留，清空后归零并重置统计起点。
- `TrafficView.devices` 返回服务枚举的网卡清单；界面会合并 `adapters` 中已采集设备，避免旧服务未返回 `devices` 时下拉框缺少可选网卡。
- 真实多网卡抓包与丢包统计需在安装 Npcap 且有相应权限的环境验证；非管理员可能只能打开部分网卡。
- P5 反扫描与 P6 局域网检测复用 `npcap` crate 的 `NpcapSession`/设备枚举，但各自打开独立会话与线程，不共享 `TrafficService` 的抓包线程、聚合器或暂停/清空状态，因此检测启停不影响流量累计口径。

- P7–P9 变化：`HistoryDb` schema v2 保留原流量累计表；`ProcessService` 的 TCP 轮询只向 IDS/事件链提供连接元数据，不在 ETW/轮询路径累加字节，流量字节口径仍仅为 Npcap。
- 高 PPS 采样：`TrafficService` 用采样前 `wire_packets` 秒级增量算 PPS，超过 20 万启用 1/2/4/8/16 采样，命中包字节乘 factor、包计数不放大；`TrafficStatusDto.sampled` 置真，流量页显示采样估算警示与 `PPS ~`；回落到阈值/清空/停止恢复精确。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-013](../../invariants.md) —— 流量统计唯一口径为 Npcap 包头解析，禁止在 ETW 流路径累加字节。
- [INV-014](../../invariants.md) —— 流量统计只解析包头不读取载荷，无法归属的流量必须归入 `unattributed`，不得伪造 PID。
- [INV-023](../../invariants.md) —— 高 PPS 采样以采样前 PPS 决策，采样字节按 factor 放大且必须界面标注估算。

## 9. 设计理由

- [流量统计唯一口径使用Npcap](../../decisions/流量统计唯一口径使用Npcap.md) —— 字节与包计数只来自 Npcap，ETW 只给 IDS/事件链供流。
- [流量累计写入SQLite而曲线仅驻留内存](../../decisions/流量累计写入SQLite而曲线仅驻留内存.md) —— 累计跨重启保留，10 分钟曲线重启/清空重置。
- [流量归属基于本地端口表](decisions/流量归属基于本地端口表.md) —— 无 ETW 也能归属，未知包明确标为未归属。
- [高PPS采样以估算为准并明确标注](decisions/高PPS采样以估算为准并明确标注.md) —— 阈值采样避免 CPU/丢包风暴，界面如实标注估算。

## 10. 已知坑点

- [Npcap设备flags常量与实机相反](pitfalls/Npcap设备flags常量与实机相反.md) —— `PCAP_IF_LOOPBACK=0x1`、`PCAP_IF_UP=0x2`，常量颠倒会把真实网卡全部过滤掉。
- [采样后的PPS不能反推采样因子](pitfalls/采样后的PPS不能反推采样因子.md) —— 必须用采样前捕获包数计算 PPS，否则采样会周期性振荡。
