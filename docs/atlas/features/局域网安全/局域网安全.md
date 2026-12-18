# 局域网安全

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：在防护页“局域网与安全”子页开启监控后，查看局域网设备与厂商、网关/DHCP 服务器、ARP/DHCP、IPv6 邻居发现/DHCPv6、DNS 安全、LLMNR/NBNS/mDNS 名称解析事件，管理信任列表（IP/MAC）、后台主动扫描、重置基线、临时封禁与清空事件。
- 解决的问题：局域网二层欺骗与异常 DHCP/DNS 服务器往往缺少可见性；设备表不能无限增长；告警需要冷却与信任过滤；临时封禁必须可过期且不落盘为持久 WFP 对象；未来 P7 需要统一的信任地址查询接口。
- 成功标准：默认关闭不抓包；开启且 Npcap 可用时解析相关帧并产生分类事件与设备表（上限 512）；trusted 来源抑制告警；基线/信任只能由显式命令修改；DHCP 自动封禁可配置且受信任/上限约束；状态与事件持久化、服务重启恢复设备/信任/未到期封禁，停止清除动态过滤器。

## 2. 入口与调用链

- 纯分析库：`crates/lan/src/analyzer.rs:LanAnalyzer::observe_frame` 解析 Ethernet/VLAN/ARP/IPv4/IPv6/ICMPv6 RA/NS/NA/UDP（DHCPv4、DHCPv6、DNS、LLMNR、NBNS、mDNS）并返回 `LanEventDraft`；四类分析器覆盖 ARP 映射冲突与 DHCP 非基线服务器/网关、新 RA/NA 冲突/DHCPv6 非基线服务器、非信任 DNS 应答与答案变化、名称解析冲突；统一 60 秒冷却、trusted 抑制、`reset_baseline` 只清基线与冷却。
- 设备表与工具：`LanAnalyzer::add_device`/`devices`/`load_devices` 维护有界设备表（按 MAC/IP 合并更新、上限 512 淘汰最旧、`crates/lan/src/vendor.rs:vendor_for_mac` 映射 OUI 厂商）；`crates/lan/src/neighbor.rs:arp_cache_entries` 读取 IPv4 邻居表；`crates/lan/src/environment.rs:is_virtual_adapter` 排除虚拟网卡（Hyper-V/vEthernet/VMware/VirtualBox/WSL/Docker/loopback/Bluetooth/Npcap Loopback，VPN 保留），`snapshot_environment` 枚举网关/DHCP 服务器/DNS/租期/MAC（只读）；`crates/lan/src/scan.rs:scan_lan`/`enumerate_hosts` 按适配器掩码有界枚举（每适配器 1024 上限，跳过网络/广播/自身），250ms ICMP 探测并发 32 并读 ARP 表、尽力解析 NetBIOS 名称；`LanAnalyzer::is_trusted` 提供信任查询。
- 服务抓包：`crates/svc/src/lan.rs:LanService::start` 在启用时检查 `npcap::npcap_info`，通过 `NpcapSession::open` 为活动非回环且非虚拟网卡打开 ARP/ICMPv6/DHCP/DNS/mDNS/LLMNR 等 UDP 端口的 BPF 会话；LanView 输出 gateways/dhcp_servers 与 devices[].trusted；trusted 按 IP/MAC 匹配，受信任 MAC 抑制 DHCP 自动封禁；维护线程每 60s 刷新环境快照并修剪运行时字典；线程循环 `next_packet` → `observe_frame`，草稿转 `LanEventDto` 入库并裁剪保留期/1000 条上限。
- 自动封禁：`category=="dhcp"` 且 `settings.auto_block_dhcp` 且来源非 trusted、无现有封禁、封禁数 <32 时创建默认 10 分钟封禁，并尝试调用 `WfpEngine::add_inbound_ip_block("LanBlock", ...)` 写入动态入站过滤器；维护线程每秒清理过期封禁并删除对应 WFP key、每 5 秒保存状态。
- 持久化与恢复：状态存 %ProgramData%\WinAppGuard\lan\state.json schema 1（settings/trusted/events/blocks/devices）；启动加载并 `load_devices`/`set_trusted`，恢复未到期封禁；停止关闭动态引擎并保存，过滤器自动撤销。
- IPC 与界面：`crates/svc/src/builtin.rs:LanModule`（order 90）启停服务；`crates/svc/src/router.rs` 注册 `query.lan`、`lan.scan`、`lan.scan.stop`、`write.lan.configure/clear/trust/untrust/block/reset-baseline`，以及 `query.dns-security`/`write.dns-security.clear`、`query.ipv6-security`/`write.ipv6-security.clear/trust/reset-baseline/block`、`query.name-resolution`/`write.name-resolution.clear`；`crates/ui/src/app.rs:protection_page` 内 `Lan` 子页及 `LanSubTab { Devices, Ipv6, DnsSecurity, NameResolution }` 通过 `spawn_lan_query`/`spawn_ipv6_query`/`spawn_dns_security_query`/`spawn_name_resolution_query`（`RefreshTask::Lan` 2000ms）刷新。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/security.rs` | IPC DTO | `LanView`、`LanSettingsDto`、`LanDeviceDto`、`LanEventDto`、`SecurityView`、`LanBlockRequest` | 分类安全视图共用 |
| `crates/contracts/src/commands.rs` | 命令声明 | `QUERY_LAN`、`SCAN_LAN`、`TRUST_LAN`、`QUERY_IPV6_SECURITY`、`QUERY_NAME_RESOLUTION` | 共 18 条命令 |
| `crates/lan/src/analyzer.rs` | 局域网帧分析 | `LanAnalyzer`、`LanDevice`、`LanEventDraft`、`observe_frame` | 四类分析器、设备表、信任基线 |
| `crates/lan/src/packet.rs` | 协议头解析 | 帧/ARP/DHCP/DHCPv6/DNS/NBNS 解析函数 | 截断/非法帧安全跳过 |
| `crates/lan/src/vendor.rs` | OUI 厂商映射 | `vendor_for_mac` | 未知返回 Unknown |
| `crates/lan/src/neighbor.rs` | 系统邻居表 | `arp_cache_entries` | GetIpNetTable，失败返回空 |
| `crates/lan/src/environment.rs` | 虚拟网卡过滤与网关/DHCP 环境快照 | `is_virtual_adapter`、`snapshot_environment` | IpHelper + ARP 缓存，纯只读 |
| `crates/lan/src/scan.rs` | 有界主动扫描 | `scan_lan`、`enumerate_hosts` | ICMP/ARP/NetBIOS，可停止与测试注入 |
| `crates/svc/src/lan.rs` | 局域网服务 | `LanService`、`security_view`、`clear_category`、`trust_ipv6` | 抓包线程、保留期、封禁恢复 |
| `crates/svc/src/builtin.rs` | 模块适配 | `LanModule` | order 90 |
| `crates/svc/src/router.rs` | IPC 路由 | `QUERY_LAN`、`BLOCK_LAN_DHCP`、`QUERY_DNS_SECURITY`、`QUERY_NAME_RESOLUTION` | 写命令需提权 |
| `crates/wfp/src/engine.rs` | 入站临时封禁 | `add_inbound_ip_block`、`inbound_ip_filter_key` | 动态会话，非持久 |
| `crates/ui/src/app.rs` | 防护页局域网子页 | `protection_page`、`lan_section`、`lan_devices_section`、`spawn_lan_tab_query` | 四个子页签 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::Lan` | 2000ms 节流 |

## 4. 数据流 / 关键流程

1. 服务启动 `LanModule` → `LanService::start`：默认关闭不启动线程；加载状态文件恢复设置、信任列表、事件、封禁与设备表；若启用则检查 Npcap、打开抓包与维护线程并恢复未到期动态封禁。
2. 网卡线程收到帧后交给 `LanAnalyzer::observe_frame`，更新设备表并返回草稿事件；服务过滤/转换后追加事件，按保留天数与 1000 条上限裁剪；命中 DHCP 自动封禁条件时写入封禁并尝试写动态入站过滤。
3. 界面按子页签轮询 `query.lan` 或分类安全查询：Devices 显示设备/事件/信任/封禁与扫描；Ipv6/DnsSecurity/NameResolution 通过 `security_view` 按 category 过滤并返回 `SecurityView`。
4. 主动扫描 `lan.scan` 立即返回 `scanning=true`，后台单飞线程执行 `scan_lan`（可注入测试 provider）后合并设备、更新网关/DHCP 快照并持久化；`lan.scan.stop` 取消扫描且不合并半截结果；信任/解除/封禁/重置基线/清空通过提权写命令更新状态与动态过滤器；维护线程到期清理、修剪运行时状态并持久化。

## 5. 对外接口

- IPC 命令（`LanView` 响应）：`query.lan`、`lan.scan`、`lan.scan.stop`、`write.lan.configure`、`write.lan.clear`、`write.lan.trust`、`write.lan.untrust`、`write.lan.block`（`LanBlockRequest`）、`write.lan.reset-baseline`。
- IPC 命令（分类安全）：`query.dns-security` → `SecurityView`，`write.dns-security.clear` → `ClearResult`；`query.ipv6-security` → `SecurityView`，`write.ipv6-security.clear/trust/reset-baseline/block` → `SecurityView`；`query.name-resolution` → `SecurityView`，`write.name-resolution.clear` → `ClearResult`。
- Rust 库：`lan` crate 提供 `LanAnalyzer`、`LanDevice`、`LanEventDraft`、`vendor_for_mac`、`arp_cache_entries`；`LanAnalyzer::is_trusted` 为 P7 预留。
- 数据：%ProgramData%\WinAppGuard\lan\state.json schema 1；损坏由 `JsonStateFile` 备份重建。

## 6. 配置与依赖

- 环境变量：沿用 `WAG_SERVICE_DATA_DIR` 覆盖服务数据目录。
- 第三方：Npcap 动态加载与 `NpcapSession` 抓包；Windows IpHelper（ARP 表、链路适配器与 IP 地址枚举）；WFP 动态会话。
- 数据表：无 SQLite 表；局域网设置/设备/事件/信任/封禁保存于状态 JSON。

## 7. 已知限制与注意事项

- 旧 C# `%ProgramData%\WinAppGuard\lan\state.json`（`trustedDevices`/`trustedDnsServers`/`dhcpBlockEnabled`/`*Utc` 设备与封禁字段）由 `load_legacy_csharp_state` 转换读取；无变化时启动/停止不覆盖旧只读文件。

- 默认关闭，不占用抓包线程；只解析协议头与必要字段，不读取 TCP 载荷；非 Ethernet 链路、未知协议或截断帧安全跳过。
- 本地地址信任判定当前通过 GetAdaptersInfo 获取 IPv4 与 MAC 并固定包含 loopback，未枚举本机 IPv6 适配器地址；`arp_cache_entries` 仅返回 IPv4 ARP 表；主动扫描仅覆盖非虚拟 IPv4 网卡，最多 1024 主机/适配器，不抓包不落库；扫描在后台单飞执行，调用方需轮询 `scanning`。
- 设备表按同 IP 不同 MAC 时更新 MAC；保留期裁剪与事件上限同时生效；WFP 写入失败只记录日志，封禁记录仍保留并在到期时清理。
- 分类安全视图的 trusted 列表包含用户信任项与分析器学习到的服务器地址；`write.lan.clear` 只清事件，`clear_category` 同时清理该类事件与封禁；重置基线保留设备表与信任列表。

- 6.x 补齐：虚拟网卡过滤、网关/DHCP 环境快照、设备/网关/DHCP trusted 标记与后台主动扫描；LanView 新字段 serde 默认兼容旧消费方。
- P7–P9 变化：`LanService::is_trusted` 供网络检测过滤受信任来源；`LanModule` order 90，后续模块（network-block 95 / first-request-guard 97 / ids 100 / network 110 / incidents 115）不改变局域网状态与动态过滤器清理语义。
- 运行时字典有界/TTL：`LanAnalyzer` 对 arp/na 绑定、DNS/名称解析映射、hostname hints、cooldowns 记录最近时间，`prune_runtime_state(now)` 清理 30 分钟过期项并按 4096 上限淘汰最旧，集合有单条上限；`LanService` 维护线程每 60 秒调用一次，保留 devices/trusted/关键基线，`reset_baseline` 才清基线。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-016](../../invariants.md) —— 局域网临时封禁只用动态 WFP 会话与非持久过滤器，服务停止撤销，重启仅恢复未到期记录。
- [INV-017](../../invariants.md) —— 局域网检测默认关闭、只解析头不读载荷，Npcap 缺失/权限失败降级；只告警/临时阻断，不修改系统网络配置，基线与信任仅显式命令修改。
- [INV-030](../../invariants.md) —— 主动扫描后台单飞可停止、虚拟网卡过滤、网关/DHCP 只读快照与 trusted/MAC 信任抑制。
- [INV-025](../../invariants.md) —— 运行时观察字典 30 分钟 TTL + 上限清理仅作用于运行状态，不清设备/信任/关键基线。
- [INV-008](../../invariants.md) —— 局域网与分类安全写命令需提权客户端，服务端按令牌判定。

## 9. 设计理由

- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 检测服务独立会话与生命周期，不耦合流量统计线程，默认关闭控制常驻开销。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 相关临时封禁写入同样由服务端提权路径编排。
- [局域网简化点主动扫描后台化与虚拟网卡过滤](decisions/局域网简化点主动扫描后台化与虚拟网卡过滤.md) —— 虚拟网卡统一过滤、网关/DHCP 只读快照与后台单飞可停止主动扫描。

## 10. 已知坑点

- [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md) —— WFP 过滤规格必须允许与地址族一致的入站层，否则 `validate_spec` 会拒绝入站封禁。
