# 独立 DNS 监控（DNS 绕过计数 + TTL 追踪）

- 最后校验：2027-01-01（@ `master`）
- 状态：已上线（默认关闭，显式开启）

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：用户在“防护 → 局域网与安全 → DNS 安全”或健康度页显式开启独立 DNS 监控后，在 DNS 安全页统计条查看绕过次数、最近目标、TTL 域名/短 TTL/可疑 TTL 数量，并在“DNS 监控设置”面板调整最大记录数量。
- 解决的问题：补齐原 C# 6.0/6.5 的 DNS 绕过检测与 DNS TTL 追踪能力，同时避免默认常驻抓包与额外隐私面。
- 成功标准：默认关闭时零抓包、零线程；开启后使用独立 Npcap 会话（UDP/TCP 53/853 过滤）解析报文头/UDP53 DNS 响应元数据（域名、QTYPE、A/AAAA 最小 TTL），不保存原始报文与载荷；TTL 域名默认上限 512，可在 16–10000 间配置并在超限时淘汰最久未出现项；Npcap 缺失或抓包失败时降级为状态/日志；不改变流量统计口径。

## 2. 入口与调用链

- 纯逻辑 crate：`crates/dnsmon/src/bypass.rs:BypassDetector` 按出站端口 53/853 且远端 IP 不在系统 DNS 列表判定绕过；`crates/dnsmon/src/system_dns.rs:system_dns_servers` 通过 GetAdaptersAddresses/GetNetworkParams 枚举并缓存 1 分钟（可注入测试列表）；`crates/dnsmon/src/dns.rs:parse_dns_response` 只接受 UDP/53 且 QR=1 响应，解析 QNAME/QTYPE 与 A/AAAA 最小 TTL（有压缩指针/长度/步数上限，不解析 TCP DNS 与 CNAME 语义）；`crates/dnsmon/src/ttl.rs:TtlTracker` 维护可配置域名上限（默认 `MAX_DOMAINS`=512，`with_max_domains`/`set_max_domains`，调低时立即淘汰最久未出现域名）、30 分钟窗口、短 TTL <=60s、suspicious = short && (IP 变化 || max-min>=60)；`crates/contracts/src/dnsmon.rs:clamp_dns_monitor_max_records` 把最大记录数量限制在 16–10000；`crates/dnsmon/src/frame.rs:parse_frame` 解析 Ethernet/VLAN/raw IP 的 UDP/TCP 53/853 元数据并喂给绕过与 TTL（跳过回环，拒绝分片）。
- 服务：`crates/svc/src/dns_monitor.rs:DnsMonitorService` 从 `%ProgramData%\WinAppGuard\dns-monitor\state.json` 读取设置（`enabled` 默认 false，`maxRecords` 默认 512 且旧文件缺字段时按默认值补齐），启用时打开活动非回环网卡独立 `NpcapSession`（BPF `(udp and (port 53 or port 853)) or (tcp and (port 53 or port 853))`，snaplen 1024，100ms 超时），采集线程解析帧后更新内存统计；`configure` 接受可选 `enabled` 与 `maxRecords`，最大记录数量经 `clamp_dns_monitor_max_records` 规范化后持久化并调用 `TtlTracker::set_max_domains` 即时裁剪；维护线程清理 30 分钟窗口过期项；不写 WFP，不持久化报文；`DnsMonitorService::clear_data` 重置绕过计数并清空 TTL 聚合，保留设置。
- 模块/路由/状态：`DnsMonitorModule`（order 45）由 `crates/svc/src/builtin.rs` 导出并在 `crates/svc/src/runtime.rs` 注册到 `ServiceShared.dns_monitor`；`crates/svc/src/router.rs` 注册 `query.dns-monitor`（Read）与 `write.dns-monitor.configure`（Write，需提权或受保护模式所有者签名），`DnsMonitorConfigureRequest` 支持 `enabled` 与 `maxRecords` 可选字段，并在 `StatusPayload` 输出 `dns_monitor_enabled/collecting`、`dns_bypass_*`、`dns_ttl_*`。
- 界面：`crates/ui/src/app/pages/lan_security.rs:dns_security_section` 不再单独渲染监控信息面板，DNS 安全顶部 `design::stats_strip` 经 `dns_monitor_stat_cells` 合并展示 DNS 监控、采集、Npcap、DNS 绕过、TTL 域名、短 TTL、可疑 TTL 与可选最近 DNS 绕过目标；采集显示“采集中/未采集”，各指标带 `Tip::LanSecurityStatus`/`DnsMonitorSwitch`/`DnsMonitorCollecting`/`DnsBypass`/`DnsTtl` 等 tooltip 说明状态与监控开关相互独立；“DNS 监控设置”面板放置“启用独立 DNS 监控”复选框与“最大记录数量”数值框，复选框勾选后经 `design::confirm_popup_state` 气泡确认再发送开启命令，最大记录数量改动经 `schedule_auto_save` 发送 `write.dns-monitor.configure`；DNS 安全页不显示“已信任 / 学习到的域名”行与清空事件左侧事件数量；健康度页不单独占面板，指标由 `crates/ui/src/app/labels.rs:dns_monitor_detail_text` 并入“功能总控”表 `dns-monitor` 行详情；`RefreshTask::DnsMonitor` 5000ms 仅在这些页面可见时刷新。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/dnsmon.rs` | IPC DTO | `DnsMonitorSettingsDto`、`DnsMonitorStatusDto`、`DnsMonitorView`、`DnsMonitorConfigureRequest`、`clamp_dns_monitor_max_records` | `enabled` 默认 false，`maxRecords` 默认 512 并限制在 16–10000，字段 serde 默认兼容旧服务 |
| `crates/contracts/src/commands.rs` | 命令声明 | `QUERY_DNS_MONITOR`、`CONFIGURE_DNS_MONITOR` | 权限 Read/Write |
| `crates/contracts/src/protocol.rs` | 状态扩展 | `StatusPayload.dns_*` | 旧服务缺字段 serde 默认 |
| `crates/dnsmon/src/bypass.rs` | 绕过检测 | `BypassDetector`、`FlowObservation` | 只使用元数据，不解析载荷 |
| `crates/dnsmon/src/system_dns.rs` | 系统 DNS 枚举 | `system_dns_servers` | GetAdaptersAddresses 回退 GetNetworkParams |
| `crates/dnsmon/src/dns.rs` | DNS 响应解析 | `parse_dns_response` | 仅 UDP/53 QR=1；安全上限 |
| `crates/dnsmon/src/ttl.rs` | TTL 聚合 | `TtlTracker`、`with_max_domains`、`set_max_domains` | 默认 512 域可配置、超限淘汰最久未出现、30min 窗口、短/可疑判定 |
| `crates/dnsmon/src/frame.rs` | 帧解析 | `parse_frame`、`observe_frame` | Ethernet/VLAN/raw，不保留原始帧 |
| `crates/svc/src/dns_monitor.rs` | 服务/模块 | `DnsMonitorService`、`configure`、`DnsMonitorService::clear_data`、`DnsMonitorModule` | order 45，独立 Npcap 会话，默认关闭；持久化开关与最大记录数量；清理统计保留设置 |
| `crates/svc/src/module.rs` | 共享上下文 | `ServiceShared.dns_monitor` | 新增字段 |
| `crates/svc/src/runtime.rs` | 模块注册 | `DnsMonitorModule::with_service` | 模块总数 18 |
| `crates/svc/src/router.rs` | 命令路由/状态 | `register_dns_monitor_handlers` | 写命令需提权或受保护模式所有者签名 |
| `crates/ui/src/app/pages/lan_security.rs` | DNS 安全子页入口 | `dns_security_section`、`dns_monitor_stat_cells` | 统计指标并入 DNS 安全统计条，设置面板含启用确认与最大记录数量 |
| `crates/ui/src/design.rs` | 气泡确认组件 | `confirm_popup`、`confirm_popup_state`、`chip_button` | 复选框启用确认并在取消/点外部时恢复状态；`chip_button` 为可点击标签 |
| `crates/ui/src/app/pages/health.rs` | 健康度统计 | `health_page` | 独立 DNS 监控的绕过与 TTL 指标并入功能总控表详情 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::DnsMonitor` | 5000ms，按页面可见触发 |

## 4. 数据流 / 关键流程

1. 服务启动 `DnsMonitorModule`：默认关闭时不启动抓包线程；从 `%ProgramData%\WinAppGuard\dns-monitor\state.json` 恢复设置。
2. 用户勾选启用后在气泡中确认，`write.dns-monitor.configure` 持久化设置并启动独立 Npcap 会话；修改“最大记录数量”发送同一命令的 `maxRecords`，服务端规范化后立即裁剪 TTL 聚合器。
3. 抓包线程解析帧：旁路判断 DNS 绕过并更新计数/最近远端/时间；UDP/53 响应解析出域名与最小 TTL 进入 TTL 追踪器（30 分钟窗口）。
4. 界面轮询 `query.dns-monitor` 把状态与计数并入 DNS 安全统计条展示，并据此回填最大记录数量输入框；`status` 也汇总这些字段到健康度页。

## 5. 对外接口

- IPC：`query.dns-monitor` → `DnsMonitorView`；`write.dns-monitor.configure`（`enabled: Option<bool>`、`maxRecords: Option<u32>`，缺省字段不修改）→ `DnsMonitorView`。
- 状态数据：`%ProgramData%\WinAppGuard\dns-monitor\state.json` schema 1（`settings.enabled` 与 `settings.maxRecords`，旧文件缺 `maxRecords` 时按 512 补齐）；统计计数在内存，重启归零，不落盘、不保存原始报文。
- 测试入口：`ingest_frame_for_test`、`observe_bypass_for_test`、`set_system_dns_for_test`、`prune_ttl_for_test`。

## 6. 配置与依赖

- 环境变量沿用 `WAG_SERVICE_DATA_DIR`。
- 运行时依赖 Npcap 动态加载；缺失时 `npcap_available=false` 且 `last_error` 非空，不崩溃。系统 DNS 枚举使用 Windows IpHelper，不联网。

## 7. 已知限制与注意事项

- 仅解析 UDP/53 响应（不解析 TCP DNS、不解析 CNAME 链、不做 DoH/DoT 内容解析）；加密 DNS 只可能作为端口 853 绕过元数据计数。
- TTL 域名记录只存在内存并按 30 分钟窗口清理；最大记录数量范围 16–10000，默认 512，调低上限时立即淘汰最久未出现的域名。
- 绕过判定依赖系统 DNS 缓存（1 分钟刷新）与出站端口元数据，可能对系统 DNS 列表变化存在短暂延迟。
- 抓包只读取协议头与 DNS 元数据字段（域名/TTL/IP），不保存原始报文；该模块独立于流量统计，不参与流量字节累计。
- Npcap 不可用时开启仍保持启用状态但有明确错误提示；服务停止/关闭不残留抓包会话。
- 测试数据清理命令调用 `DnsMonitorService::clear_data` 清空内存绕过计数与 TTL 聚合，不改变启用设置与最大记录数量，详见 [测试数据清理](../测试数据清理/测试数据清理.md)。


- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-014](../../invariants.md) —— 流量统计仅解析包头不读载荷；DNS TTL 作为独立可选模块单独说明边界，不改变流量统计口径。
- [INV-017](../../invariants.md) —— 检测默认关闭、只解析协议元数据、Npcap 缺失降级。
- [INV-028](../../invariants.md) —— 独立 DNS 监控默认关闭且不与流量统计混用；仅解析元数据、不落原始报文；写命令需提权或受保护模式所有者签名。

## 9. 设计理由

- [独立DNS监控默认关闭且与流量统计分离](decisions/独立DNS监控默认关闭且与流量统计分离.md) —— 用户选择默认关闭、显式开启的隐私边界；独立会话避免改变流量统计唯一口径。

## 10. 已知坑点

- [DNS监控与流量统计边界](pitfalls/DNS监控与流量统计边界.md) —— 不得把 DNS 监控的解析/计数并入流量统计口径或持久化原始报文。
