# 网络检测

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线

## 1. 业务需求

- 使用角色：本机桌面用户、管理员。
- 使用场景：在“网络检测”页启用 Suricata 被动检测，查看规则档位/分类、告警列表与置信度，标记已读/清空告警，并按告警手动临时封禁远端（IP/IP+端口/连接）与解除。
- 解决的问题：需要复用外部 Suricata/eve.json 规则生态但不能让外部子进程拖垮服务或默认常驻；告警噪声与误封需要分类、冷却、信任过滤与手动处置。
- 成功标准：默认关闭；启用且存在 Suricata/规则时启动子进程并增量读取 eve.json 生成告警；缺 exe/规则/网卡时记录 `last_error` 降级；告警可确认/清空持久化；手动封禁走动态 WFP 会话、到期/解除/停止自动清除。

## 2. 入口与调用链

- 规则准备：`crates/svc/src/network_detect.rs:NetworkDetectionService::start` 查找 `WAG_SURICATA_EXE`、服务数据目录下 `network-detection/suricata/suricata.exe`、`Program Files/Suricata/suricata.exe`；按设置档位调用 `netdetect::build_rules_plan` 拼接规则，`write_active_rules` 原子写 `active.rules`，`render_suricata_yaml` 生成配置；设备优先用设置中的 Npcap 设备，不可用时回退首个活动非回环设备并记录 `capture_device_fallback/note`。
- 子进程与 eve：`NetworkDetectionService` 启动 Suricata 子进程与轮询线程，调用 `crates/netdetect/src/eve.rs:read_eve_new` 按文件偏移读取新增完整行；`parse_eve_line` 解析 alert 事件的 SID/签名/严重度/分类/五元组/证据；按本地 TCP 表归因 PID/路径，跳过 trusted（`LanService::is_trusted`）与同键 60 秒冷却，生成 `NetworkAlertDto`（置信度由严重度与归因确定，`rule_category` 由 `rule_category_for` 推断）写入状态。
- 持久化与生命周期：状态 network-detection/state.json schema 1 保存设置、告警、计数；告警上限 1000 并按 `retentionDays` 裁剪；停止/重配时 kill/wait 子进程并停止轮询线程；缺失组件只记录 `last_error` 不中断服务。
- 封禁：`crates/svc/src/network_block.rs:NetworkBlockService` 用 `netdetect::validate_network_block` 校验 kind（`ip`/`ip-port`/`connection`）与目标，内存保存封禁（最多 200、TTL 1–60 分钟），通过动态 `WfpEngine` 写非持久出站 Block 过滤器（无协议时拆 TCP/UDP 两条）；到期维护线程自动释放，服务停止自动清空。
- IPC/界面/CLI：`crates/svc/src/router.rs` 注册 `query.network-detection`（Read）、`write.network-detection.configure/ack/clear/block/release/release-all`（Write）、`alert.network.ack/ack-all/clear`（Alert）；`crates/ui/src/app.rs` 的 `network_detection_page` 以 `RefreshTask::NetworkDetection` 2s 刷新；CLI `--network-status/--network-alerts/--network-ack/--network-clear/--network-block/--network-unblock/--network-unblock-all/--network-set-adapter/--network-set-categories` 复用同一命令。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/contracts/src/network.rs` | 网络检测 DTO 与请求 | `NetworkDetectionSettingsDto`、`NetworkAlertDto`、`NetworkDetectionView`、`NetworkRequest` | 8 分类常量与默认类别 |
| `crates/netdetect/src/eve.rs` | eve.json 解析与增量读取 | `parse_eve_line`、`read_eve_new`、`EveAlertRecord` | 处理截断/轮转，严重度映射 |
| `crates/netdetect/src/rules.rs` | 规则拼接与配置渲染 | `build_rules_plan`、`write_active_rules`、`render_suricata_yaml` | curated/standard/full |
| `crates/netdetect/src/block.rs` | 封禁目标校验 | `validate_network_block` | 拒绝 loopback/组播/未指定 |
| `crates/svc/src/network_detect.rs` | 网络检测服务 | `NetworkDetectionService`、`NetworkDetectionModule` | Suricata 子进程与状态持久化 |
| `crates/svc/src/network_block.rs` | 共享临时封禁服务 | `NetworkBlockService::add/release/release_all` | 动态 WFP 会话，供 IDS/界面共用 |
| `crates/svc/src/router.rs` | 命令路由 | `register_network_handlers` | alert.* 权限分流 |
| `crates/ui/src/app.rs` | 网络检测页 | `network_detection_page` | 分类/置信度筛选、封禁列表 |
| `crates/ui/src/cli.rs` | CLI 网络命令 | `CliCommand`、`run` | JSON/表格输出 |

## 4. 数据流 / 关键流程

1. 服务启动 `NetworkDetectionModule`：默认 disabled 不启动任何子进程/线程；加载状态文件。
2. 配置启用后准备规则与 yaml；若 Suricata/规则/设备缺失写入 `last_error` 并停止启动流程；否则启动子进程与 eve 轮询线程。
3. eve 新增行解析为告警，归因/信任/冷却过滤后入库并裁剪；重配切换档位/分类时停止旧子进程重启准备。
4. 用户在页面/CLI 确认/清空告警或按告警封禁/解除；告警与封禁状态分别保存于状态 JSON 与内存动态会话，服务停后过滤器清空。

## 5. 对外接口

- IPC：`query.network-detection`、`write.network-detection.configure`、`ack`、`clear`、`block`、`release`、`release-all`、`alert.network.ack`、`alert.network.ack-all`、`alert.network.clear`；响应统一 `NetworkDetectionView`。
- Rust 库：`netdetect::{parse_eve_line, read_eve_new, build_rules_plan, write_active_rules, render_suricata_yaml, validate_network_block, normalize_enabled_categories, rule_category_for}`。
- 数据：network-detection/state.json、`network-detection/suricata/{suricata.yaml,rules/... ,eve.json}`。

## 6. 配置与依赖

- 环境变量：`WAG_SURICATA_EXE` 可覆盖 Suricata 可执行文件路径；沿用 `WAG_SERVICE_DATA_DIR`。
- 第三方：Suricata 8.x 外部子进程（可选，不随仓库分发）；ET Open 规则文件需用户/安装器放置到 rules 目录；Npcap 用于设备枚举。
- 数据表：不使用 SQLite。

## 7. 已知限制与注意事项

- 默认关闭；不随仓库打包 Suricata、ET Open 规则与 ThreatFox dataset（若用户/安装器放置 `threatfox-ips.txt` 与 `threatfox-domains.b64`，规则拼接会自动追加 3 条 dataset 规则）；规则分类在标准档外依赖启发式推断而非 C# 的完整 SID→分类索引；默认精选档分类来自契约 `default_enabled_categories`（含 `other`，与 C# 6.0 排除 `other` 有差异）。
- 被动检测可能看到连接已建立后的流量，手工封禁只影响后续连接；无协议时封禁同时写 TCP/UDP 两条过滤器；`connection` 范围当前按远端目标 `ip-port` 实现，不包含本地端口条件。
- `NetworkBlockService` 不持久化封禁，服务重启即清空（告警保留）；Suricata 子进程缺失/崩溃只降级为 `last_error`，不会自动重试外部引擎（重新保存配置可触发重启）。
- 事件链可收到阻断 telemetry，但网络告警当前不自动注入 IDS（IDS 的 IOC 匹配基于 flow/DNS）。

- ThreatFox dataset 集成：`netdetect::build_threatfox_dataset_rules` 生成 sid 9300001/9300002/9300003 三条规则，`RulesPlan::with_threatfox_datasets` 在 `%ProgramData%\WinAppGuard\threatfox\threatfox-ips.txt` 与 `threatfox-domains.b64` 同时存在时追加并 rule_count+3，缺失时输出注释不报错；`NetworkDetectionService` 构建 active.rules 时自动接入。
## 8. 业务规则

- [INV-021](../../invariants.md) —— 网络检测默认关闭、缺外部组件降级、只解析协议元数据不保存载荷。
- [INV-016](../../invariants.md) —— 手动封禁只使用动态 WFP 会话与非持久过滤器，服务停止自动撤销。
- [INV-025](../../invariants.md) —— ThreatFox dataset 规则仅在 IP/域名文件都存在时追加，缺失不影响基础规则。
- [INV-008](../../invariants.md) —— 网络检测写命令与告警元数据命令按权限失败关闭。

## 9. 设计理由

- [检测模块默认关闭与轮询降级](../../decisions/检测模块默认关闭与轮询降级.md) —— 外部 Suricata 与规则作为可选组件，默认关闭控制内存与进程占用。
- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 独立服务生命周期、互不阻塞。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录；WFP 非管理员降级见 [WFP非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md)。
