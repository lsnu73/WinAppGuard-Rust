# 本机配置完整性

- 最后校验：2026-12-17（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机用户、管理员。
- 使用场景：服务只读采集 hosts、WinINET 代理/PAC、WinHTTP、组策略代理与 DNS 服务器配置，首次采集建立基线，之后每 30 秒比较一次，记录变化事件；用户可在防护页查看基线差异、事件列表，重新采基线或清空事件。
- 解决的问题：hosts 或代理被静默修改可能劫持流量；只告警不自动回滚，避免覆盖企业策略或用户有意配置；事件与基线需要持久化以便重启后仍可查看。
- 成功标准：首次采集自动建立基线且不告警；配置变化产生带旧值/新值的事件；10 分钟冷却避免重复刷屏；服务重启后基线、当前值与事件保留；清空事件与重新采基线立即可见。

## 2. 入口与调用链

- 采集：`crates/configguard/src/lib.rs:collect_snapshot` 只读获取 hosts 归一化内容、HKEY_USERS 下各用户代理/PAC、HKLM WinHTTP、HKLM 组策略与 Tcpip 接口 NameServer/DhcpNameServer；`normalize_hosts` 去注释、校验 IP、名称小写排序去重。
- 分析：`crates/configguard/src/lib.rs:ConfigAnalyzer` 维护基线、上次观察值 `observed` 与按 `kind|scope` 的 10 分钟告警冷却；首次 `compare` 建立基线不产生事件；已有基线时只对与 `observed` 不同的值生成 `ConfigChange`，新增的非默认项生成新增事件，消失的键只从 observed 移除不告警。
- 服务：`crates/svc/src/config_integrity.rs:ConfigIntegrityService` 用 `JsonStateFile<ConfigState>` 持久化 config/state.json schema 1，用 `JsonlEventLog<ConfigEventDto>` 持久化 config/events.jsonl；内存事件最多 500 条；`start()` 加载状态/事件、立即采集一次并启动每 30 秒循环线程；`stop()` 保存状态并停止线程。
- 模块与命令：`crates/svc/src/builtin.rs:ConfigIntegrityModule`（order 50，P3 在其后增加 order 60 的流量模块）启停服务；`crates/svc/src/router.rs:register_record_handlers` 注册 `query.config-integrity`（Read）、`write.config-integrity.clear`（Write）、`write.config-integrity.rebaseline`（Write）。
- 界面：`crates/ui/src/app.rs:protection_page` 默认在 `ProtectionTab::ConfigIntegrity` 子页签展示，通过 `spawn_config_query` 查询基线状态、项表与事件表；重新采基线与带确认的清空事件经提权写路径发送；P5/P6 的反扫描与局域网子页签共享该防护页但不影响配置完整性采集与状态文件。
- 单测入口：`ConfigIntegrityService::collect_once_for_test` 可在不启动线程的情况下验证采集、变化事件、持久化与清空。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/configguard/src/lib.rs` | 配置采集与分析纯库 | `collect_snapshot`、`normalize_hosts`、`ConfigAnalyzer`、`ConfigState` | 只读注册表/文件；无 WFP/网络依赖 |
| `crates/svc/src/config_integrity.rs` | 服务侧基线服务与持久化 | `ConfigIntegrityService::start`、`query`、`rebaseline`、`clear_events` | 状态 JSON + 事件 JSONL |
| `crates/svc/src/builtin.rs` | 服务模块适配 | `ConfigIntegrityModule` | order 50，不可重启 |
| `crates/svc/src/router.rs` | IPC 命令注册与权限 | `register_record_handlers` | 写命令需提权，读命令交互用户可读 |
| `crates/contracts/src/records.rs` | 配置完整性 DTO | `ConfigIntegrityView`、`ConfigItemDto`、`ConfigEventDto` | camelCase 线格式 |
| `crates/ui/src/app.rs` | 防护页展示与操作 | `protection_page`、`spawn_config_query` | 写操作经 UAC 助手 |

## 4. 数据流 / 关键流程

1. 服务启动时 `ConfigIntegrityModule` 调 `ConfigIntegrityService::start`，加载 config/state.json 与 config/events.jsonl。
2. 立即 `collect_snapshot` 并 `analyzer.compare`：无基线则保存首个基线；有基线则输出变化，追加事件到 JSONL 并保存状态。
3. 后台线程周期重复采集比较，变化时通知日志并落盘；服务停止时保存最新状态。
4. 界面 `query.config-integrity` 读取状态、配置项和最近 500 条事件；`rebaseline` 把当前快照设为基线；`clear` 清空事件日志与内存事件。

## 5. 对外接口

- IPC 命令：`query.config-integrity`、`write.config-integrity.clear`、`write.config-integrity.rebaseline`。
- Rust 库：`configguard::collect_snapshot`、`ConfigAnalyzer`、`normalize_hosts`；`ConfigIntegrityService` 供服务模块与路由使用。
- 数据文件：<服务数据目录>/config/state.json 与 config/events.jsonl。

## 6. 配置与依赖

- 环境变量：`SystemRoot` 用于定位 hosts 文件，缺失回退 `C:\Windows`；其余沿用服务数据目录环境变量。
- 第三方：无外部网络服务；Windows API 使用注册表只读查询；无 SQLite/WFP 依赖。
- 数据表：无；基线状态用 `JsonStateFile` schema 1，事件按行追加到 JSONL。

## 7. 已知限制与注意事项

- `ConfigState.baseline_unix_ms` 通过 serde 别名兼容旧 C# `baselineUtc` ISO 时间字符串；仅在基线/观察状态相对 `last_persisted` 变化时才保存，停止时无变化不重复写盘。

- 只告警不自动回滚；用户或企业策略修改 hosts/代理后需自行确认或通过“重新采基线”接受当前配置。
- 服务模块顺序中 traffic(60) 位于本模块之后，P4–P6 的 new-program-guard(70)/antiscan(80)/lan(90) 依次位于流量模块之后，配置完整性停止或失败不影响控制面与其他模块；界面防护页配置完整性刷新任务间隔仍为 3000ms。
- DNS 服务器采集来自 TCP/IP 接口注册表键，未按物理网卡过滤 VPN/虚拟网卡，可能包含虚拟接口项；不同接口以 GUID 作为稳定 scope。
- WinINET 代理按已加载用户 hive 的 SID 作为 scope；离线未加载的用户配置不会被采集。
- 事件文件当前不按日期裁剪，仅由界面清空与内存 500 条上限约束；旧事件仍保留在 JSONL 文件中供重启恢复读取最近 500 条。

- P7–P9 模块顺序变化后 `ConfigIntegrityModule` 仍为 order 50，后续检测/安全模块独立失败隔离；配置完整性仍只读只告警，不读取受保护密钥。
- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-012](../../invariants.md) —— 本机配置完整性只读采集、只告警不自动回滚，基线只能通过显式重采命令更新。

## 9. 设计理由

- [本机配置完整性只告警不回滚](../../decisions/本机配置完整性只告警不回滚.md) —— 配置可能是用户或企业有意设置，自动回滚风险大于收益。

## 10. 已知坑点

- 空 —— 本功能暂无专属坑点记录。
