# 系统资源清单

- 最后校验：2026-12-26
- 适用项目类型：C 端客户端（桌面 App + Windows 服务）

> 登记本机新增 / 修改 / 占用的全部资源，用于排障、隐私、卸载与迁移；服务端部署归 getting-started。未核实项标 `?`。

## 环境变量

| 变量 | 作用 | 设置方式（安装器 / 运行时 / 手动） | 默认值 | 何时清除 |
|---|---|---|---|---|
| `WAG_SERVICE_DATA_DIR` | 覆盖服务数据根目录，主要供测试隔离 | 运行时读取，手动设置 | `%ProgramData%\WinAppGuard` | 用户删除环境变量时；程序不会写入或清除该变量 |
| `WAG_LOCAL_DATA_DIR` | 覆盖界面数据根目录，主要供测试隔离 | 运行时读取，手动设置 | `%LOCALAPPDATA%\WinAppGuard` | 用户删除环境变量时；程序不会写入或清除该变量 |
| `SystemRoot` | `crates/wfp/src/bin/wfp-smoke.rs` 选默认 `notepad.exe` 目标 | 系统环境变量，手动覆盖 | 系统安装值，代码回退 `C:\Windows` | 系统变量，不归本程序管理 |

## 注册表（仅 Windows）

| 键路径 | 值名 | 作用 | 写入时机 | 卸载是否清除 |
|---|---|---|---|---|
| `HKLM\SYSTEM\CurrentControlSet\Services\WinAppGuardSvc` | 服务默认值 `ImagePath`、`Start`、`Type`、`ErrorControl` 及 `Description` 等 | 注册 Windows 服务，自动启动指向当前 `svc.exe`；描述说明核心防火墙服务用途与停止影响 | 管理员执行 `svc.exe --install-service` 由 `CreateServiceW`/`ChangeServiceConfig2W` 写入；服务启动时 `refresh_service_description` 尽力刷新描述 | 是，`--uninstall-service` 调 `DeleteService` 删除服务项 |
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` | 值名 `WinAppGuard`，数据为 `"<ui.exe 路径>" --autostart` | 当前用户登录后自动启动界面并收进托盘 | 设置页勾选开机自启时由 `reg add` 写入 | 否，当前需在设置页取消或手动删除；卸载服务不清理该值 |

> `--uninstall-service` 默认删除 SCM 服务项、本程序 WFP 持久对象、数据目录与 Run 值；`--keep-data` 保留业务数据但仍删除受保护模式密钥/配置并移除 Run 值。安装器卸载时非静默模式会询问是否同时删除用户数据：选“是”以不带 `--keep-data` 调用，选“否”以 `--keep-data` 调用，静默卸载默认 `--keep-data`。设置页“导出/清理”是运行中导出备份与清理入口，不卸载服务。

## 文件与目录

| 路径 | 内容 | 何时创建 | 是否必须保留 | 卸载 / 退出时是否清除 |
|---|---|---|---|---|
| `%ProgramData%\WinAppGuard\` | 服务数据根目录，含状态与日志子目录 | `StorageModule::start` 调 `ensure_service_dirs`，或 `FileLog::new` 创建日志目录 | 运行日志与后续状态文件需要保留 | 设置页测试数据清理删除生成文件但保留受保护模式与 `winappguard.db*`；其余可手动清理 |
| `%ProgramData%\WinAppGuard\logs\` | 服务按天日志 `service-YYYYMMDD.log` | `FileLog::new("service", ...)` | 排障需要时保留 | 设置页测试数据清理删除日志目录；超过 14 天的日志由 `cleanup_old` 清理 |
| `%LOCALAPPDATA%\WinAppGuard\` | 界面本地数据目录 | `WagApp::new` 调 `ensure_local_dirs` | 设置文件所在目录 | 设置页测试数据清理删除除 `settings.json` 外的条目；其余可手动清理 |
| `%LOCALAPPDATA%\WinAppGuard\downloads\` | 界面下载目录：`emerging.rules.tar.gz` 为 ET Open 规则包缓存，`WinAppGuard-Setup-<version>.exe` 等为软件更新下载的安装包 | 网络检测页点击「自动下载并安装 ET Open 规则」由 `download_et_rules_with_progress` 创建/覆盖；设置页点击「下载版本 vX」成功时由 `download_release_asset` 创建 | 否 | 设置页测试数据清理或手动清理 |
| %LOCALAPPDATA%\WinAppGuard\settings.json | 界面语言、主题模式（auto/light/dark，兼容旧 dark）、IP 归属开关/隐私提示确认标记、关闭行为偏好 `close_action`（`minimize_to_tray`/`close`/`exit_directly`，未设置时询问）、启动权限 `run_as_admin`（默认 false），schema 外壳 JSON；旧新程序提醒/自动阻止字段仅保留反序列化兼容并固定写回 false | 用户在设置页修改、确认退出、导入配置或保存界面设置时写入 | 保留用户偏好 | 否 |
| %LOCALAPPDATA%\WinAppGuard\first-seen-programs.json | 旧版新程序首次/最近联网记录、基线/已知与通知标记；新版本不再读写该文件 | 仅历史版本创建并遗留 | 否，可由用户手动清理或保留参考 | 设置页测试数据清理或手动清理 |
| %LOCALAPPDATA%\WinAppGuard\ui-state.json | 预留的界面状态文件路径 | 当前代码只定义 `AppPaths::ui_state_file`，未写入 | 否（预留） | 尚未创建 |
| %ProgramData%\WinAppGuard\rules-state.json | 规则、分组与到期时间的权威状态，schema 外壳 JSON | `RuleManager` 首次成功写规则或启动清理时由 `JsonStateFile` 创建 | 是，服务重启据此恢复规则 | 设置页测试数据清理或手动清理 |
| %TEMP%\wag-elevated-<pid>-<seq>\ | 提权助手请求与响应 JSON 临时目录 | 界面遇到 `not_elevated` 拉起 UAC 助手时创建 | 否 | 是，助手返回后由界面删除；UAC 失败时尽力删除 |
| %ProgramData%\WinAppGuard\winappguard.db | SQLite 历史库，含审计与 DNS 表 | 服务启动打开历史库时创建；损坏时改名 `.corrupt-<timestamp>` 后重建 | 是，保存审计与 DNS 记录 | 设置页测试数据清理清空表但保留数据库文件；彻底删除需手动清理 |
| %ProgramData%\WinAppGuard\audit-settings.json | 审计/DNS 开关与保留期设置，schema 外壳 JSON | `SettingsStore` 首次保存设置或初始化时创建 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\config\state.json | 本机配置完整性基线与上次观察值，schema 1 | 配置完整性服务首次启动时创建 | 是，服务重启后恢复基线与差异 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\config\events.jsonl | 本机配置完整性变化事件 JSONL，最多读取最近 500 条 | 出现配置变化或新增非默认配置时追加 | 保留历史事件需要 | 否，界面“清空事件”或手动清理 |
| %ProgramData%\WinAppGuard\traffic-settings.json | 流量统计暂停、默认网卡选项、指定设备与统计起点，schema 外壳 JSON | 首次启动流量服务或清空/配置变更时保存 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\antiscan\state.json | 反扫描设置、事件（上限 1000）与未到期封禁记录，schema 1 JSON 外壳 | 反扫描服务启动/配置/事件/封禁变化或维护线程保存时创建 | 是，重启恢复设置与未到期封禁 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\lan\state.json | 局域网安全设置、信任列表、事件（上限 1000）、封禁记录与设备快照，schema 1 JSON 外壳 | 局域网服务启动/事件/信任/封禁/扫描或维护线程保存时创建 | 是，重启恢复设置、信任、设备与未到期封禁 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\dns-monitor\state.json | 独立 DNS 监控启用开关（默认 false）与最大记录数量（默认 512，范围 16–10000），schema 1 JSON 外壳；绕过/TTL 计数只在内存 | DnsMonitorService 首次启动或配置保存时创建 | 是，重启恢复开关与最大记录数量 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\program-profiles.json | 程序画像（路径/首次最近时间/运行次数/子进程/端口/域名/LOLBin 规则，最多 512 条），schema 1；联网权限页用于补充拦截记录画像 | ProcessService 周期保存或停止时保存 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\ids\state.json | IDS 设置、告警（上限 1000）与抑制列表，schema 1 | IDS 服务配置/告警变化或维护保存时创建 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\network-detection\ | 网络检测 `state.json`（含可选 `suricataPath`）、suricata/suricata.yaml、suricata/rules/standard/<category>.rules 与 suricata/eve.json | NetworkDetectionService 启用/配置/运行、规则导入或用户放置规则时创建 | 是（配置/告警/规则） | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\threatfox\full.csv | 用户通过界面导入或手动放置的 ThreatFox IOC 数据 | IDS 页 CSV 导入 `write.ids.import-ioc` 或用户手动放置 | 是（IOC 数据） | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\incident-settings.json | 事件链三条 Story 开关，schema 1 | IncidentService 首次配置或初始化保存 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\first-request-prompts.json | 首次联网询问 enabled/allow_lan/pending/history/seq（兼容旧 baseline_paths 字段但不再作为放行依据），schema 1 | FirstRequestGuardService 配置/提示/决策/停止时保存 | 是 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\protected-mode\config.json 与 client-key.dpapi | 受保护模式公开配置（所有者 SID/公钥/entropy/指纹）与 DPAPI 用户级加密私钥 | `svc --install-service --protected-mode` 或 init/rotate/reset | 密钥为运行必需，但卸载始终删除（含 --keep-data） | 测试数据清理保留；卸载/恢复命令删除；诊断包永不收集 |
| %LOCALAPPDATA%\WinAppGuard\diagnostics\bundle-<timestamp>\ | CLI 诊断包：status/doctor/environment/日志副本 | `ui --diagnostic-bundle` | 否 | 设置页测试数据清理或手动清理；不含私钥或 protected-mode |
| %LOCALAPPDATA%\WinAppGuard\exports\ | 事件链 JSON/Markdown 导出文件 | 事件链页导出按钮 | 否 | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\audit\ | 迁移前旧审计 JSONL；导入 SQLite 后移入 audit/backup | `svc --migrate` 或旧部分从 LocalAppData 校验复制 | 短暂需要，数据在 SQLite | 设置页测试数据清理或手动清理 |
| %ProgramData%\WinAppGuard\audit\backup\ | 成功导入 SQLite 的旧审计 JSONL 备份；失败时源保留在 audit 并置 backup_pending | 迁移提交后移动 | 否，保留排查/回滚 | 设置页测试数据清理或手动清理 |
| `%TEMP%\wag-selftest-<pid>-<timestamp>\` | `svc --selftest` 的临时服务/界面目录与日志 | 执行 `--selftest` 时创建 | 否 | 是，自检结束删除 |
| `%TEMP%\wag-*` | 测试用的临时目录、命名管道测试资源 | 运行 `cargo test` 时创建 | 否 | 测试用例自行清理；异常中断可能残留 |

## 持久化数据

| 数据 | 存放位置 | 格式 | 备份 / 迁移方式 | 版本兼容策略 |
|---|---|---|---|---|
| 界面设置 | %LOCALAPPDATA%\WinAppGuard\settings.json | `{schema: 1, data: {language, themeMode/dark, new_program_mode_enabled, new_program_auto_block, ip_ownership_enabled, ip_ownership_notice_shown, close_action, run_as_admin}}` 的 JSON 外壳 | 文件可直接复制；损坏时原文件改名为 `.corrupt-<timestamp>` 备份 | 当前 schema 1；旧无外壳 JSON 可读并标记下次重写；新字段 serde 取默认值（布尔 false、`close_action` 未设置、`run_as_admin=false`）；高于支持版本拒绝加载且不改文件 |
| 旧新程序首次联网记录 | %LOCALAPPDATA%\WinAppGuard\first-seen-programs.json | 历史 schema 1 JSON 外壳；当前版本不再读取或写入 | 历史文件可直接保留/删除，不参与联网权限判定 | 新版本不再迁移或追加；联网权限改用服务端 `rules-state.json`、`first-request-prompts.json` 与 `program-profiles.json` |
| 规则状态 | %ProgramData%\WinAppGuard\rules-state.json | `{schema: 1, data: {rules: [...]}}` 的 JSON 外壳，含规则名/类型/值/动作/到期/范围/分组/启用 | 复制状态文件可迁移规则定义，但 WFP 过滤器需重新应用；损坏时保留 `.corrupt-*` 备份 | 当前 schema 1；未实现旧 C# WFP 过滤器自动迁移；高于支持版本拒绝加载 |
| 审计与 DNS 历史 | %ProgramData%\WinAppGuard\winappguard.db | SQLite schema v2：`audit_events`、`dns_events`、`traffic_programs`、`traffic_adapters`、`meta`、`incidents`/`incident_nodes`/`incident_edges`；DELETE journal | 直接复制 db 文件可备份；损坏改名为 `.corrupt-*` | 审计/DNS 保留期由 audit-settings.json 控制；旧审计 JSONL 自动导入 SQLite 并写 meta 幂等标记/备份；流量累计跨重启保留直到清空 |
| 流量统计设置 | %ProgramData%\WinAppGuard\traffic-settings.json | schema 1 JSON：paused/defaultRouteOnly/deviceName/startedUnixMs | 直接复制文件 | schema 1；累计值与 10 分钟曲线分开（曲线仅内存） |
| 反扫描状态 | %ProgramData%\WinAppGuard\antiscan\state.json | schema 1 JSON 外壳：settings/events/blocks | 复制文件可迁移配置、事件与剩余封禁记录（WFP 过滤器需重启重加） | schema 1；事件上限 1000、封禁上限 32；动态 WFP 过滤器不落盘 |
| 局域网安全状态 | %ProgramData%\WinAppGuard\lan\state.json | schema 1 JSON 外壳：settings/trusted/events/blocks/devices（网关/DHCP 为环境快照不落盘） | 复制文件可迁移配置、信任、事件、封禁记录与设备快照 | schema 1；事件上限 1000 并按 retentionDays 裁剪、设备表上限 512；动态 WFP 过滤器不落盘 |
| 审计与 DNS 设置 | %ProgramData%\WinAppGuard\audit-settings.json | JSON 外壳，字段 enabled/domainLookup/retentionDays/dnsRetentionDays | 直接复制文件 | schema 1；越界保留期回退 7 天 |
| 本机配置完整性与事件 | %ProgramData%\WinAppGuard\config\state.json 与 config/events.jsonl | 状态 JSON 外壳（baseline/observed）+ 事件 JSONL | 复制 state.json 与 events.jsonl 可迁移基线/事件 | schema 1；事件只保留最近 500 条在界面读取，旧行仍在 JSONL |
| 服务日志 | `%ProgramData%\WinAppGuard\logs\service-YYYYMMDD.log` | 按天 UTF-8 文本行 `[时间][级别][错误码] 消息` | 直接复制日志文件 | 无版本迁移，按天文件滚动并保留 14 天 |
| 通用 JSONL 事件日志 | 由调用方指定路径，目前是库能力，未接入固定服务文件 | 每行一条 JSON，可选按大小轮转保留 `.1` | 直接复制 `.jsonl` 与 `.jsonl.1` | 读取时跳过坏行与空行 |
| WFP 持久子层与持久过滤器 | Windows WFP 平台存储，不在文件系统 | WFP 对象，子层 GUID `6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60` | 由 WFP 持久化，重启后保留 | 子层 GUID 与 AppGuard 描述前缀格式版本 1 固定；当前无升级迁移，需通过引擎 API 清理 |

## 缓存与日志

| 类型 | 位置 | 清理策略 | 最大占用 |
|---|---|---|---|
| 服务日志 | `%ProgramData%\WinAppGuard\logs\` | 超过 `retain_days=14` 天的 `service-*.log` 在 `FileLog::new` 时删除 | 无单文件大小上限，按天数增长 |
| 规则状态备份 | `%ProgramData%\WinAppGuard\rules-state.json.corrupt-<timestamp>` | 加载损坏时改名保留，不自动清理 | 单次备份大小与规则文件相当 |
| 历史数据库备份 | `%ProgramData%\WinAppGuard\winappguard.db.corrupt-<timestamp>` | 打开损坏库时改名保留，不自动清理 | 单次备份大小与历史数据库相当 |
| 状态文件备份 | %LOCALAPPDATA%\WinAppGuard\*.corrupt-<timestamp> 与 %ProgramData%\WinAppGuard\antiscan、lan 目录下 *.corrupt-<timestamp> | 加载损坏 JSON 状态时改名保留，不自动清理 | 单次备份与对应状态文件相当 |
| 配置完整性事件 | %ProgramData%\WinAppGuard\config\events.jsonl | 仅由界面清空事件或手动清理；启动读取最近 500 条 | 无单文件上限，按事件条数增长 |
| 测试与自检临时目录 | `%TEMP%\wag-*` | 自检结束删除；测试 Drop 清理 | 无固定上限；异常退出可能残留 |
| 界面本地设置 | %LOCALAPPDATA%\WinAppGuard\settings.json | 用户修改时覆盖保存 | 几十字节量级 |

## 系统服务 / 计划任务 / 开机自启

| 名称 | 类型（服务 / 计划任务 / Run / LaunchAgent） | 作用 | 注册位置 | 卸载是否移除 |
|---|---|---|---|---|
| `WinAppGuardSvc` | Windows 服务，`SERVICE_WIN32_OWN_PROCESS`，自动启动 | 以服务身份运行模块宿主、WFP 引擎与控制面管道；界面提供离线指引与启动服务按钮 | SCM 服务库，`--install-service` 注册；受保护模式开启时 DACL 仅 SYSTEM+所有者完全控制、管理员仅查询/启动/读，关闭时 `reset_service_default_dacl` 恢复默认 | 是，`--uninstall-service` 调 `DeleteService` |

> 进程运行期使用命名互斥体做单实例：服务优先使用跨会话 `Global\WinAppGuardSvc`（无权限时退回 `Local\WinAppGuardSvc`）并以默认控制面管道是否存在做兜底探测，界面使用 `Local\WinAppGuard.UI`；进程退出即释放，不落到文件或注册表。原 C# 版服务与本服务同名，安装前需先卸载旧版。

## 网络监听与端口

| 端口 | 用途 | 绑定地址 | 是否可配置 |
|---|---|---|---|
| 无 TCP/UDP 监听端口 | 控制面使用本地命名管道 `\\.\pipe\WinAppGuard.Control.v5`，创建时带 `PIPE_REJECT_REMOTE_CLIENTS` 拒绝远程客户端 | 本地命名管道命名空间 | 默认常量固定；测试与运行时 `start_with_pipe` 可传入自定义管道名 |

> 主动外连（默认关闭）：设置页显式开启 IP 地理位置与归属后，界面进程只连接固定 `whois.cymru.com:43`（TCP）与 `ipwho.is:443`（HTTPS）并仅发送公网 IP；网络检测页规则自动下载使用固定 `rules.emergingthreats.net:443`（HTTPS）获取 ET Open 规则包；设置页软件更新仅在用户点击“检查更新”或“下载版本 vX”时连接 `api.github.com`（`lsnu73/WinAppGuard-Rust` 的 GitHub Releases API）与响应中的 GitHub Release 资产地址（资产可能重定向到对象存储）；服务端不发起主动 DNS 归属、规则下载或软件更新请求；离线矢量地图只读内嵌数据，不请求瓦片或静态图。

## 凭据与密钥

| 凭据 | 存储位置（钥匙串 / 凭据管理器 / 加密文件） | 加密方式 | 清除方式 |
|---|---|---|---|
| 受保护模式所有者密钥 | %ProgramData%\WinAppGuard\protected-mode\client-key.dpapi 与 config.json | DPAPI 用户级加密；ECDSA P-256 私钥 | 卸载/恢复命令删除；测试数据清理不会删除 |
| 空 —— 协议 `AuthEnvelope` 仅在受保护模式启用时使用签名 | — | — | — |

## 卸载与残留清单

- 卸载应删：Windows 服务注册项 `WinAppGuardSvc`（执行 `svc.exe --uninstall-service`；Inno Setup 卸载器按用户选择执行 `--uninstall-service --keep-data` 或 `--uninstall-service`，静默卸载默认保留数据）；安装器卸载会删除安装目录内的 `svc.exe`/`ui.exe`/`wfp-smoke.exe` 与快捷方式；`--uninstall-service` 还会清理本程序 WFP 持久过滤器与子层、数据目录（非 keep-data）与 HKCU Run 值。
- 按设计保留：安装器卸载使用 `--keep-data`，保留 `%ProgramData%\WinAppGuard` 与 `%LOCALAPPDATA%\WinAppGuard` 业务数据与下载缓存，但删除服务注册、受保护模式密钥/配置与开机自启 Run 值；设置页测试数据清理会保留 `settings.json`、`protected-mode` 目录与 `winappguard.db*`，需要彻底删除时使用 `svc.exe --uninstall-service` 或手动清理。
- 已知残留（登记进 [tech-debt.md](tech-debt.md)）：`--uninstall-service` 默认清理服务、WFP 本程序持久过滤器/子层、ProgramData/LocalAppData 数据目录与 HKCU Run 值；`--keep-data` 保留业务数据但仍删除 protected-mode 密钥/配置并移除 Run 值；运行中安装目录文件仍可能需关闭界面/服务后清理，安装器卸载不会删除业务数据目录；预留的界面状态文件只定义路径未使用。动态 WFP 会话过滤器随服务停止/退出自动清除，不留系统对象。

## 已知限制

- 仓库提供 Inno Setup 安装器定义与 tag 推送自动发布工作流，产物 `WinAppGuard-Setup-<version>.exe` 安装 `svc.exe`/`ui.exe`/`wfp-smoke.exe` 并注册/启动服务、建立开始菜单与可选桌面快捷方式；未签名，不配置 PATH，不做应用列表以外的注册，也不安装 Npcap 驱动；本地仍可用 `svc.exe --install-service`/`--uninstall-service` 手动注册和移除服务，开机自启通过设置页写入 HKCU Run。
- 原 C# 版 `WinAppGuardSvc` 与 Rust 版服务同名，旧服务未卸载时无法安装新服务；旧服务可能拉起 `suricata.exe` 并占用数百 MB 内存。
- 控制面管道与单实例互斥体名称固定为 v5 / 当前常量，修改需同步协议版本与文档；提权助手复用默认管道，不新增监听端口。
- WFP 持久对象不是文件资源，卸载服务不会自动删除，需通过 `WfpEngine::delete_all_our_filters` / `delete_sublayer` 或后续安装器清理；新程序守卫、反扫描与局域网临时封禁使用动态会话，服务停止自动清除，不在系统残留。服务异常或状态文件丢失导致持久拦截残留时，可先停 `WinAppGuardSvc`，用管理员 PowerShell 运行 `tools/repair-stuck-blocks.ps1 -ListOnly` 核对，再加 `-RemoveSublayer` 按 `AppGuard|<版本>|` 描述前缀删除残留过滤器与子层，重启服务后重建。
- 反扫描、局域网检测与独立 DNS 监控默认关闭，仅开启后占用 Npcap 抓包会话；它们与服务日志共用 `%ProgramData%\WinAppGuard\logs\`，反扫描/局域网事件与封禁保存在各自 state.json 中，DNS 监控仅保存开关、计数驻留内存，不写入 SQLite。
- IDS 与网络检测默认关闭；IDS 状态存 ids/state.json，网络检测存 network-detection/state.json、规则与 eve.json，事件链存 SQLite v2 + incident-settings.json；首次请求提示存 first-request-prompts.json（enabled/allow_lan/pending/history/seq）；白名单防火墙内置放行与默认拦截随动态会话生效，用户 Allow/Block 规则随 rules-state.json 生效。
- 流量高 PPS 采样只改变内存统计/界面 `sampled` 标注，不新增文件；ThreatFox dataset 文件位于 `%ProgramData%\WinAppGuard\threatfox\` 下的 `threatfox-ips.txt`、`threatfox-domains.b64` 与 `datasets.json`（若由外部生成）；IDS 导入的 `full.csv` 与服务端从所选 CSV 校验后原子替换目标文件。- `svc --uninstall-service` 默认清理 WFP 全部本程序过滤器/子层与 ProgramData/LocalAppData 数据；`--keep-data` 保留业务数据但仍删除 `protected-mode` 密钥与配置。服务 DACL/文件 ACL 在受保护模式下收紧为 SYSTEM+所有者。
- 状态文件并发保护：`JsonStateFile` 使用进程内按路径互斥锁与 `.tmp-<pid>-<序号>` 唯一临时文件；临时残留仅在进程异常时可能出现；受保护模式目录/文件 ACL 仍为 SYSTEM+所有者，服务 DACL 为 SYSTEM/所有者完全控制、Administrators 仅查询/启动/读控制（0x20014）。
- 审计迁移 meta：`winappguard.db` 的 `meta` 表保存 `audit_jsonl_migrated`、`audit_bad_rows`、`audit_migrated_unix_ms`、`audit_backup_pending`；不产生额外文件。
- 流量高 PPS 采样只改变内存统计/界面 `sampled` 标注，不新增文件；ThreatFox dataset 文件位于 `%ProgramData%\WinAppGuard\threatfox\` 下的 `threatfox-ips.txt`、`threatfox-domains.b64` 与 `datasets.json`（若由外部生成）。
