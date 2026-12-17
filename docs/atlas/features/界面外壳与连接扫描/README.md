# 界面外壳与连接扫描

- 最后校验：2026-12-17（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：打开 `ui.exe` 查看服务在线状态、导航页签、查看并搜索本机 TCP 连接、切换语言与深/浅主题；通过 `ui.exe --check` 在无窗口环境做启动自检。
- 解决的问题：用 WinForms 承载大量页面会导致界面常驻内存偏高；连接列表若每帧重复构建控件会造成刷新开销；没有统一调度会造成后台任务重叠或按页面切换重复拉取。
- 成功标准：界面顶部菜单栏提供 14 个导航页签、底部状态栏显示服务状态与刷新控件、虚拟化连接表与搜索可用，新程序提醒页与防护页三个子页签可用；页面标签文本可选择并按 Ctrl+C 复制到系统剪贴板；设置改动立即切换主题/语言并写入设置文件；刷新按任务独立节流且同一任务不并发；`--check` 输出路径、字体、服务连通性、TCP 扫描结果并返回 `UI CHECK OK`。

## 2. 入口与调用链

- 图形入口：无参数启动 `crates/ui/src/main.rs:main` → `run_gui` 先 `SingleInstance::acquire("WinAppGuard.UI")`，设置 `NativeOptions` 窗口尺寸后 `eframe::run_native` 创建 `WagApp`。
- 应用初始化：`crates/ui/src/app.rs:WagApp::new` 读取 `AppPaths::from_env` 并创建本地目录，通过 `JsonStateFile` 读取设置，解析语言与主题，调用 `theme::install_fonts` 与 `theme::apply`，构建托盘 `TrayHandle`、读取开机自启状态，建立状态、连接、规则与操作通道，初始页为连接页；`--autostart` 启动时首帧隐藏到托盘。
- 帧循环：`WagApp::ui` 每帧先处理托盘菜单/点击事件与关闭收进托盘逻辑，再调用 `poll_background` 排空后台结果并更新 `service`、`connections`、`rules`、安全查询缓存与调度器状态，同时调用 `observe_new_programs` 观察新程序；`maybe_start_refresh` 仅当调度器 `try_start` 允许时启动状态、规则、连接以及当前防护子页对应的 AntiScan/Lan 查询线程；随后 `request_repaint_after(200ms)` 并依次绘制顶部菜单栏、新程序提醒/事件链横幅、底部状态栏、中央页面与首次请求弹窗。顶部菜单栏 `Panel::top("wag_menu_bar")` 调用 `nav_menu`，菜单项由 `nav_menu_items(lang)` 生成；点击其它页面经 `switch_page` 重置清空确认与首次请求重置状态，并在新程序页、新程序模式开启且连接列表为空时强制启动 `RefreshTask::Connections`。底部状态栏 `Panel::bottom("wag_status_bar")` 调用 `status_bar`，显示服务状态、运行时间（`status_uptime_text`）、阻止/允许规则计数（`status_rule_counts_text`）、严格模式、模块摘要（`status_modules_text`）与右侧刷新/自动刷新控件，不绘制 `WinAppGuard` 标题。
- 文本复制：egui 标签默认允许选择文本；Ctrl+C 触发复制事件后由标签选择状态或 `TextEdit` 经 `OutputCommand::CopyText` 写入系统剪贴板。根 `Cargo.toml` 为 `eframe` 显式启用 `clipboard` 特性，使 `egui-winit` 使用 `arboard` 写 Windows 剪贴板。
- 刷新线程：`spawn_profiles_query` 在 `ui-profiles` 线程查询 `query.process.profiles`（Profiles 3000ms），`spawn_dns_monitor_query` 查询 `query.dns-monitor`（DnsMonitor 2000ms，DNS 安全/健康页可见时）；`spawn_profiles_query`/`spawn_dns_monitor_query` 与 `ip_ownership` 后台 worker 不阻塞 UI；`spawn_status_request` 在 `ui-status` 线程调用 `PipeClient::new().status(800ms)`；`spawn_rules_request` 在 `ui-rules` 线程发送 `rules.list` 解析 `RulesView`；`spawn_connections_scan` 把 `ProcessPathCache` 与签名缓存移入 `ui-conn-scan` 线程调用 `scan_tcp_connections_with_cache`，对唯一进程路径调用 `corelib::verify_authenticode` 并计时回传；`spawn_antiscan_query`（1500ms）查询 `query.antiscan`，`spawn_lan_tab_query` 按局域网子页签分别查询 `query.lan`/`query.ipv6-security`/`query.dns-security`/`query.name-resolution`（2000ms）；后台结果到达后由 `mark_finished` 结束在途状态。
- 新程序提醒页：`new_programs_page`（`UiPage::NewPrograms`）显示模式与自动阻止开关、搜索、只看新程序、表格与临时阻止/释放/加白/移白/标记已知/删除/清空操作；本地记录由 `crates/ui/src/new_programs.rs:NewProgramStore` 读写 first-seen-programs.json，首次启用调用 `enable_baseline`，提醒经 `collect_due_notifications`/`ToastThrottle` 排队并显示顶部横幅与托盘 tooltip；模式开启或处于新程序页时持续刷新连接扫描。
- 连接页：`connections_page` 渲染连接总数、搜索、隐藏回环/监听/已结束、按程序汇总、排序与行操作；`crates/ui/src/p1.rs:filtered_connections` 完成筛选与排序，`summarize_connections` 按程序路径或 PID 聚合；表格显示规则状态（`rule_state_for`）、签名状态（`verify_authenticode` 结果）和阻止/解除/加白按钮，操作经 `elevation::send_command` 进入提权写路径。
- 规则页：`blocklist_page` 与 `whitelist_page` 通过 `rule_add_form` 添加程序/IP/文件夹规则，选择分组与 4 种到期方式，支持分组筛选、设置分组、删除本组、两次确认清空、本地文件导入导出；白名单页还提供严格模式开关、刷新与 30 分钟/2 小时临时锁网按钮。
- 记录与防护页：`logs_page` 查询 `query.audit`，支持审计启用/域名推测/保留期设置、类型筛选、搜索、分页与带确认清空；`dns_page` 查询 `query.dns`，支持 DNS 保留期、搜索、分页与清空；`protection_page` 提供 `ProtectionTab { ConfigIntegrity, AntiScan, Lan }` 三个子页签，配置完整性展示基线、配置项、变化事件与重采/清空，反扫描展示状态、设置（启用/敏感度/自动封禁/TTL/允许名单）、事件与封禁及解除/清空，局域网按 `LanSubTab { Devices, Ipv6, DnsSecurity, NameResolution }` 展示设备、信任、事件、封禁与扫描/重置/清空操作；写操作均经 `PendingAction`/提权路径。
- 流量页：`traffic_page` 由 `spawn_traffic_query` 拉取 `query.traffic`，显示 Npcap 不可用/版本横幅、采集中/暂停状态、统计起点、上传/下载速率、PPS、丢包、5 分钟蓝橙曲线、按程序流量表（本地搜索过滤、`format_bytes`）与可折叠网卡统计表；暂停/继续与带确认清空经提权写路径。
- 设置页：`settings_page` 提供语言与主题单选，变更时调用 `theme::apply` 并 `save_settings` 以 schema 1 写入设置文件；`UiSettings` 另含 `new_program_mode_enabled`/`new_program_auto_block`（默认 false）；同时展示数据目录路径与关于信息。
- 连接扫描：`crates/corelib/src/tcp.rs:scan_tcp_connections_with_cache` 分别查询 IPv4/IPv6 `GetExtendedTcpTable`，`port_from_raw` 按网络字节序取低 16 位端口，`ProcessPathCache::resolve` 用 `OpenProcess` + `QueryFullProcessImageNameW` 解析进程路径，解析失败不写入缓存；结果按进程名、PID、地址排序。
- 自检入口：`ui.exe --check` → `crates/ui/src/main.rs:run_check` 打印数据目录与字体路径，探测默认服务管道 500ms，扫描 TCP 连接，全部成功时输出 `UI CHECK OK` 并返回 0，扫描失败返回 1。
- 单实例：图形入口获取 `Local\WinAppGuard.UI` 互斥体，第二个实例输出已在运行提示并返回退出码 2。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/ui/src/main.rs` | 图形入口与无窗口自检 | `run_gui`、`run_check` | 依赖 `eframe`、`PipeClient`、`SingleInstance` |
| `crates/ui/src/app.rs` | 应用状态、页面与后台刷新 | `WagApp`、`nav_menu`、`switch_page`、`nav_menu_items`、`status_bar`、`status_uptime_text`、`status_rule_counts_text`、`status_modules_text`、`connections_page`、`UiSettings` | 依赖 `new_programs`、`p1`、`elevation`、`autostart`、`tray`、`egui_extras` |
| `crates/ui/src/new_programs.rs` | 新程序本地记录与提醒逻辑 | `NewProgramStore`、`NewProgramRecord`、`ToastThrottle` | 本地 first-seen-programs.json，纯逻辑单测 |
| `crates/ui/src/p1.rs` | 连接筛选排序汇总与规则合成 | `filtered_connections`、`summarize_connections`、`rule_state_for`、`expiry_display` | 纯逻辑单测 |
| `crates/ui/src/elevation.rs` | UAC 提权写命令 | `send_command`、`elevated_script` | 拉起同目录 `svc.exe --elevated-ipc` |
| `crates/ui/src/autostart.rs` | 开机自启 | `is_enabled`、`set_enabled`、`autostart_command_for` | 写 HKCU Run 项 |
| `crates/ui/src/tray.rs` | 系统托盘图标、菜单与 tooltip | `TrayHandle`、`TrayAction`、`set_tooltip` | 依赖 `tray-icon`；新一轮提醒更新 tooltip |
| `crates/ui/src/refresh.rs` | 统一刷新调度 | `RefreshTask`、`UiRefreshScheduler` | 独立节流、在途去重、手动刷新；含 AntiScan 1500ms、Lan 2000ms、Profiles 3000ms、DnsMonitor 2000ms |
| `crates/ui/src/ip_ownership.rs` | IP 归属查询 | `IpOwnershipService`、`is_queryable`、`parse_response` | 默认关闭、仅公网 IP、固定 whois.cymru.com:43、后台缓存 |
| `crates/ui/src/i18n.rs` | 中英文文案 | `Lang`、`Text` | 所有页面与控件文案集中映射；关于文案提及 P4–P6 |
| `crates/ui/src/theme.rs` | 主题与中文字体 | `preferred_font_path`、`install_fonts`、`apply` | 从系统字体目录挑 CJK 字体加入回退链 |
| `crates/corelib/src/tcp.rs` | TCP 表扫描与进程路径缓存 | `scan_tcp_connections_with_cache`、`TcpConnection`、`ProcessPathCache` | 依赖 IpHelper 与 `OpenProcess` |
| `crates/corelib/src/signature.rs` | Authenticode 签名校验 | `verify_authenticode`、`SignatureStatus` | WinVerifyTrust，不做联网吊销检查 |

## 4. 数据流 / 关键流程

1. 启动读取设置文件与主题，进入连接页并触发首次状态与连接刷新。
2. 状态线程通过控制面查询服务，连接线程扫描本机 TCP 表并回填进程路径缓存。
3. 结果通过 mpsc 回到 UI 线程，更新底部状态栏、连接列表和调度器在途标记。
4. 用户输入搜索词时仅对内存连接列表做字段过滤；设置变更立即应用并原子保存到设置文件。

## 5. 对外接口

- UI：egui 桌面窗口，14 页（连接、流量、健康度、程序画像、防护（配置完整性/反扫描/局域网与安全）、新程序联网提醒、黑名单、严格白名单、记录、DNS、IDS、网络检测、事件链、设置）；顶部菜单栏负责页面导航，底部状态栏显示服务状态与刷新控件，页面标签文本可选中后 Ctrl+C 复制；托盘菜单提供显示主界面与退出，新程序提醒更新 tooltip。
- CLI：`ui.exe --check` 无窗口自检、`--autostart` 登录自启收进托盘、`--version`、`--help`；无参数启动图形界面。
- IPC：通过 `contracts::PipeClient` 调用控制面 `status`、`rules.*`、记录/配置/流量/新程序守卫/反扫描/局域网与分类安全查询及 `write.*` 命令，协议见 [控制面协议](../控制面协议/README.md)、[新程序联网提醒](../新程序联网提醒/README.md)、[反扫描](../反扫描/README.md) 与 [局域网安全](../局域网安全/README.md)。

## 6. 配置与依赖

- 环境变量：`WAG_LOCAL_DATA_DIR`、`WAG_SERVICE_DATA_DIR` 覆盖界面/服务目录；`--check` 与图形启动只读这些路径。
- 第三方：`eframe` / `egui_extras` 0.38，`tray-icon` 0.25，`serde` / `serde_json`；根 `Cargo.toml` 关闭 `eframe` 默认特性并显式启用 `default_fonts`、`glow`、`clipboard`，缺少 `clipboard` 会使 Ctrl+C 只写 egui 内部假剪贴板；系统字体从 `C:\Windows\Fonts` 查找微软雅黑、黑体或宋体作为 CJK 回退；提权写路径调用系统 PowerShell。
- 数据表：无；界面设置使用 `JsonStateFile` schema 1（新增新程序提醒模式/自动阻止默认 false），新程序记录使用 first-seen-programs.json schema 1，自启写 HKCU Run 值 `WinAppGuard`。

## 7. 已知限制与注意事项

- 托盘图标构建失败时界面仍可正常使用但没有托盘入口。
- 顶部菜单栏绘制在窗口内部而不嵌入系统原生标题栏，窄窗口下菜单项横向滚动；菜单栏与底部状态栏均不显示 `WinAppGuard` 标题或版本号。
- 新程序提醒使用应用内横幅与托盘 tooltip（未强制系统托盘气泡）；临时阻止/释放按钮的本地状态不跨界面重启，真实拦截由服务端动态会话维护；自动阻止默认关闭，开启后经 UAC 提权路径逐个发送。
- 连接页与新程序模式共用本机 TCP 主动扫描，不与服务共享连接快照；签名校验按唯一进程路径缓存，首次扫描可能因 WinVerifyTrust 略微变慢。
- GUI 没有像素级自动化测试，当前由模型单测、调度器单测与 `ui.exe --check` 覆盖；完整交互需手动验证。
- 字体路径固定为 Windows 系统目录，非中文系统可能找不到候选字体，界面回退默认字体。
- 界面写命令依赖服务端提权判定与同目录 `svc.exe`；修改 TCP 解析、连接过滤或规则状态字段会同时影响连接页展示与测试，见 [map.md](../../map.md)。

- P7–P9 与新增需求：导航 14 页（新增健康度、程序画像、IDS、网络检测、事件链），防护页与首次请求弹窗、事件链导出；健康度页展示进程/DNS 监控/模块健康，程序画像页只读搜索；防护→反扫描增加 UDP/ICMP 开关、协议/探测数/暂停提示；防护→LAN 设备页增加网关/DHCP 表与信任操作；DNS 安全页增加默认关闭的独立 DNS 监控开关/隐私提示/统计；设置页增加 IP 归属默认关闭开关与确认提示，连接/IDS/网络检测远端 IP 悬停显示归属；主题三档 `ThemeMode`（跟随系统/浅色白/深色黑，兼容旧 `dark`），连接页表头 ▲/▼ 升序降序并移除排序下拉，Path remainder 列不可拖拽以保证铺满；窗口/托盘复用嵌入 `app.ico`；`ui` 增加完整 CLI、doctor、诊断包、CSV 导出与受保护签名器初始化。
- 页面状态补充：流量页在 `TrafficStatusDto.sampled` 为真时显示采样估算警示与 `PPS ~`；IDS 页状态区显示 IOC 坏行数与 dataset IP/域名计数；连接页仍保留表头 ▲/▼ 排序与铺满宽度。
## 8. 业务规则

- [INV-007](../../invariants.md) —— 界面设置文件沿用原子写与损坏备份策略，不静默覆盖损坏文件。
- [INV-008](../../invariants.md) —— 写规则、严格模式、审计、DNS、配置完整性与流量统计命令必须经提权路径，未提权请求被服务拒绝。
- [INV-011](../../invariants.md) —— 界面查询审计/DNS 必须走 IPC，不直接打开 SQLite。
- [INV-015](../../invariants.md) —— 新程序提醒默认关闭，首次启用记基线，本地记录仅必要字段且损坏备份。

## 9. 设计理由

- [连接页本地扫描与统一刷新调度](decisions/连接页本地扫描与统一刷新调度.md) —— 连接数据留在界面本地扫描，刷新统一由调度器按任务节流与去重。
- [提权写命令通过 UAC 助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 界面写操作经 UAC 助手复用控制面协议。
- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 记录页、DNS 页与流量页不直接访问数据库文件。
- [流量统计唯一口径使用Npcap](../../decisions/流量统计唯一口径使用Npcap.md) —— 流量页展示的字节与包数均来自服务端 Npcap 统计。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 新程序临时阻止与自动阻止通过提权路径调用 guard 命令。

## 10. 已知坑点

- [界面连接搜索匹配不到大写状态](pitfalls/界面连接搜索匹配不到大写状态.md) —— 搜索比较必须把状态字符串也转成小写后再匹配。
- [TCP 端口字节序解码错误](pitfalls/TCP端口字节序解码错误.md) —— TCP 表端口低 16 位是网络字节序，测试与实现都要按字节布局处理。
- [eframe未启用clipboard导致Ctrl+C不写系统剪贴板](pitfalls/eframe未启用clipboard导致Ctrl+C不写系统剪贴板.md) —— 关闭 eframe 默认特性时必须保留 `clipboard`，否则复制只写入进程内假剪贴板。
