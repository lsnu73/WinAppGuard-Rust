# 界面外壳与连接扫描

- 最后校验：2026-12-18（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：打开 `ui.exe` 通过顶部菜单切换 11 个页面、查看底部状态栏、查看并搜索本机 TCP 连接、管理联网权限与规则、切换语言与主题、在独立弹窗窗口中处理联网申请；通过 `ui.exe --check` 在无窗口环境做启动自检。
- 解决的问题：WinForms 承载大量页面常驻内存偏高；连接列表重复构建控件与直接清空缓存会造成刷新闪烁；各页面刷新节奏不一致；主窗口收进托盘后联网申请弹窗无法显示；列表缺少统一的最小宽度、排序与列显隐控制。
- 成功标准：顶部菜单栏导航 11 页且各功能页左上角不重复显示页名；底部状态栏显示服务状态、白名单数、模块摘要、连接数与上次扫描信息及刷新控件并支持 Ctrl+R；连接页与联网权限页等所有列表遵循不小于窗口宽度、超宽横向滚动、字段右侧排序三角与列显示菜单；联网申请在主窗口隐藏时仍能在独立弹窗窗口显示；页面文本可选中后 Ctrl+C 复制；`--check` 输出 `UI CHECK OK`。

## 2. 入口与调用链

- 图形入口：`crates/ui/src/main.rs:main` → `run_gui` 获取 `Local\WinAppGuard.UI` 单实例互斥体，`eframe::run_native` 创建 `WagApp`。
- 应用初始化：`WagApp::new` 读取 `AppPaths::from_env`、`UiSettings`（语言、主题、兼容旧新程序字段、IP 归属开关）、构建托盘与通道；初始页为连接页；`--autostart` 首帧隐藏到托盘。
- 帧循环：`WagApp::ui` 处理托盘与关闭收进托盘并记录 `main_window_hidden`；消费 Ctrl+R 触发 `request_manual_refresh`；`poll_background` 排空后台结果并更新 `service`/`connections`/`rules`/签名/公司缓存等；`maybe_start_refresh` 启动到期任务；`request_repaint_after(200ms)`；绘制顶部菜单栏、事件链横幅、底部状态栏、中央页面，最后调用 `first_request_window` 显示独立弹窗窗口。`eframe::App::logic` 在主窗口隐藏时发送 `ViewportCommand::RequestPaintWhileHidden` 并每 200ms 请求重绘。
- 顶部菜单与页面切换：`Panel::top("wag_menu_bar")` 调用 `nav_menu` 渲染 `nav_menu_items(lang)`；点击不同页面经 `switch_page` 重置各页确认态；页面枚举为连接、流量、健康度、联网权限、防护、记录、DNS、IDS、网络检测、事件链、设置，共 11 页；各页左上角不再重复绘制页名。
- 状态栏：`Panel::bottom("wag_status_bar")` 调用 `status_bar`，显示服务状态、运行时间（`status_uptime_text`）、白名单计数（`status_rule_counts_text`）、模块摘要（`status_modules_text`）、连接数与上次扫描（`status_connections_text`）以及右侧刷新/自动刷新控件；悬浮模块摘要显示中文状态与详情；不显示 `WinAppGuard` 标题。
- 刷新调度：`crates/ui/src/refresh.rs:RefreshTask::interval_ms` 除 `FirstRequestPrompt` 保持 1000ms 弹窗轮询外，其余页面任务统一 5000ms；`UiRefreshScheduler` 按任务独立节流、在途去重，手动刷新绕过间隔但不重叠；页面内不再提供独立刷新/自动刷新按钮，仅底部状态栏保留刷新与自动刷新，Ctrl+R 等价手动刷新。
- 通用表格：`TablePlan`/`TableViewState` 通过 `table_plan` 保存列显隐与排序状态，右上角“列显示”菜单允许勾选字段；`table_sorted_rows` 与 `table_sortable_header` 为每个表头渲染 `▲`/`▼` 实心按钮并排序；列宽按可用宽度扩展、`table_scroll_ui` 提供横向滚动，`render_plan_table`/`render_plan_table_height`/`render_plan_table_selected` 统一渲染表格；健康度模块表使用 `render_plan_table_height` 将纵向滚动限制在列表内部。连接表仍使用 `ConnectionColumns` 专用列集合与右键菜单，并补齐签名列排序。
- 连接扫描：`spawn_connections_scan` 把 `ProcessPathCache` 移入线程，克隆旧签名与公司缓存后调用 `scan_tcp_connections_with_cache`，对唯一进程路径补充 `verify_authenticode` 与 `corelib::file_company_name`，计时回传 `ConnMsg`；`poll_background` 整体替换缓存，避免扫描期间清空现有签名/公司提示。
- 连接页：`connections_page` 顶部只保留搜索框（无左侧“搜索”标签）、隐藏回环/监听/已结束、按程序汇总与“列显示”菜单；连接数/上次扫描移到底部状态栏。表格按 `ConnectionColumns` 生成可见列，`connection_column_widths` 按窗口可用宽度扩展末列并设置最小宽度；表格置于横向 `ScrollArea` 中。原始表与汇总表均移除规则列与操作列，行响应通过 `connection_row_context_menu` 使用 `container_context_menu` 提供“禁止该软件联网”“禁止联网到该IP”右键菜单，分别调用 `write.rules.addProgram` 的 block 与 block+remoteIp。进程列悬浮通过 `company_tooltip` 显示 PE 版本资源公司名，无公司时不显示提示；状态列由 `tcp_state_label` 映射中文；签名列由 `signature_cell_text` 映射已签名/未签名/签名无效/无法检查，空路径显示“无法检查”，非空未命中缓存显示“检查中…”。
- 联网权限与移除页面：原“程序画像”页改为“联网权限”，顶部提供防火墙开关与局域网放行，默认显示被禁止/待审批应用并支持右键添加/移出白名单；原“新程序联网提醒”页与“白名单”页及对应导航入口已移除，详情见 [联网权限](../联网权限/README.md) 与 [首次联网拦截询问](../首次联网拦截询问/README.md)。
- 其他页面：记录、DNS、流量、IDS、网络检测、事件链、健康度、防护与设置页均移除页名标题；健康度页使用独立卡片分组、模块中文名称列与明确状态文案，详情见 [健康度与程序画像](../健康度与程序画像/README.md)；流量页使用并排程序/网卡统计与内部滚动表格，详情见 [流量统计](../流量统计/README.md)。
- 联网申请窗口：`first_request_window` 使用 `egui::Context::show_viewport_immediate` 创建独立视口（id `wag_first_request_prompt`），窗口置顶、可聚焦、标题本地化，提供允许联网/禁止联网/仅允许目标 IP/稍后处理；关闭窗口等同稍后处理；无待处理请求时不创建视口，主窗口隐藏时仍可创建并显示。
- 自检与单实例：`ui.exe --check` 打印数据目录/字体/受保护状态，探测默认管道与 TCP 扫描，成功输出 `UI CHECK OK`；第二个实例返回退出码 2。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/ui/src/main.rs` | 图形入口与无窗口自检 | `run_gui`、`run_check` | 依赖 `eframe`、`PipeClient`、`SingleInstance` |
| `crates/ui/src/app.rs` | 应用状态、页面、刷新、弹窗、表格与连接页 | `WagApp`、`nav_menu`、`status_bar`、`first_request_window`、`connections_page`、`ConnectionColumns`、`active_connection_columns`、`connection_column_widths`、`connection_columns_menu`、`connection_row_context_menu`、`signature_cell_text`、`tcp_state_label`、`company_tooltip`、`status_connections_text`、`firewall_controls`、`TablePlan`、`render_plan_table`、`render_plan_table_height`、`UiSettings` | 依赖 `p1`、`elevation`、`autostart`、`tray`、`egui_extras`、`corelib::file_company_name` |
| `crates/ui/src/p1.rs` | 连接筛选排序汇总与规则状态纯逻辑 | `filtered_connections`、`summarize_connections`、`rule_state_for`、`SortColumn`、`expiry_display` | 纯逻辑单测 |
| `crates/ui/src/elevation.rs` | UAC 提权写命令 | `send_command`、`elevated_script` | 拉起同目录 `svc.exe --elevated-ipc` |
| `crates/ui/src/autostart.rs` | 开机自启 | `is_enabled`、`set_enabled`、`autostart_command_for` | 写 HKCU Run 项 |
| `crates/ui/src/tray.rs` | 系统托盘图标、菜单与 tooltip | `TrayHandle`、`TrayAction`、`set_tooltip` | 依赖 `tray-icon` |
| `crates/ui/src/refresh.rs` | 统一刷新调度 | `RefreshTask`、`UiRefreshScheduler`、`AUTO_REFRESH_INTERVAL_MS`、`PROMPT_POLL_INTERVAL_MS` | 页面任务 5000ms；联网申请轮询 1000ms |
| `crates/ui/src/ip_ownership.rs` | IP 归属查询 | `IpOwnershipService`、`is_queryable`、`parse_response` | 默认关闭、仅公网 IP、固定 whois.cymru.com:43 |
| `crates/ui/src/i18n.rs` | 中英文文案 | `Lang`、`Text` | `NavProfiles` 为“联网权限/Network Permissions” |
| `crates/ui/src/theme.rs` | 主题与中文字体 | `preferred_font_path`、`install_fonts`、`apply` | 系统 CJK 字体回退 |
| `crates/corelib/src/tcp.rs` | TCP 表扫描与进程路径缓存 | `scan_tcp_connections_with_cache`、`TcpConnection`、`ProcessPathCache` | 依赖 IpHelper 与 `OpenProcess` |
| `crates/corelib/src/signature.rs` | Authenticode 签名校验 | `verify_authenticode`、`SignatureStatus` | WinVerifyTrust，不做联网吊销检查 |
| `crates/corelib/src/file_info.rs` | PE 版本资源公司名读取 | `file_company_name`、`company_sub_block` | 使用 version.dll `GetFileVersionInfoW`/`VerQueryValueW` |

## 4. 数据流 / 关键流程

1. 启动读取设置/主题，进入连接页并触发首次状态与连接刷新。
2. 状态线程查询服务；连接扫描线程复用旧签名/公司缓存并按唯一路径补齐 `verify_authenticode` 与 `file_company_name`，结果经 mpsc 回 UI 线程整体更新缓存与连接列表。
3. 底部状态栏随每帧显示服务、白名单、模块与连接扫描信息；顶部菜单负责页面切换，所有页面任务按统一 5 秒间隔调度，Ctrl+R 手动刷新。
4. 表格状态通过 `TableViewState` 保存在 egui 临时数据，列显隐/排序改变后立即重绘；横向滚动与最小列宽保证列表不窄于窗口。
5. 弹窗轮询每 1 秒获取待处理联网申请；独立视口窗口显示；主窗口隐藏时由 `App::logic` 驱动重绘与后台轮询，用户决策经提权通道发送后窗口随待处理清空而关闭。

## 5. 对外接口

- UI：egui 桌面窗口，11 页（连接、流量、健康度、联网权限、防护（配置完整性/反扫描/局域网与安全）、记录、DNS、IDS、网络检测、事件链、设置）；顶部菜单栏导航，底部状态栏显示服务/白名单/模块/连接扫描信息与刷新控件；联网申请使用独立置顶弹窗视口；托盘菜单提供显示主界面与退出。
- CLI：`ui.exe --check`、`--autostart`、`--version`、`--help`；无参数启动图形界面。
- IPC：`contracts::PipeClient` 调用 `status`、`rules.*`、`query.*`、`write.*` 与首次请求配置/决策命令；控制面协议见 [控制面协议](../控制面协议/README.md)，联网申请见 [首次联网拦截询问](../首次联网拦截询问/README.md)，联网权限见 [联网权限](../联网权限/README.md)。

## 6. 配置与依赖

- 环境变量：`WAG_LOCAL_DATA_DIR`、`WAG_SERVICE_DATA_DIR`。
- 第三方：`eframe` / `egui_extras` 0.38（关闭默认特性并启用 `default_fonts`、`glow`、`clipboard`），`tray-icon` 0.25，`serde`/`serde_json`；`corelib` 启用 `windows-sys` 的 `Win32_Storage_FileSystem` 读取版本资源；字体回退查找 `C:\Windows\Fonts`。
- 数据表：无；界面设置 `settings.json` schema 1，自启写 HKCU Run 值 `WinAppGuard`；旧 `first-seen-programs.json` 不再读写。

## 7. 已知限制与注意事项

- 顶部菜单栏绘制在窗口内部，不嵌入系统原生标题栏；窄窗口下横向滚动。
- 表格列显隐与排序状态保存在本次进程内，不写入设置文件；各页默认列集合与宽度可随字段调整。
- 连接表列宽拥有最小值且可继续拖宽；进程公司名来自 PE 版本资源 `CompanyName`，缺失时不显示悬浮提示。
- 无进程路径的“未知进程”签名显示“无法检查”；签名与公司缓存避免刷新闪烁，首次扫描仍可能因 WinVerifyTrust 略慢。
- 联网申请弹窗为独立 egui 视口，主窗口隐藏到托盘后仍以 200ms 频率驱动后台轮询与重绘；egui 不支持多视口的环境退回内嵌窗口。
- GUI 无像素级自动化测试，当前由纯逻辑单测与 `ui.exe --check` 覆盖；交互与布局需手动验证。
- 界面写命令依赖服务端提权判定与同目录 `svc.exe`；本功能跨模块牵连见 [map.md](../../map.md)，连接页刷新决策见 [连接页本地扫描与统一刷新调度](decisions/连接页本地扫描与统一刷新调度.md)。

## 8. 业务规则

- [INV-007](../../invariants.md) —— 界面设置文件沿用原子写与损坏备份策略，不静默覆盖损坏文件。
- [INV-008](../../invariants.md) —— 写规则、严格模式、审计、DNS、配置完整性、流量统计与安全检测命令必须经提权路径，未提权请求被服务拒绝。
- [INV-011](../../invariants.md) —— 界面查询审计/DNS 必须走 IPC，不直接打开 SQLite。
- [INV-015](../../invariants.md) —— 联网权限页只展示服务端聚合状态，不再使用本地 first-seen-programs 记录。
- [INV-031](../../invariants.md) —— 防火墙默认拦截与局域网放行语义由服务端决定。
- [INV-032](../../invariants.md) —— 模块健康状态必须区分功能关闭、未采集、异常与宿主停止。

## 9. 设计理由

- [连接页本地扫描与统一刷新调度](decisions/连接页本地扫描与统一刷新调度.md) —— 连接数据留在界面本地扫描，刷新统一由调度器按任务节流与去重，页面自动刷新统一 5 秒。
- [提权写命令通过 UAC 助手复用同一管道协议](../../decisions/提权写命令通过UAC助手复用同一管道协议.md) —— 界面写操作经 UAC 助手复用控制面协议。
- [历史数据库统一服务端写入](../../decisions/历史数据库统一服务端写入.md) —— 记录页、DNS 页与流量页不直接访问数据库文件。
- [流量统计唯一口径使用Npcap](../../decisions/流量统计唯一口径使用Npcap.md) —— 流量页展示的字节与包数均来自服务端 Npcap 统计。
- [新程序临时阻止复用提权写路径](../../decisions/新程序临时阻止复用提权写路径.md) —— 底层 guard 命令复用同一 UAC 提权通道但拥有独立动态 WFP 会话。

## 10. 已知坑点

- [界面连接搜索匹配不到大写状态](pitfalls/界面连接搜索匹配不到大写状态.md) —— 搜索比较必须把状态字符串也转成小写后再匹配。
- [TCP 端口字节序解码错误](pitfalls/TCP端口字节序解码错误.md) —— TCP 表端口低 16 位是网络字节序，测试与实现都要按字节布局处理。
- [eframe未启用clipboard导致Ctrl+C不写系统剪贴板](pitfalls/eframe未启用clipboard导致Ctrl+C不写系统剪贴板.md) —— 关闭 eframe 默认特性时必须保留 `clipboard`，否则复制只写入进程内假剪贴板。
- [连接刷新清空签名缓存导致签名闪烁](pitfalls/连接刷新清空签名缓存导致签名闪烁.md) —— 连接扫描必须基于旧缓存副本补齐，不能扫描开始时清空签名缓存。
