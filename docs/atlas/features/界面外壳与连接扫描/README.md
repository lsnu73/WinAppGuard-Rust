# 界面外壳与连接扫描

- 最后校验：2026-12-16（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：打开 `ui.exe` 查看服务在线状态、导航页签、查看并搜索本机 TCP 连接、切换语言与深/浅主题；通过 `ui.exe --check` 在无窗口环境做启动自检。
- 解决的问题：用 WinForms 承载大量页面会导致界面常驻内存偏高；连接列表若每帧重复构建控件会造成刷新开销；没有统一调度会造成后台任务重叠或按页面切换重复拉取。
- 成功标准：界面显示状态栏、9 个导航页签、虚拟化连接表与搜索；设置改动立即切换主题/语言并写入设置文件；刷新按任务独立节流且同一任务不并发；`--check` 输出路径、字体、服务连通性、TCP 扫描结果并返回 `UI CHECK OK`。

## 2. 入口与调用链

- 图形入口：无参数启动 `crates/ui/src/main.rs:main` → `run_gui` 先 `SingleInstance::acquire("WinAppGuard.UI")`，设置 `NativeOptions` 窗口尺寸后 `eframe::run_native` 创建 `WagApp`。
- 应用初始化：`crates/ui/src/app.rs:WagApp::new` 读取 `AppPaths::from_env` 并创建本地目录，通过 `JsonStateFile` 读取设置，解析语言与主题，调用 `theme::install_fonts` 与 `theme::apply`，建立状态和连接两个 mpsc 通道，初始页为连接页。
- 帧循环：`WagApp::ui` 每帧调用 `poll_background` 排空后台结果并更新 `service`、`connections`、缓存与调度器状态；`maybe_start_refresh` 仅当调度器 `try_start` 允许时启动线程；随后 `request_repaint_after(200ms)` 并绘制顶部状态栏、左侧导航与中央页面。
- 刷新线程：`spawn_status_request` 在 `ui-status` 线程调用 `PipeClient::new().status(800ms)` 发送结果；`spawn_connections_scan` 把 `ProcessPathCache` 移入 `ui-conn-scan` 线程调用 `scan_tcp_connections_with_cache`，计时并回传；后台结果到达后由 `mark_finished` 结束在途状态。
- 连接页：`connections_page` 渲染标题、连接总数、上次扫描耗时与搜索框；搜索通过 `connection_matches` 对进程名、路径、PID、本地/远端地址和状态做大小写不敏感匹配；结果用 `egui_extras::TableBuilder` 行虚拟化渲染六列表格。
- 设置页：`settings_page` 提供语言与主题单选，变更时调用 `theme::apply` 并 `save_settings` 以 schema 1 写入设置文件；同时展示数据目录路径与关于信息。
- 连接扫描：`crates/corelib/src/tcp.rs:scan_tcp_connections_with_cache` 分别查询 IPv4/IPv6 `GetExtendedTcpTable`，`port_from_raw` 按网络字节序取低 16 位端口，`ProcessPathCache::resolve` 用 `OpenProcess` + `QueryFullProcessImageNameW` 解析进程路径，解析失败不写入缓存；结果按进程名、PID、地址排序。
- 自检入口：`ui.exe --check` → `crates/ui/src/main.rs:run_check` 打印数据目录与字体路径，探测默认服务管道 500ms，扫描 TCP 连接，全部成功时输出 `UI CHECK OK` 并返回 0，扫描失败返回 1。
- 单实例：图形入口获取 `Local\WinAppGuard.UI` 互斥体，第二个实例输出已在运行提示并返回退出码 2。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/ui/src/main.rs` | 图形入口与无窗口自检 | `run_gui`、`run_check` | 依赖 `eframe`、`PipeClient`、`SingleInstance` |
| `crates/ui/src/app.rs` | 应用状态、页面与后台刷新 | `WagApp`、`connection_matches`、`format_uptime`、`UiSettings` | 依赖 `UiRefreshScheduler`、`JsonStateFile`、`egui_extras` |
| `crates/ui/src/refresh.rs` | 统一刷新调度 | `RefreshTask`、`UiRefreshScheduler` | 独立节流、在途去重、手动刷新 |
| `crates/ui/src/i18n.rs` | 中英文文案 | `Lang`、`Text` | 所有页面与控件文案集中映射 |
| `crates/ui/src/theme.rs` | 主题与中文字体 | `preferred_font_path`、`install_fonts`、`apply` | 从系统字体目录挑 CJK 字体加入回退链 |
| `crates/corelib/src/tcp.rs` | TCP 表扫描与进程路径缓存 | `scan_tcp_connections_with_cache`、`TcpConnection`、`ProcessPathCache` | 依赖 IpHelper 与 `OpenProcess` |

## 4. 数据流 / 关键流程

1. 启动读取设置文件与主题，进入连接页并触发首次状态与连接刷新。
2. 状态线程通过控制面查询服务，连接线程扫描本机 TCP 表并回填进程路径缓存。
3. 结果通过 mpsc 回到 UI 线程，更新状态栏、连接列表和调度器在途标记。
4. 用户输入搜索词时仅对内存连接列表做字段过滤；设置变更立即应用并原子保存到设置文件。

## 5. 对外接口

- UI：egui 桌面窗口，9 个页面中连接页与设置页可用，其余页为 P1–P8 占位提示。
- CLI：`ui.exe --check` 无窗口自检、`--version`、`--help`；无参数启动图形界面。
- IPC：通过 `contracts::PipeClient` 调用控制面 `status` 命令，协议见 [控制面协议](../控制面协议/README.md)。

## 6. 配置与依赖

- 环境变量：`WAG_LOCAL_DATA_DIR`、`WAG_SERVICE_DATA_DIR` 覆盖界面/服务目录；`--check` 与图形启动只读这些路径。
- 第三方：`eframe` / `egui_extras` 0.38，`serde` / `serde_json`；系统字体从 `C:\Windows\Fonts` 查找微软雅黑、黑体或宋体作为 CJK 回退。
- 数据表：无；界面设置使用 `JsonStateFile` schema 1。

## 7. 已知限制与注意事项

- P0 只有连接页与设置页有实际功能，流量、防护、黑名单、严格白名单、记录、DNS、IDS 页面均为占位文案。
- 连接页是本机主动扫描，不与服务共享连接快照；后续若增加云查、签名或域名归属需评估是否引入服务端能力。
- GUI 没有像素级自动化测试，当前由模型单测、调度器单测与 `ui.exe --check` 覆盖；完整交互需手动验证。
- 字体路径固定为 Windows 系统目录，非中文系统可能找不到候选字体，界面回退默认字体。
- 修改 TCP 解析字段或连接搜索字段会同时影响连接页展示与测试，见 [map.md](../../map.md)。

## 8. 业务规则

- [INV-007](../../invariants.md) —— 界面设置文件沿用原子写与损坏备份策略，不静默覆盖损坏文件。

## 9. 设计理由

- [连接页本地扫描与统一刷新调度](../../decisions/连接页本地扫描与统一刷新调度.md) —— 连接数据留在界面本地扫描，刷新统一由调度器按任务节流与去重。

## 10. 已知坑点

- [界面连接搜索匹配不到大写状态](../../pitfalls/界面连接搜索匹配不到大写状态.md) —— 搜索比较必须把状态字符串也转成小写后再匹配。
- [TCP 端口字节序解码错误](../../pitfalls/TCP端口字节序解码错误.md) —— TCP 表端口低 16 位是网络字节序，测试与实现都要按字节布局处理。
