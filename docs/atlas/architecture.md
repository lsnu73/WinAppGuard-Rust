# 技术架构

- 最后校验：2026-12-22

## 技术栈与版本

| 层 | 选型 | 版本 | 备注 |
|---|---|---|---|
| 语言 | Rust | 1.98 稳定版 | edition 2021，Windows x64 |
| 框架 | eframe / egui + egui_extras | 0.38 | UI 使用 glow 渲染，默认字体 + 系统 CJK 字体回退，标题粗体加载 `msyhbd.ttc` |
| 托盘 | tray-icon | 0.25 | Windows 托盘图标与菜单，关闭默认跨平台特性 |
| 抓包 | Npcap 动态加载 | 本机安装版本，最低 1.80 | 不静态链接、不随包分发驱动；缺失时流量页降级提示 |
| 数据库 | SQLite（rusqlite bundled） | rusqlite 0.32 | 审计、DNS 与流量累计存 `winappguard.db`；状态配置仍用 JSON/JSONL |
| 缓存 | 无 | — | 进程内 HashMap 与内存通道 |
| 消息队列 | 无 | — | 本地命名管道 + 标准库 mpsc + incidents 有界双队列 TelemetryBus |

## 分层与模块

```text
ui (egui 外壳/连接扫描/规则页/提权与自启/托盘/软件更新)
  └─ contracts (IPC 帧/客户端/规则 DTO) + corelib (路径/状态/日志/TCP/签名)

svc (Windows 服务/模块宿主/控制面/规则管理/记录层/配置完整性/流量统计/新程序守卫/反扫描/局域网安全/提权助手)
  ├─ contracts (协议/策略表/客户端/DTO)
  ├─ corelib (路径/日志/单实例/状态/TCP/签名/DNS缓存与ETW)
  ├─ wfp (WFP 引擎/过滤器/IP与入站封禁/严格模式/DACL/拦截事件订阅)
  ├─ rules (规则书/到期/作用域/导入导出/文件夹/放行规划)
  ├─ history (SQLite 审计/DNS/流量累计仓储)
  ├─ configguard (只读本机配置完整性采集与分析)
  ├─ npcap (动态加载 wpcap、设备枚举、可复用抓包会话、报文头解析)
  ├─ traffic (本地端口归属、流量聚合、速率与 10 分钟曲线)
  ├─ antiscan (TCP SYN/UDP/ICMP 解析、本机地址枚举、监听表/去重、扫描阈值分析)
  ├─ dnsmon (独立 DNS 绕过计数与 UDP/53 DNS TTL 追踪纯逻辑)
  └─ lan (Ethernet/VLAN/ARP/DHCP/IPv6/DNS/名称解析分析、设备表、网关/DHCP 快照、主动扫描、OUI 厂商)

corelib、wfp、rules、history、configguard、npcap、traffic、antiscan、dnsmon、lan、ids、netdetect、processmon、incidents、protected 不依赖 svc/ui；contracts 不依赖其他业务 crate；rules 依赖 contracts 与 wfp 做路径与目标规则校验；ids/netdetect/processmon/incidents 为纯领域/轮询库，不直接打开 WFP；protected 提供密码学/DPAPI/ACL/密钥存储；只有 svc 打开 SQLite 历史库、编排抓包/轮询线程、受保护验证与动态 WFP 封禁。
```

## 目录结构

| 目录 | 职责 | 不该放什么 |
|---|---|---|
| `crates/contracts/` | IPC 帧格式、命令声明、权限策略表、响应 DTO、公共 IP 范围解析、管道客户端 | Windows 服务逻辑、WFP 调用、UI 状态 |
| `crates/corelib/` | 数据目录、原子状态文件、JSONL 事件日志、按天文件日志、单实例、时钟、TCP 连接扫描、PE 版本资源公司名读取 | 协议命令语义、WFP 过滤器、界面控件 |
| `crates/wfp/` | WFP 会话、子层、过滤器 CRUD、确定性键、描述前缀、IP/作用域/远端与本地端口条件过滤器（含入站 ALE_AUTH_RECV_ACCEPT V4/V6 临时封禁）、动态严格模式会话、DACL 检查、程序路径校验、拦截事件订阅、Smoke 诊断程序 | 服务模块生命周期、UI 与 IPC 路由、策略语义解析 |
| `crates/history/` | SQLite 审计/DNS/流量累计表结构、分页查询、清空、保留期裁剪、损坏库备份重建 | 界面直连、业务规则判断、WFP/ETW 调用 |
| `crates/npcap/` | Npcap 定位与版本、动态加载 wpcap、设备枚举、可复用抓包会话、TCP/UDP 报文头解析 | 静态链接驱动、读取载荷、解析业务协议、UI 状态 |
| `crates/traffic/` | 本地端口归属表、程序/网卡流量聚合、速率与 10 分钟曲线 | Npcap 会话管理、SQLite 持久化、UI 绘制 |
| `crates/configguard/` | 只读本机配置采集、hosts 归一化、基线与变化比较、告警冷却 | 自动回滚/写系统配置、服务生命周期、UI 渲染 |
| `crates/antiscan/` | TCP SYN/UDP/ICMP 报文头解析、本机地址枚举、UDP 监听表/去重、滑动窗口阈值分析、敏感度与冷却 | Npcap/WFP 会话、服务线程、UI 渲染 |
| `crates/dnsmon/` | 系统 DNS 枚举缓存、DNS 绕过计数、UDP/53 DNS 响应元数据解析与 TTL 追踪（512 域/30min） | Npcap/WFP 会话、服务线程、原始报文落盘、UI 渲染 |
| `crates/lan/` | Ethernet/VLAN/ARP/DHCP/DHCPv6/ICMPv6/DNS/LLMNR/NBNS/mDNS 解析、四类分析器、有界设备表、OUI 厂商、ARP 缓存读取、虚拟网卡过滤、网关/DHCP 快照与主动扫描 | Npcap/WFP 会话、服务线程、UI 渲染 |
| `crates/ids/` | FlowCollector、beaconing/scan/lateral/DNS 规则、保守/标准敏感度、抑制匹配、ThreatFox CSV 解析与 IP/域名匹配 | Windows API、线程、UI 渲染 |
| `crates/netdetect/` | Suricata eve.json 解析/增量读取、规则分类与拼接、yaml 渲染、ET Open 规则包解压导入、封禁目标校验 | 启动 Suricata、WFP 调用、状态持久化 |
| `crates/processmon/` | Toolhelp32 进程快照表、进程轮询监视器、LOLBin 匹配、程序画像存储与原子保存、进程路径查询 | ETW、服务模块、UI 渲染 |
| `crates/incidents/` | TelemetryBus 有界双队列、三条 Story IncidentEngine、节点/边/裁决、JSON/Markdown 导出 | SQLite 访问、事件采集、UI 渲染 |
| `crates/protected/` | ECDSA P-256 CNG 密钥/签名/验签、DPAPI、所有者 ACL/SDDL、ProtectedStore 生命周期与旧版配置/PKCS#8 兼容 | 服务管道、SCM、规则/检测业务 |
| `crates/rules/` | 程序/IP/文件夹规则与通用策略规则模型、规则冲突检测、规则名、到期与作用域编码、分组清理、导入导出文档、文件夹 `.exe` 快照扫描、严格模式放行名单规划 | WFP 会话调用、服务持久化、UI 控件状态 |
| `crates/svc/` | 服务入口与 SCM 集成、模块宿主（18 模块，含 order 45 dns-monitor）、控制面管道服务器（含受保护签名）、命令路由、规则/功能总控/审计/DNS/独立 DNS 监控/配置/流量/新程序/反扫描/局域网/进程/网络封禁/首次请求/IDS/网络检测/事件链服务、受保护运行时与界面开关维护命令、服务描述刷新与默认 DACL 恢复、迁移、提权助手、自检 | UI 渲染、规则展示、界面直连数据库 |
| `crates/ui/` | egui 应用外壳（12 页，含规则/健康度/联网权限）、统一 5 秒刷新调度、顶部菜单无页名标题、规则页与页签弹窗/进程选择窗口/系统文件对话框（支持编辑程序/IP 规则并转换为策略规则）、健康度功能总控开关、连接页筛选/汇总/列显示/横向滚动/右键阻止菜单/公司名悬浮/签名缓存、通用列表与右键菜单、底部状态栏模块状态悬浮网格与服务离线指引/启动服务按钮、专业设置与统计标签 tooltip、所有输入框右侧圆形清空图标、联网权限页防火墙开关与白名单右键菜单、独立视口联网申请弹窗、记录/DNS/流量/防护/IDS/网络检测/事件链页、设置页关于面板（移除版本/协议调试行、Markdown 版本说明、“下载版本 vX”按钮）、导出/清理面板（另存为对话框导出 `WinAppGuard.Export` v1、导入校验后应用配置并提权导入规则/防火墙、测试数据清理）、受保护模式按钮开关与启动权限设置、普通用户非强制权限提醒、关闭确认直接退出选项、IP 归属与地理位置查询与随视口收缩的离线地图详情弹窗、CLI/doctor/诊断包、受保护签名器初始化、提权调用、开机自启、托盘权限显示与管理员重启、主题三档跟随系统、本地化、设置持久化 | 直接调用 WFP、直接打开 SQLite 或服务端数据文件、直接加载 Npcap（IP 归属与地理位置固定只连 whois.cymru.com:43 与 ipwho.is:443，默认关闭；地图只读内嵌数据；规则下载只连 rules.emergingthreats.net:443；软件更新只连占位 GitHub Releases API/资产地址且仅手动触发）、收集 protected-mode 私钥 |
| `docs/` | 重写分析与基线文档、本 atlas 项目地图 | 生成的 API 文档或临时草稿 |
| `scripts/` | 版本控制脚本、最新语义版本 Tag 选择与脚本测试 | 业务运行时逻辑、Rust 源码 |
| `installer/` | Inno Setup Windows 安装包定义 | 服务业务逻辑、WFP 实现 |
| `.github/workflows/` | CI 与 tag 推送 Windows 发布流水线 | 业务代码 |
| `tools/` | PowerShell 内存测量与修复脚本 | 业务运行时逻辑 |

## 关键第三方库

| 库 | 用途 | 引入原因（一句话） | 注意事项 |
|---|---|---|---|
| `windows-sys` 0.61 | 直接调用 Win32 API、WinHTTP 与系统外壳 | 保持零额外运行时依赖并精确控制句柄、WFP 结构、HTTPS 请求、文件选择与 ShellExecuteW | 各 crate 只开所需 feature；原始句柄需 RAII 封装；UI 的 WinHTTP 用于固定主机地理查询、ET Open 规则包下载与 GitHub Release 软件更新检查/下载，测试进程可能被本机防火墙拦截 |
| `flate2` 1 | 解压 ET Open `.tar.gz` 规则包 | `netdetect` 在服务进程内解析 tar 流并写入规则目录，不依赖外部解压程序 | 仅用于规则导入；解析器限制单文件 32MB、总计 64MB 并拒绝无法识别的文件名 |
| `eframe` / `egui_extras` 0.38 | 桌面窗口、虚拟化表格 | 比 WinForms 常驻内存低且纯 Rust | 0.38 的 `eframe::App` 必须实现 `ui` 方法；字体需自行挂 CJK 回退 |
| `tray-icon` 0.25 | 系统托盘图标与菜单 | 提供 Windows 托盘入口与显示/退出动作 | 默认特性关闭；事件通过全局 receiver 在主循环轮询 |
| `serde` / `serde_json` | 协议帧、状态与事件序列化 | 与 IPC JSON 负载一致，便于调试 | 帧长度上限 4 MiB（与原版 ServiceProtocol.MaxMessageBytes 一致）；枚举字符串是协议的一部分 |
| `thiserror` 2 | 错误类型派生 | 统一错误展示与来源转换 | crate 不能命名为 `core`，否则 `::core` 解析被遮蔽 |
| `sha2` 0.10 | 生成确定性 WFP FilterKey 与规则名短哈希 | 复刻原版 .NET 的 GUID 字节布局并保持规则名稳定 | 种子去空白规则和字节序变更会导致既有过滤器失联 |
| `rusqlite` 0.32（bundled） | SQLite 审计/DNS/流量累计仓储 | 无需系统预装 SQLite，事务/索引/迁移可控 | 仅服务进程打开；bundled 需要本机 C 编译器构建 |
| Npcap（运行时 DLL） | 网卡抓包与包头解析 | 唯一字节/包流量口径，并复用于反扫描 TCP/UDP/ICMP、局域网帧抓包、可选独立 DNS 监控与网络检测设备枚举 | 需用户安装 Npcap；通过 `LoadLibraryW` 动态加载，不做静态链接；各服务使用独立会话 |
| Suricata（可选外部 exe） | 网络被动检测告警 | 复用规则生态；不随仓库分发且保持独立程序 | 默认关闭，按已保存路径/`WAG_SURICATA_EXE`/`ProgramData`/`Program Files` 查找；缺失不写 `last_error`，由状态诊断字段与界面原因面板提示；界面不提供文件选择器 |
| `ipwho.is`（第三方 HTTPS 服务） | IP 地理位置、运营商、ASN 与经纬度查询 | 免 Key 且返回实际接入地，修正 WHOIS 注册国家偏差 | 默认关闭，仅在设置页确认开启后由界面进程发送公网 IP；见 [interfaces.md](interfaces.md) 与 INV-029 |
| GitHub Releases API（第三方 HTTPS 服务） | 软件更新检查与 Windows 安装包资产下载 | 复用 GitHub Release 作为单一发布来源，无需自建更新服务 | API 地址指向 `lsnu73/WinAppGuard-Rust` 的 Releases API；仅设置页手动点击时由界面进程请求，不自动检查/不静默安装；见 [interfaces.md](interfaces.md) |
| `chrono` 0.4 | 本地时间与日志时间戳 | 日志和备份文件名按本地时间展示 | 状态文件 schema 与时间格式不混用 |
| Windows CNG/DPAPI | ECDSA P-256、DPAPI 用户级加密 | 受保护模式避免引入第三方密码学依赖 | 旧 C# PKCS#8 私钥需 DER 解析转换；私钥不落日志/诊断包 |

## 配置与环境变量

| 变量 | 含义 | 默认值 | 必填 |
|---|---|---|---|
| `WAG_SERVICE_DATA_DIR` | 覆盖服务数据根目录 | `%ProgramData%\WinAppGuard` | 否 |
| `WAG_LOCAL_DATA_DIR` | 覆盖界面数据根目录 | `%LOCALAPPDATA%\WinAppGuard` | 否 |
| `ProgramData` | 未设置 `WAG_SERVICE_DATA_DIR` 时的系统基准目录 | 读取系统环境变量，缺失回退 `C:\ProgramData` | 否 |
| `LOCALAPPDATA` | 未设置 `WAG_LOCAL_DATA_DIR` 时的系统基准目录 | 读取系统环境变量，缺失回退 `C:\Users\Public` | 否 |
| `SystemRoot` | `wfp-smoke` 默认目标 `notepad.exe` 所在系统目录 | 缺失回退 `C:\Windows` | 否 |

## 编码约定

- 命名规范：crate 使用短名 `contracts`、`corelib`、`wfp`、`svc`、`ui`、`antiscan`、`lan`、`protected`、`ids`、`netdetect`、`processmon`、`incidents` 等；代码符号沿用英文，文档与用户文案用中文；禁止把 `corelib` 改回 `core`。
- 分层规则：依赖方向为 `ui/svc → wfp/contracts/corelib`；`contracts` 不依赖 `wfp/svc/ui`，`wfp` 不依赖 `svc/ui`，`antiscan`/`lan` 为纯领域库不依赖 `svc/ui/npcap/wfp`；例如 `crates/contracts/src/lib.rs` 只导出协议常量与客户端类型，不引用 WFP。
- 界面规范：视觉基线为 `design/ui-redesign.html`（工具属性、无阴影无动画、1px 边框分区）；浅/深色板、文本角色、按钮、面板、面板标题页签 `panel_head_tabs`、分段控件、徽标与气泡确认定义在 `crates/ui/src/design.rs`，状态条/表单网格/弹性表单/分列/字段卡片（`field_card_column`/`field_group`/`field_inline_row`/`field_row_divider`）等布局组件与有提示的表单项/状态项定义在 `crates/ui/src/design/layout.rs`，页面统一经 `design::*` 取色、排版与绘制徽标，输入框统一经 `design::singleline_input`/`singleline_input_limit`/`multiline_input` 渲染并由组件绘制清空图标，确认气泡支持 `confirm_popup`/`confirm_popup_state`/`confirm_popup_open`，专业标签提示文案集中在 `crates/ui/src/app/tooltips.rs`，主题切换走 `theme::apply_resolved` → `design::install`，标题粗体用 `theme::bold_family`；页面函数禁止写死色值、阴影或自绘重复组件，新增组件先落 `design.rs` 或 `crates/ui/src/design/layout.rs` 并补无头布局/令牌单测。列表页签使用 `panel_head_tabs` 替代标题文字，行操作统一用右键菜单，行内操作按钮与“操作”列不新增；分段/页签组件必须复用 `segmented_frame`/`seg_item` 以保持圆角外框连续；弹窗底栏右对齐必须用固定高度的 `allocate_ui_with_layout`，禁止在垂直布局底栏直接调用会占满剩余空间的 `with_layout`。
- 模块拆分：单个源文件只承载单一职责；界面页面放入 `crates/ui/src/app/pages/`，界面通用逻辑按表格/标签/格式化/查询/后台拆到 `crates/ui/src/app/` 子模块，CLI 按解析/执行/输出/诊断拆分；服务与领域库超过约千行时按领域拆到同名目录子模块，私有共享项经父模块 re-export 或 `pub(super)` 暴露；内联测试移入同级 `tests.rs`，避免主源文件继续膨胀。
- 错误处理：错误类型用 `thiserror` 派生并带上下文；权限或协议校验失败返回明确错误码；不在库代码 panic 作为控制流；FFI 返回码经 `map_error` 或 `win32_error` 转换；`RuleError` 在路由层映射为 `InvalidRequest`/`NotFound`/`Conflict`/`Internal`；非管理员下 WFP 订阅、DNS ETW 与 Npcap 抓包失败降级为错误状态与日志。
- 日志规范：服务日志通过 `FileLog` 写入按天文件，固定级别 `INFO`/`WARN`/`ERROR`，错误码以 `WAG-` 开头；不在日志中记录凭据或大块原始报文；非只读用户操作由 `CommandRouter::dispatch_with_permissions` 统一记录 `WAG-OP-001`（成功）与 `WAG-OP-002`（失败/权限拒绝），含操作中文名、命令名与截断后的参数摘要。
- 测试规范：纯逻辑和协议单测随 crate 放置，规则管理用 `MemoryBackend`、审计/配置/事件链用临时 SQLite/内存库与注入输入、检测用合成报文/事件与注入时钟避免依赖管理员/外部引擎；跨进程管道、受保护集成与 CLI 放 `crates/*/tests/`；需要管理员权限且会写系统状态的测试标 `#[ignore]`，不在普通 `cargo test` 中执行。
- 技术红线：WFP 写入、持久对象和 SCM 操作只在服务端或显式工具中调用；严格模式范围白名单不得整程序放行、篡改巡检不得误建/误删规则；策略规则写入前须整条校验并向 WFP 展开（方向限制生成反方向阻止、冲突阻止优先，见 INV-034）；状态文件须按路径串行且临时文件唯一；高 PPS 采样必须按采样前速率决策并标注估算；受保护安装失败须回滚；写命令必须由服务端按客户端令牌/SID/受保护签名校验；功能总控开关必须走统一写命令并持久化；受保护进程只能放行不能被阻止；动态会话不能创建持久化对象且严格模式/首次请求守卫不得落盘；新程序隔离/反扫描/局域网/首次请求/网络封禁同样只存在动态会话；受保护配置损坏失败关闭、私钥不进日志/诊断包；模块健康状态必须区分宿主状态与功能开关（Disabled/Idle/Degraded/Stopped）；状态/历史数据库损坏保留备份；界面禁止直连 SQLite；配置完整性只读告警不自动回滚；流量统计唯一口径为 Npcap 且只解析包头不读载荷；检测默认关闭且只解析协议元数据；事件链不落命令行；UTF-8 中文 PowerShell 脚本需带 BOM。

## 与规则、理由、坑点的边界

模块间隐性依赖见 [map.md](map.md)，取舍见 [decisions/](decisions/)，坑见 [pitfalls/](pitfalls/)；功能专属条目就近放 `features/<功能>/`。
