# 技术架构

- 最后校验：2026-12-17

## 技术栈与版本

| 层 | 选型 | 版本 | 备注 |
|---|---|---|---|
| 语言 | Rust | 1.98 稳定版 | edition 2021，Windows x64 |
| 框架 | eframe / egui + egui_extras | 0.38 | UI 使用 glow 渲染，默认字体 + 系统 CJK 字体回退 |
| 托盘 | tray-icon | 0.25 | Windows 托盘图标与菜单，关闭默认跨平台特性 |
| 抓包 | Npcap 动态加载 | 本机安装版本，最低 1.80 | 不静态链接、不随包分发驱动；缺失时流量页降级提示 |
| 数据库 | SQLite（rusqlite bundled） | rusqlite 0.32 | 审计、DNS 与流量累计存 `winappguard.db`；状态配置仍用 JSON/JSONL |
| 缓存 | 无 | — | 进程内 HashMap 与内存通道 |
| 消息队列 | 无 | — | 本地命名管道 + 标准库 mpsc |

## 分层与模块

```text
ui (egui 外壳/连接扫描/规则页/提权与自启/托盘)
  └─ contracts (IPC 帧/客户端/规则 DTO) + corelib (路径/状态/日志/TCP/签名)

svc (Windows 服务/模块宿主/控制面/规则管理/记录层/配置完整性/流量统计/新程序守卫/反扫描/局域网安全/提权助手)
  ├─ contracts (协议/策略表/客户端/DTO)
  ├─ corelib (路径/日志/单实例/状态/TCP/签名/DNS缓存与ETW)
  ├─ wfp (WFP 引擎/过滤器/IP与入站封禁/严格模式/DACL/拦截事件订阅)
  ├─ rules (规则书/到期/作用域/导入导出/文件夹/放行规划)
  ├─ history (SQLite 审计/DNS/流量累计仓储)
  ├─ configguard (只读本机配置完整性采集与分析)
  ├─ npcap (动态加载 wpcap、设备枚举、可复用抓包会话、报文头解析)
  ├─ traffic (本地端口归属、流量聚合、速率与 5 分钟曲线)
  ├─ antiscan (SYN 解析、本机地址枚举、扫描阈值分析)
  └─ lan (Ethernet/VLAN/ARP/DHCP/IPv6/DNS/名称解析分析、设备表、OUI 厂商)

corelib、wfp、rules、history、configguard、npcap、traffic、antiscan、lan 不依赖 svc/ui；contracts 不依赖其他业务 crate；rules 依赖 contracts 与 wfp 做路径校验，不直接打开 WFP 会话；traffic 依赖 npcap/corelib/contracts；antiscan 与 lan 为纯领域库，不打开 Npcap 或 WFP 会话；只有 svc 打开 SQLite 历史库、编排抓包线程与动态 WFP 临时封禁。
```

## 目录结构

| 目录 | 职责 | 不该放什么 |
|---|---|---|
| `crates/contracts/` | IPC 帧格式、命令声明、权限策略表、响应 DTO、管道客户端 | Windows 服务逻辑、WFP 调用、UI 状态 |
| `crates/corelib/` | 数据目录、原子状态文件、JSONL 事件日志、按天文件日志、单实例、时钟、TCP 连接扫描 | 协议命令语义、WFP 过滤器、界面控件 |
| `crates/wfp/` | WFP 会话、子层、过滤器 CRUD、确定性键、描述前缀、IP/作用域过滤器（含入站 ALE_AUTH_RECV_ACCEPT V4/V6 临时封禁）、动态严格模式会话、DACL 检查、程序路径校验、拦截事件订阅、Smoke 诊断程序 | 服务模块生命周期、UI 与 IPC 路由 |
| `crates/history/` | SQLite 审计/DNS/流量累计表结构、分页查询、清空、保留期裁剪、损坏库备份重建 | 界面直连、业务规则判断、WFP/ETW 调用 |
| `crates/npcap/` | Npcap 定位与版本、动态加载 wpcap、设备枚举、可复用抓包会话、TCP/UDP 报文头解析 | 静态链接驱动、读取载荷、解析业务协议、UI 状态 |
| `crates/traffic/` | 本地端口归属表、程序/网卡流量聚合、速率与 5 分钟曲线 | Npcap 会话管理、SQLite 持久化、UI 绘制 |
| `crates/configguard/` | 只读本机配置采集、hosts 归一化、基线与变化比较、告警冷却 | 自动回滚/写系统配置、服务生命周期、UI 渲染 |
| `crates/antiscan/` | SYN 报文头解析、本机地址枚举、60 秒/10 秒滑动窗口阈值分析、敏感度与冷却 | Npcap/WFP 会话、服务线程、UI 渲染 |
| `crates/lan/` | Ethernet/VLAN/ARP/DHCP/DHCPv6/ICMPv6/DNS/LLMNR/NBNS/mDNS 解析、四类分析器、有界设备表、OUI 厂商、ARP 缓存读取 | Npcap/WFP 会话、服务线程、UI 渲染 |
| `crates/rules/` | 程序/IP 规则模型、规则名、到期与作用域编码、分组清理、导入导出文档、文件夹 `.exe` 快照扫描、严格模式放行名单规划 | WFP 会话调用、服务持久化、UI 控件状态 |
| `crates/svc/` | 服务入口与 SCM 集成、模块宿主、内置模块、控制面管道服务器、命令路由、规则权威状态与定时维护、审计/DNS/流量服务与配置完整性服务、新程序守卫/反扫描/局域网服务、提权助手、自检 | UI 渲染、规则展示、界面直连数据库 |
| `crates/ui/` | egui 应用外壳、刷新调度、连接页筛选/汇总/签名与动作、规则页、严格模式页、记录页、DNS 页、流量页、新程序提醒页、防护配置完整性/反扫描/局域网安全子页、提权调用、开机自启、托盘、主题字体、本地化、设置持久化 | 直接调用 WFP、直接打开 SQLite 或服务端数据文件、直接加载 Npcap |
| `docs/` | 重写分析与基线文档、本 atlas 项目地图 | 生成的 API 文档或临时草稿 |
| `tools/` | PowerShell 内存测量脚本 | 业务运行时逻辑 |

## 关键第三方库

| 库 | 用途 | 引入原因（一句话） | 注意事项 |
|---|---|---|---|
| `windows-sys` 0.61 | 直接调用 Win32 API | 保持零额外运行时依赖并精确控制句柄和 WFP 结构 | 各 crate 只开所需 feature；原始句柄需 RAII 封装 |
| `eframe` / `egui_extras` 0.38 | 桌面窗口、虚拟化表格 | 比 WinForms 常驻内存低且纯 Rust | 0.38 的 `eframe::App` 必须实现 `ui` 方法；字体需自行挂 CJK 回退 |
| `tray-icon` 0.25 | 系统托盘图标与菜单 | 提供 Windows 托盘入口与显示/退出动作 | 默认特性关闭；事件通过全局 receiver 在主循环轮询 |
| `serde` / `serde_json` | 协议帧、状态与事件序列化 | 与 IPC JSON 负载一致，便于调试 | 帧长度上限 64 KiB；枚举字符串是协议的一部分 |
| `thiserror` 2 | 错误类型派生 | 统一错误展示与来源转换 | crate 不能命名为 `core`，否则 `::core` 解析被遮蔽 |
| `sha2` 0.10 | 生成确定性 WFP FilterKey 与规则名短哈希 | 复刻原版 .NET 的 GUID 字节布局并保持规则名稳定 | 种子去空白规则和字节序变更会导致既有过滤器失联 |
| `rusqlite` 0.32（bundled） | SQLite 审计/DNS/流量累计仓储 | 无需系统预装 SQLite，事务/索引/迁移可控 | 仅服务进程打开；bundled 需要本机 C 编译器构建 |
| Npcap（运行时 DLL） | 网卡抓包与包头解析 | 唯一字节/包流量口径，并复用于反扫描 SYN 与局域网帧抓包 | 需用户安装 Npcap；通过 `LoadLibraryW` 动态加载，不做静态链接；各服务使用独立会话 |
| `chrono` 0.4 | 本地时间与日志时间戳 | 日志和备份文件名按本地时间展示 | 状态文件 schema 与时间格式不混用 |

## 配置与环境变量

| 变量 | 含义 | 默认值 | 必填 |
|---|---|---|---|
| `WAG_SERVICE_DATA_DIR` | 覆盖服务数据根目录 | `%ProgramData%\WinAppGuard` | 否 |
| `WAG_LOCAL_DATA_DIR` | 覆盖界面数据根目录 | `%LOCALAPPDATA%\WinAppGuard` | 否 |
| `ProgramData` | 未设置 `WAG_SERVICE_DATA_DIR` 时的系统基准目录 | 读取系统环境变量，缺失回退 `C:\ProgramData` | 否 |
| `LOCALAPPDATA` | 未设置 `WAG_LOCAL_DATA_DIR` 时的系统基准目录 | 读取系统环境变量，缺失回退 `C:\Users\Public` | 否 |
| `SystemRoot` | `wfp-smoke` 默认目标 `notepad.exe` 所在系统目录 | 缺失回退 `C:\Windows` | 否 |

## 编码约定

- 命名规范：crate 使用短名 `contracts`、`corelib`、`wfp`、`svc`、`ui`、`antiscan`、`lan` 等；代码符号沿用英文，文档与用户文案用中文；禁止把 `corelib` 改回 `core`。
- 分层规则：依赖方向为 `ui/svc → wfp/contracts/corelib`；`contracts` 不依赖 `wfp/svc/ui`，`wfp` 不依赖 `svc/ui`，`antiscan`/`lan` 为纯领域库不依赖 `svc/ui/npcap/wfp`；例如 `crates/contracts/src/lib.rs` 只导出协议常量与客户端类型，不引用 WFP。
- 错误处理：错误类型用 `thiserror` 派生并带上下文；权限或协议校验失败返回明确错误码；不在库代码 panic 作为控制流；FFI 返回码经 `map_error` 或 `win32_error` 转换；`RuleError` 在路由层映射为 `InvalidRequest`/`NotFound`/`Conflict`/`Internal`；非管理员下 WFP 订阅、DNS ETW 与 Npcap 抓包失败降级为错误状态与日志。
- 日志规范：服务日志通过 `FileLog` 写入按天文件，固定级别 `INFO`/`WARN`/`ERROR`，错误码以 `WAG-` 开头；不在日志中记录凭据或大块原始报文。
- 测试规范：纯逻辑和协议单测随 crate 放置，规则管理用 `MemoryBackend`、审计/配置用临时 SQLite/内存库与注入输入、流量用合成报文与注入聚合测试避免依赖管理员；跨进程管道和 CLI 放 `crates/*/tests/`；需要管理员权限且会写系统状态的测试标 `#[ignore]`，不在普通 `cargo test` 中执行。
- 技术红线：WFP 写入、持久对象和 SCM 操作只在服务端或显式工具中调用；写命令必须由服务端按客户端令牌校验提权；受保护进程只能放行不能被阻止；动态会话不能创建持久化对象且严格模式不得落盘；新程序/反扫描/局域网临时阻止与封禁同样只存在动态会话，状态只存记录用于重启恢复；状态/历史数据库损坏必须保留备份而非覆盖；界面禁止直连 SQLite；配置完整性只读告警不自动回滚；流量统计唯一口径为 Npcap 且只解析包头不读载荷；反扫描与局域网检测默认关闭、只解析协议头不读载荷；UTF-8 中文 PowerShell 脚本需带 BOM 以兼容 PowerShell 5.1。

## 与规则、理由、坑点的边界

模块间隐性依赖见 [map.md](map.md)，取舍见 [decisions/](decisions/)，坑见 [pitfalls/](pitfalls/)；功能专属条目就近放 `features/<功能>/`。
