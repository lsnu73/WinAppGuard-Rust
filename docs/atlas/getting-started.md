# 开发指南

- 最后校验：2026-12-26

> 命令均在 Windows x64 / Git Bash 或 PowerShell 中按仓库根目录给出；未在本轮重新执行的项沿用此前验证结果。

## 前置要求

- Rust 稳定版 >= 1.98，包含 `rustfmt` 与 `clippy` 组件。
- Windows 10/11 x64，具备 Win32 WFP 与 SCM API；流量统计、反扫描与局域网安全检测需安装 Npcap（建议启用 WinPcap 兼容模式，最低版本 1.80）；网络被动检测需可选的外部 Suricata 8.x 与规则文件。
- 安装 GDI/OpenGL 可用的桌面会话用于启动 egui 窗口。
- 管理员 PowerShell 用于安装/启停服务与运行 `#[ignore]` 的 WFP 写入测试。

## 生命周期命令

### 一次性初始化

当前只需拉取 Rust 依赖并确认工具链可用，无需生成配置文件或初始化数据库。

```bash
rustup show  # 查看当前工具链
cargo fetch  # 下载 Cargo.lock 锁定的依赖到本机 Cargo 缓存
```

影响：只写本机 Cargo 缓存与仓库内 `target/` 之外的 Cargo 元数据，不改全局配置。

### 构建

编译 workspace 内全部库与二进制，产出 `svc.exe`、`ui.exe`、`wfp-smoke.exe`。

```bash
cargo build --workspace  # 调试构建，产物在 target/debug
```

或

```bash
cargo build --workspace --release  # 发布构建，开启 workspace 的 LTO/单 codegen unit/strip
```

影响：只写 `target/` 目录，不联网，不安装或升级系统组件（首次缺少依赖时 Cargo 会联网）。

### 运行

#### 调试环境

直接运行服务控制台模式与界面自检，不需要安装 Windows 服务。

```bash
cargo run -p svc -- --selftest  # 用临时目录与独立管道执行服务自检（17 模块）
cargo run -p ui -- --check      # 无窗口检查路径、字体、受保护配置、服务连通性与 TCP 扫描
cargo run -p ui -- --status --json  # CLI 查询服务状态（JSON 信封）
cargo run -p ui -- --doctor --json  # 健康检查
cargo run -p ui -- --diagnostic-bundle  # 生成诊断包（不含私钥）
```

或直接运行构建产物：

```bash
./target/debug/svc.exe --selftest  # 预期末行 SELFTEST PASSED
./target/debug/ui.exe --check      # 预期末行 UI CHECK OK
```

影响：`--selftest` 只写系统临时目录并自动删除；`--check` 读取服务管道、受保护配置与 TCP 表但不建窗口。控制台模式 `./target/debug/svc.exe --console` 会占用默认管道并写服务数据目录，Ctrl+C 退出。

预期：非管理员身份下 `wfp` 模块可能显示 `failed` 或 `running`，其余 16 个模块（storage/process/rules/audit/dns/config-integrity/traffic/new-program-guard/antiscan/lan/network-block/first-request-guard/ids/network/incidents/control-plane）必须为 `running`；已安装 Npcap 时 `svc --console` 日志会显示 `WAG-TRAFFIC-001 流量统计已启动（N 张网卡）`；`ui --check` 输出受保护模式/签名器状态与 `UI CHECK OK`。

#### 发布环境

先把发布产物注册为 Windows 服务，需要管理员 PowerShell；如果机器上仍有原 C# 版同名服务，需先卸载旧服务，或使用 `--uninstall-service --keep-data` / `--recover` 清理。

```powershell
.\target\release\svc.exe --install-service  # 注册 WinAppGuardSvc 服务，指向当前 exe
.\target\release\svc.exe --start-service    # 启动服务并等待 RUNNING
.\target\release\svc.exe --stop-service     # 停止服务并等待 STOPPED
.\target\release\svc.exe --uninstall-service  # 删除服务注册
```

影响：安装/卸载会写入或删除 `HKLM\SYSTEM\CurrentControlSet\Services\WinAppGuardSvc`；服务启动后写 `%ProgramData%\WinAppGuard` 日志与状态并按运行身份访问 WFP。`--install-service --protected-mode` 生成受保护密钥与 ACL；`--repair/--rotate-key/--reset-owner` 管理密钥与所有者；`--uninstall-service [--keep-data]` 清理服务、WFP 持久过滤器/子层、保护密钥，非 keep-data 清理数据目录；`--migrate` 迁移旧审计/规则导出；见 [system-resources.md](system-resources.md)。

### 测试

覆盖协议/核心库/规则领域/历史数据库 v2/配置完整性/流量/反扫描/局域网/IDS/网络检测/进程监控/事件链/受保护密码学单元测试、服务运行时与受保护管道集成测试、CLI 测试、UI 模型与 CLI 测试（当前 507 passed / 6 ignored），以及默认忽略的 6 个管理员 WFP 集成测试。

```bash
cargo test --workspace  # 运行全部可在普通权限下自动执行的测试
cargo test -p wfp --test admin_wfp -- --ignored --nocapture  # 管理员 PowerShell：真实 WFP 持久/动态/IP/入站/严格模式/事件订阅测试
```

影响：普通测试只在临时目录创建测试文件并清理，会短暂创建测试命名管道；管理员 WFP 测试会创建唯一前缀过滤器并在测试结束清理，仍建议只在验收机执行。

### 代码检查

检查格式与 Clippy 警告，CI 中警告视为错误。

```bash
cargo fmt --all -- --check  # 只报告格式差异，不改文件
cargo clippy --workspace --all-targets -- -D warnings  # 只检查警告，不改源码
```

影响：只读源码并写 `target/` 缓存；需要自动修复格式时再单独运行 `cargo fmt --all`。

### 打包

发布构建产出 `target/release/svc.exe`、`ui.exe`、`wfp-smoke.exe`，Windows 安装包由 Inno Setup 脚本 `installer/winappguard.iss` 生成 `dist/WinAppGuard-Setup-<version>.exe`。

```bash
cargo build --workspace --release
node scripts/release-version.mjs --check
iscc /DAppVersion=0.1.0 installer/winappguard.iss  # 需安装 Inno Setup 6；默认输出到仓库根 dist/（OutputDir 相对脚本目录解析）
```

影响：构建只写 `target/` 与 `dist/`；版本脚本 `--check` 只读校验 `Cargo.toml`/`Cargo.lock`；`iscc` 读取 release 二进制写入 `dist/`。

### 发布部署

由版本脚本提交并打 tag、推送 tag 触发 GitHub Actions 构建安装包并发布 GitHub Release 组成。

```bash
node scripts/release-version.mjs --patch --commit  # 或 --minor/--major/指定版本
git push --follow-tags
```

影响：版本脚本会修改 `Cargo.toml` 与 `Cargo.lock` 并创建本地提交 `chore(release): 发布 vX.Y.Z` 与 tag `vX.Y.Z`（要求工作区干净且无同名 tag）；推送触发 `.github/workflows/windows-release.yml`，一次推送多个 tag 时只由最大语义版本构建并上传 `WinAppGuard-Setup-<version>.exe` 到 GitHub Release。

- 流程：自动；工作流先运行版本与 tag 选择测试、校验源码版本与 tag 一致，再运行 `cargo test --workspace`、`cargo build --workspace --release` 与 Inno Setup 打包。
- 凭据：GitHub Actions 使用 `GITHUB_TOKEN` 的 `contents: write` 发布 Release；安装包安装/升级服务仍需要管理员权限。
- 回滚：删除或修正错误的 tag/Release 后重新推送；用户可运行安装器卸载或管理员执行 `svc.exe --stop-service` 与 `--uninstall-service --keep-data` 保留数据。

### 清理与重置

清理构建缓存会删除全部编译产物；清理运行数据会删除日志与界面设置且不可恢复。

```bash
cargo clean  # 删除 target/ 构建缓存
```

影响：只删 `target/`，不影响系统服务和用户数据。运行数据可在设置页“导出/清理”中先导出规则与配置，再删除服务生成数据与本地除 `settings.json` 外的文件，该入口保留受保护模式目录与 `winappguard.db*`；如需彻底删除全部数据，需先停止服务后手动删除 `%ProgramData%\WinAppGuard` 与 `%LOCALAPPDATA%\WinAppGuard`。

## 调试

- 断点：在 `crates/svc/src/control_plane.rs`、`crates/svc/src/rules.rs`、`crates/svc/src/runtime.rs`、`crates/wfp/src/engine.rs`、`crates/wfp/src/strict.rs`、`crates/corelib/src/tcp.rs` 等入口下断点，以调试器启动 `target/debug/svc.exe --console` 或 `target/debug/ui.exe`；服务自检可用 `--selftest` 避开 SCM。
- 日志位置：%ProgramData%\WinAppGuard\logs\service-YYYYMMDD.log；历史库 %ProgramData%\WinAppGuard\winappguard.db（审计/DNS/流量累计）；配置完整性状态与事件在 %ProgramData%\WinAppGuard\config\；流量设置 traffic-settings.json；反扫描状态 %ProgramData%\WinAppGuard\antiscan\state.json；局域网安全状态 %ProgramData%\WinAppGuard\lan\state.json；旧版本界面新程序记录 %LOCALAPPDATA%\WinAppGuard\first-seen-programs.json 已不再读写；测试与自检日志位于各自临时目录。
- 日志级别开关：空 —— 当前 `FileLog` 固定写 `INFO`/`WARN`/`ERROR`，没有环境变量级开关。

## 环境问题排查

| 症状 | 原因 | 解决 |
|---|---|---|
| `WFP 访问被拒绝（需要管理员或 LocalSystem 权限）` 或 `wfp-smoke` 退出码 2 | 当前终端不是管理员，WFP 写入/枚举被系统拒绝 | 使用管理员终端运行，或接受 `--selftest` 中 `wfp` 模块降级；不要把它当协议失败 |
| `服务 WinAppGuardSvc 已存在，如需重装请先执行 --uninstall-service。` | 机器上已有原 C# 版或旧版 Rust 服务同名注册 | 先卸载旧版服务并确认其文件不再运行，再执行 `--install-service` |
| `服务实例已在运行` 或 `控制面管道 ... 已可连接` | 控制台模式或服务已经占用管道/互斥体 | 先停止已有服务进程，再启动新的实例 |
| PowerShell 5.1 解析脚本报缺 `}` / `MissingEndParenthesis` | 含中文的 `.ps1` 文件保存为无 BOM UTF-8，被 5.1 按 ANSI 读取 | 用 UTF-8 BOM 保存脚本，或使用 PowerShell 7 |
| `cargo test` 报 `cannot find write in core` 等派生宏错误 | 某个 crate 被命名为 `core`，遮蔽 Rust sysroot `core` | 保持 crate 名 `corelib`，参见坑点文档 |
| 规则页点击添加/删除后弹出 UAC 或提示找不到提权助手 | 界面默认以当前权限启动，不自动提权；普通用户且未开启受保护模式时每次写命令会隐藏拉起同目录 `svc.exe --elevated-ipc` 代发请求；可在设置页勾选“以后启动时以管理员身份运行”或开启受保护模式避免逐个提权 | 在 UAC 对话框允许即可；或到设置页开启受保护模式/设置以后管理员启动；低权限回退路径需确认 `svc.exe` 与 `ui.exe` 在同一目录、服务在线并在 UAC 允许；取消会返回失败 |
| 关闭窗口时弹出“最小化到托盘/关闭软件”选择弹窗 | 点击主窗口关闭按钮时询问关闭方式；勾选“记住我的选择”后按选择写入 `settings.json` 的 `close_action`；选择关闭软件或托盘“退出”会再次弹窗提醒关闭软件仍会保留已有防火墙规则，可在该弹窗勾选“以后不再提示，直接退出”写入 `exit_directly` | 选择“最小化到托盘”隐藏窗口并保持后台运行；选择“关闭软件”并确认后结束界面进程；勾选“以后不再提示”并确认后下次点击关闭或托盘退出直接结束；规则始终由服务继续执行，重新打开界面即可恢复 |
| `svc --console` 报“服务实例已在运行”或“控制面管道...已存在”并返回 2 | 已有服务或控制台实例占用服务单实例互斥体或默认管道 | 先停止已有服务或控制台实例，不要同时启动多个服务实例 |
| DNS 页 `collecting=false` 或 `StartTraceW 失败` | 非管理员/系统禁用 ETW 时 DNS Client 实时会话启动失败 | 以管理员或 LocalSystem 运行服务；审计连接轮询与其它功能仍继续工作，查看服务日志确认错误原因 |
| 历史库损坏被改名为 `winappguard.db.corrupt-*` | `HistoryDb::open` 检测到非 SQLite 文件并保留原文件重建 | 可人工检查 `.corrupt-*` 后删除；不要覆盖正在运行服务的数据库文件 |
| 流量页提示 `未找到 Npcap（wpcap.dll），无法统计流量` | 本机未安装 Npcap 或未启用 WinPcap API 兼容模式 | 安装 Npcap 1.80+ 并勾选 WinPcap 兼容模式，重启服务；不安装时其它功能继续工作 |
| 流量统计显示 0 或只采集部分网卡 | 当前身份无权打开某些 Npcap 网卡，或 traffic-settings.json 暂停/指定了离线设备 | 将服务以 LocalSystem/管理员运行；检查流量页网卡统计中的 failed 原因并继续/恢复配置 |
| 反扫描/局域网检测 `collecting=false` 或提示未找到 Npcap | 检测功能默认关闭，或 Npcap 未安装/网卡打开失败/服务权限不足 | 在防护页对应子页启用检测并检查 last_error 与服务日志；安装 Npcap 1.80+ 后重启服务 |
| 联网权限页右键白名单或首次请求配置弹 UAC / 失败 | 非只读命令由提权客户端或受保护模式所有者执行；界面默认普通权限启动，低权限会话由同目录 `svc.exe --elevated-ipc` 提权助手经 `ShellExecuteExW("runas")` 隐藏发送请求；受保护模式所有者验签通过可直接执行 | 在 UAC 允许即可；或到设置页点击“开启受保护模式”或勾选“以后启动时以管理员身份运行”；低权限回退路径需确认 `svc.exe` 与 `ui.exe` 同目录、服务在线并在 UAC 允许；受保护模式需确认设置页签名器可用；取消则操作保持未执行 |

## 已知环境坑

- 原 C# 服务与本项目服务注册名都为 `WinAppGuardSvc`，同机不能同时安装；卸载旧版前不要覆盖其二进制。
- 非管理员下 `FwpmEngineOpen0` 可能成功，但过滤器枚举/写入返回访问拒绝；自检和测试必须允许分步 `AccessDenied`，不能假设打开失败。
- 界面默认查找 `C:\Windows\Fonts` 下的微软雅黑/黑体/宋体，精简系统缺少字体时回退到 egui 默认字体，中文可能显示为缺字方块。
- 规则页的接口、编码与提权依赖同目录 `svc.exe` 与 Windows UAC；单独拷走 `ui.exe` 将无法执行写操作。
