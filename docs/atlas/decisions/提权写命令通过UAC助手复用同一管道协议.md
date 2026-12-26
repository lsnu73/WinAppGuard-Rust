# 提权写命令通过 UAC 助手复用同一管道协议

- 状态：已采纳
- 关联约束：INV-002、INV-008
- 关联坑点：空

## 背景

界面以普通用户运行，而规则与严格模式写命令属于系统级修改。控制面已限制写命令需要提权客户端令牌；如果界面直接绕过服务写 WFP 或复制一套管理员业务逻辑，会分散权限校验与规则状态管理。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：普通图形启动时先请求一次 UAC 重启自身为管理员（取消或 `--autostart`/受保护签名模式保持低权限）；写命令仍先直接发请求，收到 `not_elevated` 时写请求临时文件，用 `ShellExecuteExW("runas")` 隐藏拉起同目录 `svc.exe --elevated-ipc <请求> <响应>`，提权助手复用同一控制面协议发送并回写响应 | 正常使用只弹一次 UAC，后续操作无需再提权；不依赖 PowerShell、不闪控制台窗口；写逻辑只在服务端一份；权限由服务端按客户端进程令牌判定；无需额外提权 exe | 依赖同目录 `svc.exe` 与 Windows UAC；取消启动提权/自启后台低权限时每次写操作可能弹 UAC；临时文件需清理 |
| B：要求用户始终以管理员身份启动整个界面（清单强制 UAC） | 无需 UAC 助手 | 普通查看连接、CLI 查询与开机自启也被迫提权，不符合低权限界面边界 |
| C：界面内嵌管理员提权代码或直接操作 WFP | 无需额外助手进程 | 破坏两进程安全边界，规则校验与状态文件双写容易漂移 |

## 结论与理由

选择 A：所有写校验（命令对账、权限、路径保护、状态持久化、严格模式刷新）都留在服务内；服务端通过 `GetNamedPipeClientProcessId` 与 `TokenElevation` 判断真实提权状态，不信任客户端自报。提权助手只做请求/响应文件搬运，不解析业务逻辑。

界面正常图形启动（无参数）在非受保护模式下先经一次 UAC 以管理员重启自身，后续写命令直接命中服务端；用户取消 UAC 时回退普通权限运行，写操作再按需调用 UAC 助手。`--autostart` 后台托盘与受保护模式所有者签名会话不自动提权，保持低权限边界；提权助手改用 `ShellExecuteExW("runas")` 隐藏进程窗口，不再启动 PowerShell 控制台（界面外壳与连接扫描的 `crates/ui/src/elevation.rs` 同步实现）。受保护模式所有者签名路径继续免 UAC；若同目录 `svc.exe` 缺失或服务未运行，写操作会明确失败。

## 修订缘由

P4–P6 新程序 guard、反扫描与局域网写命令继续复用同一 UAC 助手路径；所有者签名落地前 `client_permissions` 将提权客户端视为 owner，后续仍需回归验证。 P7–P9 复核：受保护模式所有者可直接签名免 UAC；传统模式写命令与 Alert 命令在 `forbidden/unauthorized/not_elevated` 时继续回退 UAC 助手，协议保持一致。 权限矩阵补齐：`AccessLevel::Write` 与 `Alert` 均允许受保护模式所有者（验签后 `owner=true`）免提权执行，只有传统模式或未提权交互用户才回退 UAC 助手。

## 相关功能代码

- 功能文档：[../features/规则管理与严格模式/规则管理与严格模式.md](../features/规则管理与严格模式/规则管理与严格模式.md)
- 核心文件：`crates/ui/src/elevation.rs:send_command`、`crates/svc/src/elevated_ipc.rs:run_elevated_ipc`、`crates/svc/src/control_plane.rs:authorize_and_dispatch`
