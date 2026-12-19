# 隐性依赖与模块拓扑

## 模块

### 联网权限聚合链路  `crates/contracts/src/process.rs`、`crates/svc/src/process.rs`、`crates/svc/src/router.rs`、`crates/ui/src/app/pages/profiles.rs`

- 职责：把程序画像、规则状态与首次请求记录聚合为按应用的联网权限视图，并在界面提供筛选和右键白名单操作。
- 隐性牵连：修改 `NetworkPermissionDto`/`NetworkPermissionsView` 字段必须同步 `build_network_permissions` 映射、UI `profiles_page` 排序与筛选和 router 注册；修改 `FirstRequestPromptView` 的 pending/history 字段或 `RuleDto.action/remote_ip` 语义会改变 `allowed`/`pending`/`blocked` 判定；整程序 Block 标记必须优先于 Allow 清除 `allowed`；修改 `query.network-permissions` 名称或模块归属会触发命令表对账失败；修改白名单写命令参数必须同步 `permission_row_context_menu`、`apply_optimistic_permission_action` 与提权通道；防火墙激活时整程序 Block 写入会触发 `terminate_blocked_connections` 断开现有 IPv4 连接。
- 相关约束：[INV-001](../../invariants.md)、[INV-002](../../invariants.md)、[INV-008](../../invariants.md)、[INV-015](../../invariants.md)、[INV-031](../../invariants.md)
- 代码索引：见 [联网权限.md](联网权限.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/程序画像改为联网权限并合并提示与白名单页面.md](decisions/程序画像改为联网权限并合并提示与白名单页面.md)
