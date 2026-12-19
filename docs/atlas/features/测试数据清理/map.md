# 隐性依赖与模块拓扑

> 只记「改 A 会牵连谁」的认知型依赖；技术栈、目录职责、分层图归 `architecture.md`。

## 模块

### 清理命令编排  `crates/svc/src/router.rs`

- 职责：按固定顺序清空各服务模块数据，并删除服务数据目录中除受保护模式与 SQLite 外的生成文件。
- 对外暴露：`write.cleanup.test-data` 命令、`register_cleanup_handlers`、`cleanup_service_files`。
- 关键依赖：`CommandRouter` → 各服务模块 `clear`/`clear_data`/`clear_profiles` → `cleanup_service_files` → 返回 `notes`。
- 代码索引：见 [测试数据清理.md](测试数据清理.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/测试数据清理保留密钥与设置.md](decisions/测试数据清理保留密钥与设置.md)

### 界面清理入口  `crates/ui/src/app/background.rs`、`crates/ui/src/app/pages/settings.rs`

- 职责：设置页触发清理确认、发送提权命令并清理本地生成数据。
- 对外暴露：`spawn_cleanup_test_data`、`should_preserve_local_data_file`。
- 关键依赖：设置页按钮 → `elevation::send_command` → 服务清理命令；完成后删除本地数据目录中除 `settings.json` 外的条目。
- 代码索引：见 [测试数据清理.md](测试数据清理.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/测试数据清理保留密钥与设置.md](decisions/测试数据清理保留密钥与设置.md)

### 清空方法同步点  `crates/svc/src`

- 职责：各模块内存与持久化状态的清空实现，供清理命令调用。
- 对外暴露：`ProcessService::clear_profiles`、`IncidentService::clear`、`DnsMonitorService::clear_data`、`FirstRequestGuardService::clear_data`。
- 关键依赖：新增服务端持久化状态时，清理命令需要补充对应清空方法；新增必须保留的数据文件时，需要同步 `cleanup_service_files` 的保留白名单。
- 代码索引：见 [测试数据清理.md](测试数据清理.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/测试数据清理保留密钥与设置.md](decisions/测试数据清理保留密钥与设置.md)
