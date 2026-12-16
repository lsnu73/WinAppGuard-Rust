# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | 卸载服务只调用 `DeleteService`，不清理 WFP 持久过滤器/子层、服务数据目录与界面数据目录 | 卸载后系统残留持久 WFP 对象和配置/日志文件 | P9 安装器阶段统一卸载清理 | 待处理 |
| TD-02 | `crates/svc/src/main.rs:elevated_ipc_placeholder` | `--elevated-ipc` 仅输出占位提示并返回 2 | P9 受保护模式提权助手无入口 | P9 受保护模式生命周期实现时 | 待处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 接入界面状态分页时评估复用或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
