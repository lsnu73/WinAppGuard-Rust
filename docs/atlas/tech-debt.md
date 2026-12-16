# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | 卸载服务只调用 `DeleteService`，不清理 WFP 持久过滤器/子层、rules-state.json、服务与界面数据目录及开机自启 Run 项 | 卸载后系统残留持久 WFP 对象、规则状态、日志与自启入口 | P9 安装器阶段统一卸载清理 | 待处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 后续界面状态分页或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
| TD-05 | `crates/svc/src/rules.rs:RuleManager` | 缺少规则篡改防护：external 删除 WFP 过滤器后不会按 rules-state.json 自动重建 | 第三方清理或误删后实际拦截与规则列表不一致 | P2 记录层稳定后或 P9 前补周期性对账 | 待处理 |
| TD-06 | `crates/ui/src/app.rs:rule_add_form` | 界面未暴露协议/端口作用范围控件，旧 C# WFP 过滤器与分组迁移未实现 | 模型/服务支持范围但用户无法从界面设置，历史数据不自动导入 | P2 或旧数据迁移阶段 | 待处理 |
