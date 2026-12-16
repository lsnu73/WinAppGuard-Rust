# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | 卸载服务只调用 `DeleteService`，不清理 WFP 持久过滤器/子层、rules-state.json、winappguard.db、audit-settings.json、traffic-settings.json、config/ 目录、服务与界面数据目录及开机自启 Run 项 | 卸载后系统残留持久 WFP 对象、规则状态、审计/DNS/流量累计、配置基线与日志/自启入口 | P9 安装器阶段统一卸载清理 | 待处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 后续界面状态分页或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
| TD-05 | `crates/svc/src/rules.rs:RuleManager` | 缺少规则篡改防护：external 删除 WFP 过滤器后不会按 rules-state.json 自动重建 | 第三方清理或误删后实际拦截与规则列表不一致 | P9 前补周期性对账 | 待处理 |
| TD-06 | `crates/ui/src/app.rs:rule_add_form` | 界面未暴露协议/端口作用范围控件，旧 C# WFP 过滤器与分组迁移未实现 | 模型/服务支持范围但用户无法从界面设置，历史数据不自动导入 | 后续迁移阶段 | 待处理 |
| TD-07 | `crates/history/src/lib.rs:HistoryDb` | 历史库 schema 仅 v1（审计/DNS），未实现旧 C# JSONL 审计迁移与 P3/P8 v2 迁移框架 | 升级旧数据需人工处理，P3/P8 接入需扩展迁移 | P3 流量统计或 P9 旧数据迁移前 | 待处理 |
| TD-08 | `crates/configguard/src/lib.rs:collect_dns` | DNS 服务器采集直接读 Tcpip Interfaces 注册表键，未过滤 VPN/虚拟网卡；事件 JSONL 无按天裁剪 | 虚拟接口可能导致额外配置项变化，长期事件文件增长 | 后续按反馈细化接口过滤/保留策略 | 待处理 |
| TD-09 | `crates/svc/src/traffic.rs:TrafficService` | `default_route_only=true` 简化实现为第一张活动非回环网卡，未查询真实系统默认路由；Npcap 网卡未过滤 VPN/虚拟接口 | 多网卡环境可能抓错或重复统计部分接口，需用户按网卡表核对 | 后续按实际多网卡反馈接默认路由接口 API | 待处理 |
