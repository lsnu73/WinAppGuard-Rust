# 技术债与历史遗留

> 还债后删行，并刷新关联功能文档「最后校验」；由来是决策时记 `decisions/`，此处只记现状与计划。

| 编号 | 位置 | 问题 | 影响 | 建议处理时机 | 状态 |
|---|---|---|---|---|---|
| TD-01 | `crates/svc/src/scm.rs:uninstall_service` | 卸载服务只调用 `DeleteService`，不清理 WFP 持久过滤器/子层、rules-state.json、winappguard.db、audit-settings.json、traffic-settings.json、antiscan/、lan/、config/ 目录、服务与界面数据目录（含 first-seen-programs.json）及开机自启 Run 项 | 卸载后系统残留持久 WFP 对象、规则状态、审计/DNS/流量累计、配置基线、检测状态、新程序记录与日志/自启入口 | P9 安装器阶段统一卸载清理 | 待处理 |
| TD-03 | `crates/corelib/src/paths.rs:AppPaths::ui_state_file` | 预留的界面状态文件路径未接入写入 | 配置布局中存在未使用路径 | P1 后续界面状态分页或删除 | 待处理 |
| TD-04 | `crates/svc/src/scm.rs` | 服务安装/启停/卸载无自动化测试，仅人工验收 | SCM 回归依赖手工验证 | P9 安装器或独立测试机阶段补集成测试 | 待处理 |
| TD-05 | `crates/svc/src/rules.rs:RuleManager` | 缺少规则篡改防护：external 删除 WFP 过滤器后不会按 rules-state.json 自动重建 | 第三方清理或误删后实际拦截与规则列表不一致 | P9 前补周期性对账 | 待处理 |
| TD-06 | `crates/ui/src/app.rs:rule_add_form` | 界面未暴露协议/端口作用范围控件，旧 C# WFP 过滤器与分组迁移未实现 | 模型/服务支持范围但用户无法从界面设置，历史数据不自动导入 | 后续迁移阶段 | 待处理 |
| TD-07 | `crates/history/src/lib.rs:HistoryDb` | 历史库 schema 仅 v1（审计/DNS/流量），未实现旧 C# JSONL 审计迁移与后续 v2 迁移框架；P4–P6 检测状态/事件改存各自 JSON 状态文件，不进历史库 | 升级旧数据需人工处理，新增检测历史无法用 SQLite 分页查询 | P9 旧数据迁移前统一规划版本与迁移 | 待处理 |
| TD-08 | `crates/configguard/src/lib.rs:collect_dns` | DNS 服务器采集直接读 Tcpip Interfaces 注册表键，未过滤 VPN/虚拟网卡；事件 JSONL 无按天裁剪 | 虚拟接口可能导致额外配置项变化，长期事件文件增长 | 后续按反馈细化接口过滤/保留策略 | 待处理 |
| TD-09 | `crates/svc/src/traffic.rs:TrafficService` | `default_route_only=true` 简化实现为第一张活动非回环网卡，未查询真实系统默认路由；Npcap 网卡未过滤 VPN/虚拟接口 | 多网卡环境可能抓错或重复统计部分接口，需用户按网卡表核对 | 后续按实际多网卡反馈接默认路由接口 API | 待处理 |
| TD-10 | `crates/svc/src/control_plane.rs:client_permissions` | 受保护模式所有者签名与免 UAC 所有者助手未实现，`OwnerTemporaryWfp` 当前映射为 `owner: elevated`，新程序临时阻止/自动阻止经 UAC 助手执行 | 自动阻止或手动阻止可能弹 UAC，且任何提权客户端可调用 guard 命令 | P9 受保护模式阶段绑定签名所有者并收回普通提权客户端权限 | 待处理 |
| TD-11 | `crates/lan/src/analyzer.rs:LanAnalyzer::is_trusted`、`crates/lan/src/neighbor.rs:arp_cache_entries` | 本机地址信任只枚举 IPv4 与 MAC 并固定回环，未覆盖本机 IPv6 适配器地址；ARP 缓存只读取 IPv4 邻居表；主动扫描仅同步合并缓存不发送探测包 | 本机 IPv6 地址可能不被视作自有地址；IPv6 邻居不进入主动扫描结果 | P7 信任地址查询/主动扫描增强时补齐 GetAdaptersAddresses 与邻居表 v2 | 待处理 |
| TD-12 | `crates/ui/src/app.rs:new_programs_page`、`crates/ui/src/tray.rs:TrayHandle::set_tooltip` | 新程序提醒使用应用内横幅与托盘 tooltip，未强制弹出系统托盘气泡；界面中的“已临时阻止/释放”按钮状态仅本地内存维护，不跨界面重启 | 最小化到托盘时可能只看到 tooltip 变化；重启界面后按钮初始文案可能与服务端实际临时阻止状态不一致 | 后续需要系统气泡时接入 Shell_NotifyIcon，或增加服务端查询当前动态阻止列表的命令 | 待处理 |
