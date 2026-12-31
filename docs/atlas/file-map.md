# 文件 → 功能 反查表

> 只收有业务含义的源文件；生成物、测试、构建脚本、纯配置不收。一文件一行，主归属第二列，其余第三列。
> 功能目录中文名、正文文件名为 <功能名>.md（`features/<功能名>/<功能名>.md`）、链接与路径一致；单元格内避免半角 |，用全角 ｜。
> 本文件只放表格；「按目录浏览」由用户明确要求后运行 render-file-map-tree.sh，生成独立 file-tree.md。

## 文件 → 功能 反查表

| 文件 | 主归属功能 | 次要归属 | 说明 |
|---|---|---|---|
| `crates/contracts/src/lib.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 服务运行时 | 协议版本、管道名、服务名/显示名/详细服务描述常量与 DTO 导出 |
| `crates/contracts/src/protocol.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 服务运行时 | 帧编解码、请求/响应/状态 DTO 与模块状态枚举 |
| `crates/contracts/src/commands.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 联网权限、新程序联网提醒、反扫描、局域网安全、测试数据清理、规则管理与严格模式、健康度与程序画像 | 声明命令与 guard/安全检测/清理/规则策略/功能开关命令常量 |
| `crates/contracts/src/policy.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 服务运行时 | 权限等级、客户端身份与命令策略表；`Write`/`Alert` 允许提权或受保护模式所有者 |
| `crates/contracts/src/error.rs` | [控制面协议](features/控制面协议/控制面协议.md) | — | 稳定错误码字符串 |
| `crates/contracts/src/client.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 界面外壳与连接扫描、服务运行时 | 命名管道同步客户端；`is_pipe_available` 供服务单实例探测默认管道是否已有监听实例 |
| `crates/corelib/src/paths.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时、界面外壳与连接扫描 | 数据目录与环境变量解析 |
| `crates/corelib/src/state_file.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 界面外壳与连接扫描 | 原子 JSON 状态文件与损坏备份 |
| `crates/corelib/src/event_log.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | — | JSONL 追加、轮转与容错读取 |
| `crates/corelib/src/file_log.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时 | 按天服务日志与过期清理 |
| `crates/corelib/src/single_instance.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | 服务运行时、界面外壳与连接扫描 | 命名互斥体单实例守卫；`acquire` 使用 Local 命名空间，`acquire_global` 供服务跨会话单实例 |
| `crates/corelib/src/clock.rs` | [状态与日志存储](features/状态与日志存储/状态与日志存储.md) | — | Unix 毫秒与本地时间格式化 |
| `crates/corelib/src/tcp.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | TCP 表扫描、端口解码、进程路径缓存与现有 IPv4 连接断开 `close_tcp_connections_matching` |
| `crates/corelib/src/file_info.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 读取 PE 版本资源中的公司名称 |
| `crates/wfp/src/lib.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时 | WFP 公共导出 |
| `crates/wfp/src/engine.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时、规则管理与严格模式、反扫描、局域网安全 | WFP 会话、子层、过滤器事务与查询；过滤器条件与 IP/程序封禁在 `crates/wfp/src/engine/filters.rs`，规格构建与校验在 `crates/wfp/src/engine/specs.rs`；`FilterSpec.local_port_range` 支持策略入站本地端口条件 |
| `crates/wfp/src/engine/filters.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时、反扫描、局域网安全、首次联网拦截询问 | `WfpEngine::add_ip_block`、`delete_ip_filter`、`add_inbound_ip_block`、`add_program_filter`、`add_program_filter_scoped`、`add_program_target_filter_scoped`、`delete_program_target_filter`、确定性 key 生成 |
| `crates/wfp/src/engine/specs.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时、首次联网拦截询问、规则管理与严格模式 | `validate_spec_fields`（含本地/远端端口范围校验）、`program_filter_specs`、`program_filter_specs_scoped`、`ip_layer_matches_family`、`ipv4_wfp_value`、`fwp_weight` |
| `crates/wfp/src/dacl.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 服务运行时 | 保护性 SDDL 解析与巡检 |
| `crates/wfp/src/guid.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 子层 GUID、权重与确定性 FilterKey |
| `crates/wfp/src/naming.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 描述前缀生成与特性解析 |
| `crates/wfp/src/protection.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 程序路径校验与受保护进程判定 |
| `crates/wfp/src/error.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | WFP 错误映射与展示 |
| `crates/wfp/src/bin/wfp-smoke.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | — | 管理员 WFP 写入 Smoke 工具 |
| `crates/svc/src/lib.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 服务库导出 |
| `crates/svc/src/main.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 受保护模式与交付 | 服务 CLI 入口与参数分发；`--enable-protected-mode`/`--disable-protected-mode` 界面维护命令与受保护模式交互开关实现 |
| `crates/svc/src/builtin.rs` | [服务运行时](features/服务运行时/服务运行时.md) | WFP过滤封装、新程序联网提醒、反扫描、局域网安全、健康度与程序画像 | storage/wfp/rules/audit/dns/config/traffic/新程序/反扫描/局域网/control-plane 模块适配与功能状态钩子 |
| `crates/svc/src/module.rs` | [服务运行时](features/服务运行时/服务运行时.md) | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | 模块宿主、失败隔离、有限重启、`ServiceModule::runtime_status`/`feature_enabled` 与 `ModuleStatus.enabled` 快照 |
| `crates/svc/src/router.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议、联网权限、新程序联网提醒、反扫描、局域网安全、测试数据清理、规则管理与严格模式、健康度与程序画像 | 命令路由器、注册对账、权限分发与 `WAG-OP-001`/`WAG-OP-002` 用户操作日志；各类命令注册在 `crates/svc/src/router/handlers_rules.rs`、`handlers_lan.rs`、`handlers_detect.rs`、`handlers_features.rs` |
| `crates/svc/src/router/handlers_rules.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 规则管理与严格模式、审计与DNS记录、新程序联网提醒、反扫描、独立DNS监控 | `register_rule_handlers`（含策略规则保存/启停）、`register_record_handlers`、`register_guard_handlers`、`register_antiscan_handlers`、`register_dns_monitor_handlers` |
| `crates/svc/src/router/handlers_lan.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 局域网安全、事件链、联网权限、首次联网拦截询问 | `register_lan_handlers`、`register_process_handlers`、`register_first_request_handlers` |
| `crates/svc/src/router/handlers_detect.rs` | [服务运行时](features/服务运行时/服务运行时.md) | IDS、网络检测、事件链、测试数据清理 | `register_ids_handlers`、`register_network_handlers`、`register_incident_handlers`、`register_cleanup_handlers`；含 `write.ids.import-ioc`、`write.network-detection.import-rules` 与 `set-suricata` Write 路由；清理后恢复原本运行的 IDS 维护线程 |
| `crates/svc/src/control_plane.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议、新程序联网提醒 | 命名管道服务器、管道 DACL 与客户端权限（owner=elevated） |
| `crates/svc/src/runtime.rs` | [服务运行时](features/服务运行时/服务运行时.md) | — | 运行时组装、停止事件与控制台模式；`acquire_service_instance` 统一 SCM/控制台单实例守卫（Global/Local 互斥体 + 管道探测），运行时持有守卫 |
| `crates/svc/src/scm.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 受保护模式与交付 | Windows 服务安装/启停/卸载与分派器；`refresh_service_description` 启动刷新服务描述、`reset_service_default_dacl` 关闭受保护模式恢复默认 DACL |
| `crates/svc/src/selftest.rs` | [服务运行时](features/服务运行时/服务运行时.md) | 控制面协议 | 临时管道端到端自检 |
| `crates/ui/src/main.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 受保护模式与交付 | 图形入口、单实例与 `--check`；默认不提权，读取 `run_as_admin` 决定是否启动 UAC 重启；`--elevated-restart` 等待旧实例并隐藏控制台；受保护签名器初始化 |
| `crates/ui/src/app.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 软件更新、规则管理与严格模式、联网权限、健康度与程序画像、反扫描、局域网安全、状态与日志存储、测试数据清理、IP归属查询、首次联网拦截询问、受保护模式与交付 | 应用状态 `WagApp`（含规则编辑器、IP 详情、首次请求错误、更新状态与通道、页面错误通知、关闭行为 `CloseAction`/`close_confirm_direct`、启动权限 `run_as_admin_enabled`/`privilege_advice_open`、受保护确认 `protected_confirm_open`）、`settings_run_as_admin_enabled`、帧循环、页面路由；页面在 `pages/`，通用逻辑在 `app/` 子模块 |
| `crates/ui/src/app/pages/mod.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | IP归属查询 | 页面列表页签切换 `tab_switch`、列表剩余高度 `list_height` 与 `ip_detail` 页面模块声明 |
| `crates/ui/src/app/tooltips.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 防护、IDS、网络检测、事件链、局域网安全、审计与DNS记录、本机配置完整性 | 专业标签与统计指标 tooltip 文案 `Tip`、`tip_text` |
| `crates/ui/src/app/pages/connections.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | IP归属查询 | `connections_page` 连接页筛选/汇总/列显隐/右键菜单；远端 IP 经 `remote_ip_cell` 挂接归属提示与详情弹窗 |
| `crates/ui/src/app/pages/ip_detail.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | 界面外壳与连接扫描 | `ip_detail_modal`、`ip_detail_window`、`ip_detail_layout`（按视口收缩尺寸）、`render_ip_detail_content`、基础信息与离线地图 |
| `crates/ui/src/app/pages/health.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 健康度与程序画像 | `health_page` 健康度卡片、检测摘要、模块健康表与功能总控开关 |
| `crates/ui/src/app/pages/profiles.rs` | [联网权限](features/联网权限/联网权限.md) | 界面外壳与连接扫描 | `profiles_page`、`apply_optimistic_permission_action`；端口列显示目标端口并命名“目标端口”；右键“添加规则…”预填编辑器 |
| `crates/ui/src/app/pages/protection.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 本机配置完整性、反扫描 | `protection_page`、`config_integrity_section`、`antiscan_section`；列表页签与右键封禁 |
| `crates/ui/src/app/pages/lan_devices.rs` | [局域网安全](features/局域网安全/局域网安全.md) | 界面外壳与连接扫描 | `lan_section`、`lan_devices_section`；设备/网关/DHCP/事件页签与右键信任/封禁 |
| `crates/ui/src/app/pages/lan_security.rs` | [局域网安全](features/局域网安全/局域网安全.md) | 界面外壳与连接扫描、独立DNS监控 | `ipv6_security_section`、`dns_security_section`、`dns_monitor_stat_cells`、`name_resolution_section`；事件/封禁页签、DNS 监控统计并入统计条、设置面板启用确认与最大记录数量 |
| `crates/ui/src/app/pages/logs.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | 界面外壳与连接扫描 | `logs_page` 记录页统计、即时搜索与气泡清空 |
| `crates/ui/src/app/pages/dns.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | 界面外壳与连接扫描 | `dns_page` 采集开关提示、中文状态列与气泡清空 |
| `crates/ui/src/app/pages/traffic.rs` | [流量统计](features/流量统计/流量统计.md) | 界面外壳与连接扫描 | `traffic_page` 采集设置面板（流量采集开关与监听网卡）、实时速率标题峰值与气泡清空、10 分钟曲线、程序/网卡流量表 |
| `crates/ui/src/app/pages/ids.rs` | [IDS](features/IDS检测/IDS检测.md) | 界面外壳与连接扫描、IP归属查询 | `ids_page` IDS 设置、告警/抑制规则页签与右键处置；IOC 区域经 `labels.rs:ioc_panel_state` 区分 IDS 未启用、规则未勾选、文件缺失与无可用条目，提供 ThreatFox 导出链接与 CSV 文件选择导入；远端 IP 经 `remote_ip_cell` 挂接归属提示与详情弹窗 |
| `crates/ui/src/app/pages/network_detection.rs` | [网络检测](features/网络检测/网络检测.md) | 界面外壳与连接扫描、IP归属查询 | `network_detection_page` 弹性设置、网卡名称显示、Suricata/规则缺失诊断面板、缺失规则右下角通知与内联错误过滤、ET Open 规则自动下载进度/导入、告警/封禁页签与右键解除；远端 IP 经 `remote_ip_cell` 挂接归属提示与详情弹窗；缺失规则/最近错误/查询失败走页面错误通知 |
| `crates/ui/src/app/pages/incidents.rs` | [事件链](features/事件链/事件链.md) | 界面外壳与连接扫描 | `incidents_page`、`incident_banner_bar`；事件链启用开关与 Story 开关 |
| `crates/ui/src/app/pages/first_request.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | 界面外壳与连接扫描、IP归属查询 | `first_request_window` 独立视口、错误区显示 `first_request_error_lines`、错误高度 `first_request_dialog_inner_size`、公网 IP 点击 `first_request_remote_clickable`；“添加规则…”按钮经 `rule_editor_prefill` 预填并打开规则编辑器 |
| `crates/ui/src/app/pages/settings.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 测试数据清理、IP归属查询、软件更新、受保护模式与交付 | `settings_page`：语言/主题、关闭窗口行为单选框、启动权限、IP 隐私气泡确认、右对齐受保护模式按钮开关、数据目录、关于仓库地址与 Markdown 更新区域（无版本/协议调试行与小字说明）、纯按钮导出/导入/清理入口与 `cleanup_confirm_message` 删除范围气泡 |
| `crates/ui/src/app/table.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 通用表格计划、列显隐/排序、连接列集合与 `head_table_plan` |
| `crates/ui/src/app/labels.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 规则管理与严格模式、IDS、测试数据清理、IP归属查询、软件更新、网络检测 | 模块/规则标签与编辑回填 `load_rule_editor`（含程序/IP 规则）、`rule_programs_tooltip`、`ioc_panel_state`、`CLOSE_ACTION_CHOICES`/`close_action_choice_label`、`ip_privacy_notice`、`service_offline_help`、导出导入 `build_config_export_json`/`parse_config_export`/`ensure_json_extension`、告警与列表过滤纯函数 |
| `crates/ui/src/app/format.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 审计与DNS记录、本机配置完整性、流量统计、IP归属查询 | 时间/字节/范围格式化、DNS 状态码映射、配置生效范围 SID/网卡名称解析、流量曲线，以及 IP 归属合并提示 `ownership_tooltip` 与点击入口 `remote_ip_cell` |
| `crates/ui/src/app/menus.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 联网权限、反扫描、IDS、网络检测、局域网安全 | 连接/联网权限与各列表行右键菜单，通过提权写命令处置规则、告警与封禁；规则写请求携带 `auto_rule_group` 分组，“添加规则…”经 `rule_editor_prefill` 预填编辑器 |
| `crates/ui/src/app/lan_tables.rs` | [局域网安全](features/局域网安全/局域网安全.md) | 界面外壳与连接扫描 | 局域网事件/封禁表格构造与渲染 |
| `crates/ui/src/app/background.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 测试数据清理、软件更新、受保护模式与交付 | `poll_background`、刷新调度、`spawn_op`、导出/导入配置 `spawn_export_configuration`/`spawn_import_configuration`/`apply_imported_ui_config`、清理 `spawn_cleanup_test_data`、受保护模式开关 `spawn_enable_protected_mode`/`spawn_disable_protected_mode`/`refresh_protected_info`、启动服务 `spawn_start_service`、更新结果消费 |
| `crates/ui/src/app/queries.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 规则管理与严格模式、审计与DNS记录、网络检测、IDS、事件链、流量统计、首次联网拦截询问、软件更新 | 各页查询线程 `spawn_*`（含规则列表与冲突）、请求参数与输入同步、首次请求决策错误状态、网络检测规则自动下载 `spawn_network_rules_download`（经进度回调更新下载/安装阶段）、软件更新检查/下载线程 `spawn_update_check`/`spawn_update_download` |
| `crates/ui/src/app/shell.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 首次联网拦截询问、事件链 | `status_bar`（服务离线指引与启动服务）、`service_status_popup`、`toast_overlay`、`nav_menu`、`privilege_advice_modal`、`exit_prompt_modal`/`close_choice_modal`/`close_confirm_modal`（直接退出复选框）、`notify_page_error` |
| `crates/ui/src/design.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 设计令牌、文本角色、按钮、面板、气泡确认 `confirm_popup`/`confirm_popup_state`/`confirm_popup_open`、可点击标签 `chip_button`、统一输入框 `singleline_input`/`singleline_input_limit`/`multiline_input`/`text_input_inner` 与圆形清空图标；布局组件在 `crates/ui/src/design/layout.rs` |
| `crates/ui/src/design/layout.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 网络检测、规则管理与严格模式 | `stats_strip`、`StatCell::with_tooltip`、`cell_clip_rect`、`form_grid`、`form_grid_with_label_width`、`form_flow`、`flow_rows`、`split_columns`、`kv_row`、`kv_row_tooltip`、`field_card_column`、`field_group`、`field_inline_row`、`field_row_divider` |
| `crates/ui/src/refresh.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 反扫描、局域网安全 | 统一刷新调度（含 AntiScan/Lan 任务） |
| `crates/ui/src/i18n.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 中英文文案表 |
| `crates/ui/src/theme.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 主题切换、中文字体与标题粗体字族回退、调用 `design::install` |
| `crates/contracts/src/rules.rs` | [控制面协议](features/控制面协议/控制面协议.md) | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 规则与严格模式 IPC DTO；含策略规则请求、`excludeIps` 排除 IP、启停请求、冲突 DTO、`RulesView.conflicts`、`RuleDeleteInvalidProgramRequest` 与 `rule_invalid_program_paths` |
| `crates/corelib/src/signature.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | Authenticode 签名校验 |
| `crates/rules/src/lib.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则领域库导出 |
| `crates/rules/src/model.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则、规则书与批量结果；`Rule::new_policy_with_excludes` 校验排除 IP 差集非空；`prune_invalid_programs`/`remove_invalid_program_path`/`InvalidProgramPrune` 清理无效程序路径 |
| `crates/rules/src/expiry.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 到期编码解析与过期判断 |
| `crates/rules/src/scope.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 协议与端口范围 |
| `crates/rules/src/naming.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 确定性规则名生成；策略规则名种子包含排除 IP 排序键 |
| `crates/rules/src/export.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 规则导入导出文档；保留 `ExcludeIps`，非策略规则携带时拒绝 |
| `crates/rules/src/folder.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 文件夹 .exe 快照扫描 |
| `crates/rules/src/strict.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | WFP过滤封装 | 严格模式放行名单规划；跳过带 `remote_ips` 或 `exclude_ips` 的规则 |
| `crates/svc/src/rules.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 服务运行时、首次联网拦截询问 | 规则后端 trait、WFP/内存后端与 RuleManager 公共类型；策略规则 `policy_rule_specs` 按扣除排除 IP 后的剩余区间展开过滤器；首次联网允许/禁止分组常量；方法拆到 `crates/svc/src/rules/manager.rs` 与 `crates/svc/src/rules/strict.rs` |
| `crates/svc/src/rules/manager.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 首次联网拦截询问 | RuleManager 增删改查、`save_policy`（可替换旧式程序/IP 规则并清理旧后端过滤器）/`set_enabled`（含排除 IP）、`delete_invalid_programs`/`delete_invalid_program` 清理无效进程、冲突列表、首次请求决策与分组、到期清理与篡改巡检；`allows_program_any`/`blocks_program_any` 排除带 `exclude_ips` 的规则 |
| `crates/svc/src/rules/strict.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 服务运行时 | 严格模式/临时锁网状态机方法 |
| `crates/svc/src/elevated_ipc.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 服务运行时 | UAC 提权助手入口 |
| `crates/ui/src/p1.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 规则管理与严格模式 | 连接筛选汇总与规则状态纯逻辑 |
| `crates/ui/src/elevation.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 界面外壳与连接扫描、受保护模式与交付 | 界面 UAC 提权写命令 `send_command`、`relaunch_self_elevated`/`relaunch_self_elevated_restart`、`shell_execute_runas` 与引号处理 |
| `crates/ui/src/autostart.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | HKCU Run 开机自启 |
| `crates/ui/src/tray.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 事件链 | 系统托盘图标、菜单与 tooltip；显示当前权限 `tray_privilege_label` 并提供 `RunAsAdmin` 动作 |
| `crates/wfp/src/strict.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 规则管理与严格模式 | 严格模式动态 WFP 会话 |
| `crates/contracts/src/records.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 审计与DNS记录、本机配置完整性 | 审计/DNS/配置完整性 IPC DTO；含 `dnsEnabled` 与 `AuditQueryResult` 连接/拦截计数 |
| `crates/history/src/lib.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | [事件链](features/事件链/事件链.md)、[测试数据清理](features/测试数据清理/测试数据清理.md) | SQLite 历史仓储入口与公共工具；业务实现拆到 `history/{audit,dns,traffic,incidents,schema}.rs` |
| `crates/history/src/history/audit.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | 审计查询、连接/拦截计数、清空裁剪与旧 JSONL 迁移 |
| `crates/history/src/history/dns.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | DNS 事件写入、查询、清空与裁剪 |
| `crates/history/src/history/traffic.rs` | [流量统计](features/流量统计/流量统计.md) | — | 流量程序/网卡累计读写与清空 |
| `crates/history/src/history/incidents.rs` | [事件链](features/事件链/事件链.md) | — | 事件链 v2 upsert、查询、裁剪与清空 |
| `crates/history/src/history/schema.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | schema 初始化、旧 C# 迁移与损坏改名 |
| `crates/configguard/src/lib.rs` | [本机配置完整性](features/本机配置完整性/本机配置完整性.md) | — | 只读配置采集与基线分析 |
| `crates/corelib/src/dnscache.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | `read_dns_cache_snapshot` | 经 WMI `MSFT_DnsClientCache` 读取有效 DNS 缓存记录，不发包不阻塞 |
| `crates/corelib/src/dns_etw.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | DNS Client ETW 实时会话与多订阅者 |
| `crates/svc/src/records.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | 服务运行时 | 记录服务模块根与公共工具；设置/域名索引、审计与 DNS 服务拆到 `records/{settings,audit,dns}.rs` |
| `crates/svc/src/records/settings.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | `SettingsStore` 审计/DNS 设置与 `DomainIndex` 域名候选索引 |
| `crates/svc/src/records/audit.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | `AuditService` 连接轮询、WFP 拦截事件（过滤空路径 ICMPv6 端口 0 噪声）与域名推测 |
| `crates/svc/src/records/dns.rs` | [审计与DNS记录](features/审计与DNS记录/审计与DNS记录.md) | — | `DnsService` ETW 订阅、采集开关门控与看门狗 |
| `crates/svc/src/config_integrity.rs` | [本机配置完整性](features/本机配置完整性/本机配置完整性.md) | 服务运行时 | 配置完整性状态/事件服务 |
| `crates/wfp/src/block_events.rs` | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 审计与DNS记录 | WFP CLASSIFY_DROP 事件订阅 |
| `crates/contracts/src/traffic.rs` | [控制面协议](features/控制面协议/控制面协议.md) | 流量统计 | 流量统计 IPC DTO |
| `crates/npcap/src/lib.rs` | [流量统计](features/流量统计/流量统计.md) | — | Npcap crate 导出 |
| `crates/npcap/src/ffi.rs` | [流量统计](features/流量统计/流量统计.md) | — | wpcap 函数签名动态解析 |
| `crates/npcap/src/info.rs` | [流量统计](features/流量统计/流量统计.md) | — | Npcap 定位与版本可用性探测 |
| `crates/npcap/src/library.rs` | [流量统计](features/流量统计/流量统计.md) | — | 动态加载库与设备枚举过滤 |
| `crates/npcap/src/session.rs` | [流量统计](features/流量统计/流量统计.md) | 反扫描、局域网安全 | 可复用独占抓包会话 |
| `crates/npcap/src/packet.rs` | [流量统计](features/流量统计/流量统计.md) | — | TCP/UDP 报文头解析；容忍 snaplen 截断负载，只要求传输层头完整 |
| `crates/traffic/src/lib.rs` | [流量统计](features/流量统计/流量统计.md) | — | 流量 crate 导出 |
| `crates/traffic/src/owner.rs` | [流量统计](features/流量统计/流量统计.md) | — | 本地端口归属表与方向判定 |
| `crates/traffic/src/aggregator.rs` | [流量统计](features/流量统计/流量统计.md) | — | 程序/网卡聚合、速率与 10 分钟曲线 |
| `crates/svc/src/traffic.rs` | [流量统计](features/流量统计/流量统计.md) | 服务运行时 | 流量服务、多网卡线程与持久化；构造时不枚举 Npcap 设备（延迟到启动或查询）；测试在 `crates/svc/src/traffic/tests.rs` |
| `crates/contracts/src/security.rs` | [控制面协议](features/控制面协议/控制面协议.md) | [新程序联网提醒](features/新程序联网提醒/新程序联网提醒.md)、[反扫描](features/反扫描/反扫描.md)、[局域网安全](features/局域网安全/局域网安全.md) | P4/P5/P6 IPC DTO：`ValueRequest`、`GuardResult`、`AntiScanView`、`LanView`、`SecurityView` 等 |
| `crates/antiscan/src/lib.rs` | [反扫描](features/反扫描/反扫描.md) | — | 反扫描 crate 导出 |
| `crates/antiscan/src/analyzer.rs` | [反扫描](features/反扫描/反扫描.md) | — | 滑动窗口阈值、敏感度与告警冷却；测试在 `crates/antiscan/src/analyzer/tests.rs` |
| `crates/antiscan/src/packet.rs` | [反扫描](features/反扫描/反扫描.md) | — | Ethernet/VLAN/IP/TCP SYN 头解析 |
| `crates/antiscan/src/local_ip.rs` | [反扫描](features/反扫描/反扫描.md) | — | 本机单播地址枚举 |
| `crates/svc/src/antiscan.rs` | [反扫描](features/反扫描/反扫描.md) | 服务运行时 | 反扫描服务与公共辅助；抓包工作线程在 `crates/svc/src/antiscan/worker.rs`，旧状态兼容在 `crates/svc/src/antiscan/legacy.rs` |
| `crates/svc/src/antiscan/worker.rs` | [反扫描](features/反扫描/反扫描.md) | — | `AntiScanInner` 抓包/分析/封禁释放/维护线程方法 |
| `crates/svc/src/antiscan/legacy.rs` | [反扫描](features/反扫描/反扫描.md) | — | 旧 C# 反扫描状态兼容读取 |
| `crates/lan/src/lib.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 局域网安全 crate 导出 |
| `crates/lan/src/analyzer.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 局域网分析器入口、设备表与运行时修剪；协议处理在 `crates/lan/src/analyzer/protocols.rs` |
| `crates/lan/src/analyzer/protocols.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | ARP/IPv4/DHCP/IPv6/RA/NA/DHCPv6/DNS/名称解析处理；DNS 摘要统一结构与旧摘要转换 `dns_untrusted_server_summary`/`dns_answer_change_summary`/`normalize_legacy_dns_summary` |
| `crates/lan/src/packet.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | Ethernet/VLAN/ARP/IPv4/IPv6/ICMPv6/UDP 与 DHCP/DNS/名称解析帧解析 |
| `crates/lan/src/vendor.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | MAC OUI 厂商映射 |
| `crates/lan/src/neighbor.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 系统 ARP/邻居缓存读取 |
| `crates/lan/src/util.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | MAC/IP 规范化与可用性判定辅助 |
| `crates/svc/src/lan.rs` | [局域网安全](features/局域网安全/局域网安全.md) | 服务运行时 | 局域网服务状态、设备/信任/封禁 API 与后台扫描；加载时转换旧 DNS 事件摘要；抓包/维护线程在 `crates/svc/src/lan/capture.rs`，旧状态兼容在 `crates/svc/src/lan/legacy.rs` |
| `crates/svc/src/lan/capture.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | `LanInner` 抓包处理、封禁恢复、扫描与维护线程 |
| `crates/svc/src/lan/legacy.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 旧 C# 局域网状态兼容读取 |
| `crates/svc/src/new_programs.rs` | [新程序联网提醒](features/新程序联网提醒/新程序联网提醒.md) | 服务运行时 | 已下线页面对应的服务端临时阻止动态 WFP 会话与 guard 命令 |
| `crates/contracts/src/ids.rs` | [IDS](features/IDS检测/IDS检测.md) | [控制面协议](features/控制面协议/控制面协议.md) | IDS 设置/告警/抑制/视图与请求 DTO；状态含 `iocExpectedPath`/`iocFileExists`，请求含 `sourcePath` |
| `crates/contracts/src/network.rs` | [网络检测](features/网络检测/网络检测.md) | [控制面协议](features/控制面协议/控制面协议.md) | 网络检测设置/告警/封禁/视图与请求 DTO；视图含 `NetworkCaptureDeviceDto` 设备列表；状态含 Suricata/规则诊断字段；请求含 `sourcePath` |
| `crates/contracts/src/incidents.rs` | [事件链](features/事件链/事件链.md) | [控制面协议](features/控制面协议/控制面协议.md) | 事件链 DTO、查询/裁决/配置请求 |
| `crates/contracts/src/prompt.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [控制面协议](features/控制面协议/控制面协议.md) | 首次联网提示 DTO 与配置/决策请求 |
| `crates/contracts/src/protected.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [控制面协议](features/控制面协议/控制面协议.md) | 签名器 trait、签名字节构造、auth challenge/check DTO |
| `crates/ids/src/lib.rs` | [IDS](features/IDS检测/IDS检测.md) | — | IDS crate 导出 |
| `crates/ids/src/analyzer.rs` | [IDS](features/IDS检测/IDS检测.md) | — | FlowCollector、观测入口、过滤与工具函数；四类行为规则在 `crates/ids/src/analyzer/rules.rs` |
| `crates/ids/src/analyzer/rules.rs` | [IDS](features/IDS检测/IDS检测.md) | — | beaconing/scanning/lateral/DNS/IOC 规则评估与 `IocCandidate` |
| `crates/ids/src/ioc.rs` | [IDS](features/IDS检测/IDS检测.md) | — | ThreatFox CSV IOC 库与 IP/域名匹配；`load_csv` 流式解析不保留原文，紧凑 `IocEntry` 共享威胁类型，`clear` 释放索引 |
| `crates/netdetect/src/lib.rs` | [网络检测](features/网络检测/网络检测.md) | — | 网络检测 crate 导出 |
| `crates/netdetect/src/eve.rs` | [网络检测](features/网络检测/网络检测.md) | — | eve.json 告警解析/增量读取与规则分类 |
| `crates/netdetect/src/rules.rs` | [网络检测](features/网络检测/网络检测.md) | — | 规则分类拼接、原子写盘与 Suricata yaml 渲染；`install_rules_source`/`rule_category_for_source_name` 从 ET Open `.tar.gz` 或 `.rules` 导入分类规则 |
| `crates/netdetect/src/block.rs` | [网络检测](features/网络检测/网络检测.md) | [IDS](features/IDS检测/IDS检测.md) | 网络封禁目标 kind/target 校验 |
| `crates/processmon/src/lib.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md)、[规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 进程监控 crate 导出（含 `snapshot_processes`） |
| `crates/processmon/src/process_table.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md)、[规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | Toolhelp32 进程表、PID 复用差分、路径查询与 `snapshot_processes` 运行进程快照 |
| `crates/processmon/src/monitor.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md) | 进程轮询监视线程与启停 |
| `crates/processmon/src/lolbin.rs` | [事件链](features/事件链/事件链.md) | — | LOLBin 规则匹配 |
| `crates/processmon/src/profile.rs` | [事件链](features/事件链/事件链.md) | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md)、[测试数据清理](features/测试数据清理/测试数据清理.md) | 程序画像存储、LOLBin 规则字段、原子保存与清空 |
| `crates/incidents/src/lib.rs` | [事件链](features/事件链/事件链.md) | — | 事件链 crate 导出 |
| `crates/incidents/src/bus.rs` | [事件链](features/事件链/事件链.md) | — | 有界 TelemetryBus 双队列与统计 |
| `crates/incidents/src/engine.rs` | [事件链](features/事件链/事件链.md) | [测试数据清理](features/测试数据清理/测试数据清理.md) | IncidentEngine 主体、事件处理与运行态管理；类型在 `crates/incidents/src/engine/types.rs`，Story 判断在 `crates/incidents/src/engine/stories.rs`，节点/边辅助在 `crates/incidents/src/engine/helpers.rs` |
| `crates/incidents/src/engine/types.rs` | [事件链](features/事件链/事件链.md) | — | 事件/上下文/Story 状态类型与选项 |
| `crates/incidents/src/engine/stories.rs` | [事件链](features/事件链/事件链.md) | — | script_delivery/lolbin_c2/block_evasion Story 触发与裁决归一化 |
| `crates/incidents/src/engine/helpers.rs` | [事件链](features/事件链/事件链.md) | — | 节点/边/证据构造与裁决写入辅助 |
| `crates/incidents/src/export.rs` | [事件链](features/事件链/事件链.md) | — | 事件链裁决、JSON/Markdown 导出 |
| `crates/protected/src/lib.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | 受保护模式配置/密钥类型与公共导出 |
| `crates/protected/src/crypto.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | CNG ECDSA P-256 生成/签验与旧 PKCS#8 转换 |
| `crates/protected/src/dpapi.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | DPAPI 用户级加解密 |
| `crates/protected/src/acl.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | 本机配置完整性 | 当前用户 SID、SID 转账户名 `account_name_for_sid`、所有者 ACL 与管道 SDDL |
| `crates/protected/src/store.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | ProtectedStore 生命周期、旧配置兼容与 OwnerSigner |
| `crates/svc/src/process.rs` | [事件链](features/事件链/事件链.md) | [IDS](features/IDS检测/IDS检测.md)、[健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md)、[联网权限](features/联网权限/联网权限.md)、[测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 进程/流轮询、画像保存与清空、PID 路径查询、健康度统计、画像与联网权限聚合；测试在 `crates/svc/src/process/tests.rs` |
| `crates/svc/src/network_block.rs` | [网络检测](features/网络检测/网络检测.md) | [IDS](features/IDS检测/IDS检测.md)、服务运行时 | 共享临时封禁服务与动态 WFP 会话 |
| `crates/svc/src/first_request.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 首次请求守卫、订阅/会话、pending/history、清空与决策；`terminate_lan_connections` 在关闭局域网放行或启动时断开现有非豁免 IPv4 局域网连接；测试在 `crates/svc/src/first_request/tests.rs` |
| `crates/svc/src/ids_service.rs` | [IDS](features/IDS检测/IDS检测.md) | 服务运行时、测试数据清理 | IDS 服务、状态持久化、告警/抑制/封禁；IOC 缺失按未加载不记错误并暴露路径/文件存在字段；`import_ioc` 校验后替换并重载；`configure` 在启用且维护线程未运行时自动重启采集，关闭时清空 IOC 索引；测试在 `crates/svc/src/ids_service/tests.rs` |
| `crates/svc/src/network_detect.rs` | [网络检测](features/网络检测/网络检测.md) | 服务运行时 | 网络检测服务、Suricata 宿主、设备枚举与状态持久化；缺 Suricata 或规则不写 last_error 并暴露候选路径/规则缺失诊断（`is_missing_rules_error`）；`import_rules`/`set_suricata_exe`；`device_display_name` 显示网卡描述名；测试在 `crates/svc/src/network_detect/tests.rs` |
| `crates/svc/src/incident_service.rs` | [事件链](features/事件链/事件链.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、服务运行时 | 事件链消费、启用开关丢弃队列门控、SQLite v2 持久化、裁决与清空 |
| `crates/svc/src/protected_mode.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | 服务运行时 | ProtectedRuntime 验签与一次性 nonce 存储 |
| `crates/svc/src/migration.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | — | 旧审计 JSONL/旧规则导出迁移与报告 |
| `crates/ui/src/cli.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | CLI 命令类型、参数解析、usage 与入口；执行/输出/doctor 拆到 `cli/{execute,format,doctor,client}.rs` |
| `crates/ui/src/cli/execute.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | `execute` CLI 命令分发 |
| `crates/ui/src/cli/format.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 人类可读输出与 CSV 格式化 |
| `crates/ui/src/cli/doctor.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | doctor 检查与诊断包 |
| `crates/ui/src/cli/client.rs` | [受保护模式与交付](features/受保护模式与交付/受保护模式与交付.md) | [控制面协议](features/控制面协议/控制面协议.md) | CLI 错误映射、查询封装与提权写步骤 |
| `crates/ui/src/icon.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | — | 原版 app.ico 解码为窗口/托盘图标 |
| `crates/wfp/src/first_request.rs` | [首次联网拦截询问](features/首次联网拦截询问/首次联网拦截询问.md) | [WFP过滤封装](features/WFP过滤封装/WFP过滤封装.md) | 首次请求动态 block-all/允许会话；`allow_lan` 范围含回环 `127.0.0.0/8` 与 `::1` |
| `crates/contracts/src/dnsmon.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | [控制面协议](features/控制面协议/控制面协议.md) | DNS 监控设置/状态/视图/配置 DTO；`maxRecords` 默认值与范围限制 `clamp_dns_monitor_max_records` |
| `crates/contracts/src/process.rs` | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | [控制面协议](features/控制面协议/控制面协议.md)、[联网权限](features/联网权限/联网权限.md) | 程序画像、进程健康与联网权限 DTO |
| `crates/antiscan/src/dedup.rs` | [反扫描](features/反扫描/反扫描.md) | — | TCP/UDP/ICMP 探针去重（2s/300ms/2s，上限 4096） |
| `crates/antiscan/src/udp_listeners.rs` | [反扫描](features/反扫描/反扫描.md) | — | 活动 UDP 监听端口表（5s 刷新，可注入测试） |
| `crates/dnsmon/src/lib.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 独立 DNS 监控 crate 导出 |
| `crates/dnsmon/src/bypass.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | DNS 绕过判定与计数（端口 53/853，系统 DNS 列表） |
| `crates/dnsmon/src/system_dns.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 系统 DNS 服务器枚举与 1 分钟缓存 |
| `crates/dnsmon/src/dns.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | UDP/53 DNS 响应元数据解析（QNAME/QTYPE/A/AAAA 最小 TTL） |
| `crates/dnsmon/src/ttl.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | TTL 追踪器（默认 512 域可配置/30min/短与可疑判定），`set_max_domains` 调低时淘汰最旧 |
| `crates/dnsmon/src/frame.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | Ethernet/VLAN/raw IP 帧解析与观测入口（不保留原始帧） |
| `crates/dnsmon/src/test_support.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | — | 合成 DNS 帧测试构造辅助（cfg(test)） |
| `crates/svc/src/dns_monitor.rs` | [独立DNS监控](features/独立DNS监控/独立DNS监控.md) | [测试数据清理](features/测试数据清理/测试数据清理.md)、[服务运行时](features/服务运行时/服务运行时.md) | DnsMonitorService 独立 Npcap 会话、开关与最大记录数量设置、状态、统计清空与模块（order 45）；测试在 `crates/svc/src/dns_monitor/tests.rs` |
| `crates/lan/src/environment.rs` | [局域网安全](features/局域网安全/局域网安全.md) | — | 虚拟网卡过滤、网关/DHCP 环境快照 |
| `crates/lan/src/scan.rs` | [局域网安全](features/局域网安全/局域网安全.md) | [局域网安全](features/局域网安全/局域网安全.md) | 有界主机枚举、ICMP 主动扫描与 NetBIOS 名称解析 |
| `crates/ui/src/ip_ownership.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | Team Cymru WHOIS 后台查询、隐私过滤 `is_queryable`/`canonical_key` 与缓存 |
| `crates/ui/src/ip_geo.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | 界面外壳与连接扫描 | ipwho.is 地理位置查询、WinHTTP 请求、缓存、经纬度/ASN/广播地址格式化、六项详情与合并 tooltip |
| `crates/ui/src/ip_geo/map.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | — | 离线矢量地图视窗、缩放/平移、省界与城市阈值、耳切三角剖分 `ear_clip` 与绘制 `paint_map` |
| `crates/ui/src/ip_geo/detail.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | — | 内嵌详细地图二进制解析 `parse_detail_map`/`detail_map`，省界环与城市点位 |
| `crates/ui/src/ip_geo/map_data.rs` | [IP归属查询](features/IP归属查询/IP归属查询.md) | — | Natural Earth 1:50m 国家边界与中文名静态数据，供离线地图绘制 |
| `crates/contracts/src/features.rs` | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | [控制面协议](features/控制面协议/控制面协议.md) | 功能总控可切换名单 `TOGGLEABLE_FEATURES`、`FeatureSwitchRequest`、`FeatureSwitchResult` |
| `crates/contracts/src/iprange.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | [控制面协议](features/控制面协议/控制面协议.md) | 目标 IP 单地址/CIDR/起止范围规范化 `parse_ip_range_entry`、范围重叠 `ip_ranges_overlap` 与排除差集 `subtract_ip_ranges`/`full_ip_ranges`/`ip_range_entry_from_bounds` |
| `crates/rules/src/conflicts.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | — | 策略与旧规则冲突检测 `detect_conflicts`；按扣除排除 IP 后的剩余范围计算重叠 |
| `crates/svc/src/feature_control.rs` | [健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | [服务运行时](features/服务运行时/服务运行时.md) | 功能总控统一开关 `set_feature_enabled` 按功能名调用各服务配置接口 |
| `crates/svc/src/router/handlers_features.rs` | [服务运行时](features/服务运行时/服务运行时.md) | [控制面协议](features/控制面协议/控制面协议.md)、[健康度与程序画像](features/健康度与程序画像/健康度与程序画像.md) | 功能开关命令路由 `register_feature_handlers` |
| `crates/ui/src/app/pages/rules.rs` | [规则管理与严格模式](features/规则管理与严格模式/规则管理与严格模式.md) | 界面外壳与连接扫描 | `rules_page`、`render_general_tab`、`render_rules_tab`、`render_programs_tab`、`render_ip_rows`、`collect_running_programs`、`program_path_exists`；事件列可点击标签与事件详情弹窗含无效进程删除，删除无效进程按钮与确认，生效软件列悬浮显示完整程序路径，右键编辑所有规则，输入框统一清空图标 |
| `crates/ui/src/file_dialog.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | 规则管理与严格模式、测试数据清理 | `pick_file` 通用打开对话框、`pick_save_file` 系统另存为对话框与默认文件名/扩展名、`pick_executable_file` `.exe` 校验 |
| `crates/ui/src/download.rs` | [网络检测](features/网络检测/网络检测.md) | 软件更新、界面外壳与连接扫描 | 通用 WinHTTP 辅助 `fetch_https_text`、`download_https_to_file`、`HttpError`/`HttpErrorKind`、`HttpTimeouts` 与 ET Open 规则包下载 `download_et_rules_with_progress`、`download_et_rules`、`ET_RULES_URL`、`et_rules_download_path`；支持重定向、请求头、超时、大小上限、进度回调与下载中断检测 |
| `crates/ui/src/update.rs` | [软件更新](features/软件更新/软件更新.md) | 界面外壳与连接扫描 | `REPOSITORY_URL`、更新地址、版本解析比较、`parse_release_json`、Markdown 版本说明 `parse_markdown`/`parse_markdown_inline`、`download_version_button_label`、`download_progress_button_label`、下载与错误文案纯函数单测 |
| `scripts/release-version.mjs` | [版本发布与安装包](features/版本发布与安装包/版本发布与安装包.md) | — | 同步 `Cargo.toml`/`Cargo.lock` 工作区版本、校验一致性、`--commit` 提交并打 tag；`runCli`、`updateProjectVersion`、`updateLockVersion` |
| `scripts/select_latest_tag.py` | [版本发布与安装包](features/版本发布与安装包/版本发布与安装包.md) | — | 比较全部 tag 的语义版本并输出最大 tag、版本与是否最新；`ReleaseTag`、`select_latest_tag` |
| `crates/ui/src/shell_ops.rs` | [界面外壳与连接扫描](features/界面外壳与连接扫描/界面外壳与连接扫描.md) | IDS、网络检测、受保护模式与交付 | `open_url`、`shell_execute_runas`、`launch_installer`、`start_service_elevated` 与 `run_svc_command`（以管理员执行 `svc.exe --start-service`/受保护模式开关） |
