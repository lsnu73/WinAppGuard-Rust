# WFP过滤封装

- 最后校验：2026-12-20（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：服务进程 `svc.exe`、管理员 Smoke 诊断工具、规则与首次请求防火墙模块。
- 使用场景：打开 WFP 引擎，确保本程序子层存在并带保护性 DACL；创建 V4/V6 成对出站程序/作用域/目标 IP 阻止或放行过滤器；按远端 IP 范围放行局域网；创建入站 IP 临时封禁；按策略规则条件在出站/入站层写入远端端口或本地端口条件；按前缀枚举或清理过滤器；订阅 CLASSIFY_DROP 网络事件。
- 解决的问题：裸调用 WFP API 容易出现 GUID 字节序不一致、过滤器 ID 不稳定、V4/V6 只写一半、动态会话误建持久对象、DACL 过宽及网络事件收集未启用；封装把这些约束收在一处。
- 成功标准：非管理员下只读与降级行为可预测；管理员下 `cargo test -p wfp --test admin_wfp -- --ignored` 覆盖持久过滤器幂等添加、前缀清理与动态会话撤销；网络事件订阅前先启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`。

## 2. 入口与调用链

- 引擎入口：`crates/wfp/src/engine.rs:WfpEngine::open` 调 `FwpmEngineOpen0`，`dynamic` 为真时设置 `FWPM_SESSION_FLAG_DYNAMIC`；Drop 关闭引擎句柄。
- 子层：`WfpEngine::ensure_sublayer` 先 `read_sublayer`；非动态会话不存在时用固定 `SUBLAYER_KEY`、`SUBLAYER_WEIGHT`（0xFFFF）和持久标志调用 `FwpmSubLayerAdd0`，优先附带 `dacl::protective_security_descriptor`，失败时退回系统默认安全描述符再读取；动态会话请求持久子层返回 `DynamicSessionPersistentObject`，请求非持久子层时改开临时非动态会话创建静态子层再读取，避免动态会话自建子层随会话消失或被其他动态会话引用写入时 `FwpmFilterAdd0` 返回 `FWP_E_WRONG_SESSION`。
- 程序过滤器：`WfpEngine::add_program_filter` / `add_program_filter_scoped` 调用 `program_filter_specs(_scoped)` 校验特性名与程序路径（阻止规则额外检查受保护进程），为 `OUTBOUND_LAYERS`（V4/V6）生成 `FilterSpec`，键由 `build_filter_key` 计算，描述由 `filter_description` 拼成 `AppGuard|1|<Feature>|<detail>|<path>`；持久请求先过 `ensure_persistent_allowed`，再在 `run_in_transaction` 中删同 key 旧过滤器并写入。
- 条件与作用域：`FilterSpec` 支持 `ip_address` 单一远端地址、`ip_range` 起止地址范围、`protocol`、`port_range`（远端端口）与 `local_port_range`（本地端口）；`add_filter_raw` 对 IPv4 条件值统一经 `ipv4_wfp_value` 按网络序数值编码（如 `192.168.0.0 -> 0xC0A80000`），IPv6 使用 `FWP_BYTE_ARRAY16`，范围条件使用 `FWP_RANGE0 + FWP_MATCH_RANGE`；`local_port_range` 通过 `with_local_port_range` 写入并映射为 `FWPM_CONDITION_IP_LOCAL_PORT`；`validate_spec_fields` 校验名称/路径非空、地址与层协议族匹配、范围两端同族且起点不大于终点、允许边界层、远端/本地端口范围需协议且起止合法，并拒绝同时设置单一地址与地址范围。策略规则在 `crates/svc/src/rules.rs:policy_rule_specs` 按方向选用 `OUTBOUND_LAYERS`/`INBOUND_LAYERS`，出站写远端端口条件，入站写本地端口条件；WFP 只接收通用 `FilterSpec` 与 `replace_filters`，不解析策略语义。
- IP 与入站封禁：`add_ip_block` 按地址族选出站层写 `RuleIp` 阻止；`add_inbound_ip_block` 按地址族选 `INBOUND_LAYERS` 写非持久入站阻止，键由 `inbound_ip_filter_key(feature, address, layer)` 生成。
- 目标 IP 过滤器：`add_program_target_filter_scoped` 仅写目标 IP 所属协议族一层，键由 `program_target_filter_key` 生成；`delete_program_target_filter` 按 key 清理。
- 严格模式：`crates/wfp/src/strict.rs:StrictSession::start` 打开动态引擎、确保子层后写入白名单放行与两条阻止全部过滤器；`refresh` 用 `replace_filters` 在同一事务替换旧过滤器，Drop 关闭动态引擎撤销全部会话过滤器。
- 事件订阅：`crates/wfp/src/block_events.rs:subscribe_block_events` 打开独立引擎会话后先调用 `FwpmEngineSetOption0(engine, FWPM_ENGINE_COLLECT_NET_EVENTS, FWP_UINT32=1)`，失败关闭引擎返回错误；成功后调用 `FwpmNetEventSubscribe4` 注册回调，解析 `CLASSIFY_DROP` 的进程路径、远端地址/端口、协议、filterId 与时间戳；`normalize_process_path` 通过 `QueryDosDeviceW` 逻辑盘映射把 NT 设备路径、`\??\` 与 `\?\GLOBALROOT` 路径转为盘符路径，并兼容旧 `C:\device\...` 形式，未知设备保持原样；Drop 取消订阅并关闭引擎。
- 错误映射：`crates/wfp/src/error.rs:describe_error_code` 将 `0x80320013` 映射为 `FWP_E_NET_EVENTS_DISABLED`，与访问拒绝/已存在/未找到等一并映射为可读错误。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/wfp/src/engine.rs` | WFP 会话、子层、过滤器与事务封装 | `WfpEngine`、`FilterSpec`、`FilterSpec::local_port_range`、`with_ip_range`、`with_local_port_range`、`add_program_filter_scoped`、`add_program_target_filter_scoped`、`validate_spec_fields`、`ipv4_wfp_value` | 依赖 Win32 WFP API、`guid`、`naming`、`protection`、`dacl`；IPv4 条件值按网络序数值编码；支持远端/本地端口条件 |
| `crates/wfp/src/first_request.rs` | 白名单防火墙动态会话 | `FirstRequestSession`、`build_specs`、`lan_ipv4_ranges`、`lan_ipv6_ranges`、`is_lan_address` | 放行内置程序与可选局域网范围 + 双栈 block-all |
| `crates/wfp/src/block_events.rs` | WFP 拦截事件订阅与路径规范化 | `subscribe_block_events`、`collect_net_events_value`、`normalize_process_path`、`device_path_to_dos`、`BlockEvent`、`BlockSubscription` | 订阅前启用网络事件收集；独立引擎会话；盘符映射使用 OnceLock 缓存；需要管理员权限 |
| `crates/wfp/src/error.rs` | WFP 错误映射 | `WfpError`、`map_error`、`describe_error_code` | 含 `FWP_E_NET_EVENTS_DISABLED` |
| `crates/wfp/src/guid.rs` | 固定子层键、权重与确定性 FilterKey | `SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`WEIGHT_BLOCK`、`WEIGHT_ALLOW`、`WEIGHT_BLOCK_ALL`、`WEIGHT_ALLOW_TARGET`、`build_filter_key` | 确定性键格式属于兼容契约 |
| `crates/wfp/src/naming.rs` | 描述前缀解析与显示名 | `DESCRIPTION_ROOT`、`filter_description`、`feature_of` | AppGuard 前缀与格式版本 1 |
| `crates/wfp/src/dacl.rs` | 保护性 SDDL 解析与巡检 | `PROTECTIVE_SDDL`、`parse_sddl`、`sddl_is_hardened` | 依赖 Win32 安全描述符转换 |
| `crates/wfp/src/protection.rs` | 程序路径校验与受保护进程判定 | `validate_program_path`、`protected_reason` | 阻止规则拒绝系统关键进程与自身 |
| `crates/wfp/src/strict.rs` | 严格模式动态会话 | `StrictSession`、`normalize_items` | 动态会话，persistent=false |
| `crates/wfp/src/lib.rs` | 公共导出 | `pub use` | 导出引擎、范围工具与事件订阅 |

## 4. 数据流 / 关键流程

1. 服务启动打开非动态引擎并确保持久化子层；持久过滤器必须在非动态会话且持久子层就绪后写入。
2. 规则添加先生成 V4/V6 过滤器规格与确定性键，再在事务中删旧写新，失败回滚。
3. 白名单防火墙通过 `FirstRequestSession` 动态会话写入内置放行、可选局域网范围放行与无条件 block-all，随引擎句柄关闭撤销。
4. 事件订阅先启用网络事件收集再注册回调，回调解析后交给首次请求守卫或审计服务；解析异常被捕获不影响 WFP 回调线程。

## 5. 对外接口

- Rust 库：`crates/wfp/src/lib.rs` 导出 `WfpEngine`、`FilterSpec`、`FilterAction`、`StrictSession`、`FirstRequestSession`、`program_filter_key`、`ip_filter_key`、`inbound_ip_filter_key`、`OUTBOUND_LAYERS`、`INBOUND_LAYERS`、`SUBLAYER_KEY`、`build_filter_key`、`validate_program_path`、`subscribe_block_events`、`normalize_process_path`、`BlockEvent`、`is_lan_address`、`lan_ipv4_ranges`、`lan_ipv6_ranges` 等。
- 诊断 CLI：`crates/wfp/src/bin/wfp-smoke.rs`，默认目标系统目录 `notepad.exe`，需要管理员权限验证写入路径。
- WFP 对象：子层 GUID `6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60`，权重 0xFFFF；过滤器描述前缀 `AppGuard|1|`。

## 6. 配置与依赖

- 环境变量：`crates/wfp/src/bin/wfp-smoke.rs` 读取 `SystemRoot` 推导默认目标程序，其余模块无环境变量。
- 第三方：无外部网络依赖；依赖 `windows-sys` 的 `Win32_NetworkManagement_WindowsFilteringPlatform`、`Win32_Security_Authorization`、`Win32_Storage_FileSystem`、`Win32_System_Rpc` 等 feature 与 `sha2`。
- 数据表：无；持久 WFP 对象由系统 WFP 保存。

## 7. 已知限制与注意事项

- 真实写入、删除、IP、入站 IP、严格模式与拦截事件订阅测试需要管理员：`cargo test -p wfp --test admin_wfp -- --ignored --nocapture`；普通测试覆盖规格构建、范围分类、错误映射与非管理员降级。
- 策略规则使用 `FilterSpec` 通用持久过滤器并由 `crates/svc/src/rules.rs:policy_rule_specs` 生成确定性 key；修改 `FilterSpec` 字段、本地端口条件或策略 key 种子会同时影响规则保存/删除/巡检/篡改重建与严格模式，需同步 `crates/svc/src/rules.rs` 的 `policy_rule_specs` 与 `WfpBackend::rule_present`。
- `subscribe_block_events` 使用独立 WFP 引擎会话，订阅前启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`；网络事件收集开关由系统保留，非管理员或设置/订阅失败返回 `AccessDenied`/API 错误，审计服务将其视为可降级来源。事件中的 `appId` 可能是 `\Device\HarddiskVolumeN\...`，必须先经 `normalize_process_path` 映射为盘符路径再用于规则匹配、提示去重与审计展示。
- 非管理员下 `FwpmEngineOpen0` 可能成功，但枚举或写入返回 `AccessDenied`，调用方必须按操作结果处理而非只看 open。
- 规则元数据与分组/到期由服务端 `RuleManager` 保存，WFP 只承载执行过滤器；旧 C# WFP 过滤器迁移与篡改自动重建尚未实现。
- 修改子层 GUID、权重、描述前缀或过滤器键种子会导致既有持久过滤器无法识别和清理；新增 LAN 范围过滤器 key 使用 `first-request|lan-allow|...`，不得与程序放行 key 冲突，见 [map.md](../../map.md)。
- 局域网范围放行覆盖 IPv4 私网/链路本地/组播/广播与 IPv6 ULA/链路本地/组播，回环 `127.0.0.0/8` 与 `::1` 不在放行范围；范围列表变化需同步 `is_lan_address` 与规格生成测试。

## 8. 业务规则

- [INV-004](../../invariants.md) —— 受保护进程只能放行，禁止创建阻止规则。
- [INV-005](../../invariants.md) —— 持久 WFP 对象要求非动态会话与持久子层；动态会话禁止持久对象。
- [INV-006](../../invariants.md) —— 子层 GUID、权重、描述前缀与过滤器键格式保持兼容，不随意修改。
- [INV-009](../../invariants.md) —— 严格模式与临时锁网只使用动态 WFP 会话，不落盘。
- [INV-016](../../invariants.md) —— 新程序/反扫描/局域网临时阻止与封禁只使用动态会话与非持久过滤器。
- [INV-031](../../invariants.md) —— 白名单防火墙默认开启并按默认拦截规则运行，局域网范围放行与开关语义由首次请求守卫控制。
- [INV-034](../../invariants.md) —— 策略规则展开与方向/端口条件由服务端规则层校验，WFP 只执行通用过滤器规格；冲突阻止优先。

## 9. 设计理由

- [WFP 过滤器使用确定性键与 V4/V6 事务](decisions/WFP过滤器使用确定性键与V4V6事务.md) —— 用稳定键实现幂等覆盖，用事务保证 V4/V6 成对成功或回滚。
- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 入站封禁由检测服务通过动态会话写入。

## 10. 已知坑点

- [WFP 非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md) —— 不能假设非管理员一定在 `open` 阶段失败，测试需接受分步访问拒绝。
- [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md) —— 过滤规格校验必须允许同协议族的入站授权层，否则入站封禁写入被拒绝。
- [WFP网络事件订阅未启用事件收集导致0x80320013](../../pitfalls/WFP网络事件订阅未启用事件收集导致0x80320013.md) —— 订阅 CLASSIFY_DROP 前必须先调用 `FwpmEngineSetOption0` 启用 `FWPM_ENGINE_COLLECT_NET_EVENTS`。
- [WFP事件进程路径为NT设备路径需先转盘符](../../pitfalls/WFP事件进程路径为NT设备路径需先转盘符.md) —— 事件 `appId` 为 `\Device\HarddiskVolumeN\...`，直接 `std::path::absolute` 会生成不存在的 `C:\device\...` 路径，解析时必须先经 `normalize_process_path`。
- [IPv4过滤条件字节序颠倒导致局域网放行匹配公网](../../pitfalls/IPv4过滤条件字节序颠倒导致局域网放行匹配公网.md) —— IPv4 `FWP_UINT32` 条件必须按网络序数值编码，`from_ne_bytes` 会把 `10/8` 放大成几乎覆盖全部 IPv4 的放行范围。
- [目标IP规则需程序与远端地址双条件](../../pitfalls/目标IP规则需程序与远端地址双条件.md) —— 程序+目标需双条件过滤器，并依赖默认拦截会话阻止其余流量。
- [动态会话自建子层导致其他会话写入返回FWP_E_WRONG_SESSION](../../pitfalls/动态会话自建子层导致其他会话写入返回FWP_E_WRONG_SESSION.md) —— 动态会话需要兜底创建子层时必须经临时非动态会话创建静态子层，否则其他动态会话写入返回 `FWP_E_WRONG_SESSION`。
