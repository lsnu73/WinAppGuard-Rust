# WFP过滤封装

- 最后校验：2026-12-17（@ `master`）
- 状态：开发中

## 1. 业务需求

- 使用角色：服务进程 `svc.exe`、管理员 Smoke 诊断工具、后续规则管理模块。
- 使用场景：打开 WFP 引擎，确保本程序子层存在并带保护性 DACL，为程序创建 V4/V6 成对的出站阻止/放行过滤器，为 IP 创建出站或入站临时阻止过滤器，按前缀枚举或清理过滤器，校验程序路径并拒绝阻止受保护进程。
- 解决的问题：裸调用 WFP API 容易出现 GUID 字节序不一致、过滤器 ID 不稳定、V4/V6 只写一半、动态会话误建持久对象和 DACL 过宽；封装把这些约束收在一处。
- 成功标准：非管理员下只读与降级行为可预测；管理员下 `cargo test -p wfp --test admin_wfp -- --ignored` 覆盖持久过滤器幂等添加、前缀清理与动态会话过滤器随会话消失。

## 2. 入口与调用链

- 引擎入口：`crates/wfp/src/engine.rs:WfpEngine::open` 调 `FwpmEngineOpen0`，`dynamic` 为真时设置 `FWPM_SESSION_FLAG_DYNAMIC`；Drop 关闭引擎句柄。
- 子层：`WfpEngine::ensure_sublayer` 先 `read_sublayer`，不存在时用固定 `SUBLAYER_KEY`、`SUBLAYER_WEIGHT`（0xFFFF）和持久标志调用 `FwpmSubLayerAdd0`，优先附带 `dacl::protective_security_descriptor`，失败时退回系统默认安全描述符再读取。
- 程序过滤器：`crates/wfp/src/engine.rs:WfpEngine::add_program_filter` 调用模块内 `program_filter_specs` 校验特性名非空并执行 `validate_program_path`（阻止规则额外检查 `protected_reason`），为 `OUTBOUND_LAYERS`（V4/V6）各生成一条 `FilterSpec`，键由 `build_filter_key("{feature}|{full_path}|{layer_guid}")` 计算，描述由 `filter_description` 拼成 `AppGuard|1|<Feature>|<detail>|<path>`；持久请求先过 `ensure_persistent_allowed`，随后在 `run_in_transaction` 中先删同 key 旧过滤器再写两条过滤器。
- 单条过滤器：`add_filter` 校验名称与程序路径非空，再经事务和 `add_filter_raw` 调 `FwpmGetAppIdFromFileName0` 取 AppId，写入 `FWPM_CONDITION_ALE_APP_ID` 等值条件与权重。
- 查询清理：`list_our_filters` 枚举全部过滤器后仅保留 `subLayerKey == SUBLAYER_KEY` 的条目；`filters_with_prefix`、`remove_filters_with_prefix`、`delete_all_our_filters` 基于描述前缀批量查询与删除。
- 路径与保护：`crates/wfp/src/protection.rs:validate_program_path` 解析绝对路径、拒绝 UNC 网络路径、要求文件存在且扩展名为 `.exe`；`for_blocking` 为真时调用 `protected_reason` 拒绝本程序可执行文件与系统关键进程，放行规则不做保护检查。
- IP 与作用域：`WfpEngine::add_ip_block` 按地址族选择出站 V4/V6 单层并按远端地址条件写入阻止过滤器；`WfpEngine::add_inbound_ip_block` 按地址族选择 `INBOUND_LAYERS`（`FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4/V6`）单层写入非持久入站阻止过滤器，键由 `inbound_ip_filter_key(feature, address, layer)` 生成；`validate_spec_fields` 允许与地址族匹配的出站或入站层；`add_program_filter_scoped` 可为程序过滤器附加 `FWPM_CONDITION_IP_PROTOCOL` 与远端端口等值/范围条件，全部条件仍在事务内写入。
- 严格模式：`crates/wfp/src/strict.rs:StrictSession::start` 打开动态引擎、确保子层后写入白名单放行与两条阻止全部过滤器；`refresh` 用 `WfpEngine::replace_filters` 在同一事务替换旧过滤器，Drop 关闭动态引擎即撤销全部会话过滤器。
- 巡检：`crates/wfp/src/dacl.rs:sddl_is_hardened` 要求 SDDL 带 `D:P` 保护标记并同时包含 SYSTEM 与 Administrators 的允许 ACE。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/wfp/src/engine.rs` | WFP 会话、子层、过滤器与事务封装 | `WfpEngine`、`FilterSpec`、`add_program_filter`、`add_inbound_ip_block`、`validate_spec_fields`、`INBOUND_LAYERS` | 依赖 Win32 WFP API、`guid`、`naming`、`protection`、`dacl` |
| `crates/wfp/src/lib.rs` | 公共导出 | `pub use` | 导出引擎、入站层与键函数 |
| `crates/wfp/tests/admin_wfp.rs` | 管理员 WFP 集成测试 | `inbound_ip_block_filter_roundtrip_v4_and_v6` 等 6 项 | 默认 `#[ignore]`，需管理员会话 |
| `crates/wfp/src/guid.rs` | 固定子层键、权重与确定性 FilterKey | `SUBLAYER_KEY`、`SUBLAYER_WEIGHT`、`WEIGHT_BLOCK`、`build_filter_key` | 种子小写后取 SHA-256 前 16 字节按 .NET GUID 布局 |
| `crates/wfp/src/naming.rs` | 描述前缀解析与显示名 | `DESCRIPTION_ROOT`、`filter_description`、`feature_of` | AppGuard 前缀与格式版本 1 用于清理与归属识别 |
| `crates/wfp/src/dacl.rs` | 保护性 SDDL 解析与巡检 | `PROTECTIVE_SDDL`、`parse_sddl`、`sddl_is_hardened` | 依赖 Win32 安全描述符转换 |
| `crates/wfp/src/protection.rs` | 程序路径校验与受保护进程判定 | `validate_program_path`、`protected_reason` | 受保护名单包含系统关键进程与 WinAppGuard 自身 |
| `crates/wfp/src/error.rs` | WFP 错误映射 | `WfpError`、`map_error`、`describe_error_code` | 识别访问拒绝、已存在、未找到等 FWP 错误码 |
| `crates/wfp/src/lib.rs` | 公共导出 | `pub use` | 对 svc 暴露引擎与工具函数 |
| `crates/wfp/src/bin/wfp-smoke.rs` | 管理员 Smoke 诊断程序 | `run` | 添加并清理测试阻止过滤器；非管理员退出码 2 |
| `crates/wfp/src/strict.rs` | 严格模式动态会话 | `StrictSession`、`normalize_programs` | 动态会话，persistent=false，Drop 即撤销 |
| `crates/wfp/src/block_events.rs` | WFP 拦截事件订阅 | `subscribe_block_events`、`BlockEvent`、`BlockSubscription` | 独立引擎会话；回调解析 CLASSIFY_DROP，需要管理员权限 |

## 4. 数据流 / 关键流程

1. 服务启动时打开非动态 WFP 引擎并确保持久化子层存在；持久过滤器必须在非动态会话且持久子层就绪后才能写入。
2. 添加程序规则时，先完成路径和受保护进程校验，再生成 V4/V6 两条规格与确定性键。
3. 事务内按 V4、V6 顺序删除旧 key 并写入新过滤器，任一步失败回滚，保证不会只留下一侧。
4. 清理或巡检时，枚举过滤器按子层 GUID 过滤，再用描述前缀匹配特性归属。

## 5. 对外接口

- Rust 库：`crates/wfp/src/lib.rs` 导出的 `WfpEngine`、`FilterSpec`、`FilterAction`、`StrictSession`、`program_filter_key`、`ip_filter_key`、`inbound_ip_filter_key`、`OUTBOUND_LAYERS`、`INBOUND_LAYERS`、`SUBLAYER_KEY`、`build_filter_key`、`validate_program_path`、`subscribe_block_events`、`BlockEvent` 等。
- 诊断 CLI：`crates/wfp/src/bin/wfp-smoke.rs`，默认目标系统目录 `notepad.exe`，需要管理员权限验证写入路径。
- WFP 对象：子层 GUID `6b1f0d2a-8e34-4c77-9f5b-2a7d3c8e1b60`，权重 0xFFFF；过滤器描述前缀 `AppGuard|1|`。

## 6. 配置与依赖

- 环境变量：`crates/wfp/src/bin/wfp-smoke.rs` 读取 `SystemRoot` 推导默认目标程序，其余模块无环境变量。
- 第三方：无外部网络依赖；依赖 `windows-sys` 的 `Win32_NetworkManagement_WindowsFilteringPlatform`、`Win32_Security_Authorization`、`Win32_System_Rpc` 等 feature 与 `sha2`。
- 数据表：无；持久 WFP 对象由系统 WFP 保存。

## 7. 已知限制与注意事项

- 真实写入、删除、IP、入站 IP、严格模式与拦截事件订阅测试需要管理员：`cargo test -p wfp --test admin_wfp -- --ignored --nocapture`（6 项），普通测试只验证纯函数与非管理员降级行为。
- `subscribe_block_events` 使用独立 WFP 引擎会话与 `FwpmNetEventSubscribe4`，在非管理员或订阅失败时返回 `AccessDenied`/API 错误；审计服务将其视为可降级来源。
- 非管理员下 `FwpmEngineOpen0` 可能成功，但枚举或写入会返回 `AccessDenied`，调用方必须按操作结果处理而不是只看 open。
- 规则元数据与分组/到期由服务端 `RuleManager` 保存，WFP 只承载执行过滤器；旧 C# WFP 过滤器迁移与篡改自动重建尚未实现。
- 修改子层 GUID、权重、描述前缀或过滤器键种子会导致既有持久过滤器无法识别和清理，见 [map.md](../../map.md)。

- P7–P9 扩展：`FilterSpec` 支持程序+远端地址双条件，新增 `program_target_filter_key`/`add_program_target_filter_scoped`/`delete_program_target_filter`/`WEIGHT_ALLOW_TARGET` 与动态 `FirstRequestSession`（见 [首次联网拦截询问](../首次联网拦截询问/README.md) 与坑点 [目标IP规则需程序与远端地址双条件](../../pitfalls/目标IP规则需程序与远端地址双条件.md)）。
- 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。
## 8. 业务规则

- [INV-004](../../invariants.md) —— 受保护进程只能放行，禁止创建阻止规则。
- [INV-005](../../invariants.md) —— 持久 WFP 对象要求非动态会话与持久子层；动态会话禁止持久对象。
- [INV-006](../../invariants.md) —— 子层 GUID、权重、描述前缀与过滤器键格式保持兼容，不随意修改。
- [INV-009](../../invariants.md) —— 严格模式与临时锁网只使用动态 WFP 会话，不落盘。
- [INV-016](../../invariants.md) —— 新程序/反扫描/局域网临时阻止与封禁只使用动态会话与非持久过滤器。

## 9. 设计理由

- [WFP 过滤器使用确定性键与 V4/V6 事务](../../decisions/WFP过滤器使用确定性键与V4V6事务.md) —— 用稳定键实现幂等覆盖，用事务保证 V4/V6 成对成功或回滚。
- [反扫描与局域网检测独立抓包会话且默认关闭](../../decisions/反扫描与局域网检测独立抓包会话且默认关闭.md) —— 入站封禁由检测服务通过动态会话写入。

## 10. 已知坑点

- [WFP 非管理员时引擎打开成功但枚举被拒绝](../../pitfalls/WFP非管理员时引擎打开成功但枚举被拒绝.md) —— 不能假设非管理员一定在 `open` 阶段失败，测试需接受分步访问拒绝。
- [入站IP封禁层与地址族校验](../../pitfalls/入站IP封禁层与地址族校验.md) —— 过滤规格校验必须允许同协议族的入站授权层，否则入站封禁写入会被拒绝。
