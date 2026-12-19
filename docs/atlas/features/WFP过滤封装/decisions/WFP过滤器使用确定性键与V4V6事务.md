# WFP 过滤器使用确定性键与 V4/V6 事务

- 状态：已采纳
- 关联约束：INV-005、INV-006
- 关联坑点：空

## 背景

原 C# 版对程序规则使用稳定可识别的过滤器键与描述前缀，便于幂等更新、重启恢复与按前缀清理。Rust 版需要保证同一规则重复添加不会堆积过滤器，并且 IPv4 与 IPv6 出站层必须同时生效或同时失败。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：由特性、规范化程序路径与层 GUID 小写后做 SHA-256，取前 16 字节按 .NET GUID 布局生成 key；V4/V6 在同一 WFP 事务中先删旧 key 再写入 | 幂等，重启或重复调用可覆盖旧过滤器；兼容原版确定性格局；事务保证成对一致性 | 修改种子拼接规则会导致旧过滤器失联；必须维护描述前缀与固定子层 GUID 兼容 |
| B：每次添加生成随机 GUID，由服务端数据库记录映射 | 实现直接 | 同名规则重建会产生孤儿过滤器；清理依赖外部存储；与旧规则格式不兼容 |
| C：V4 与 V6 分别独立添加，失败后手动补偿删除 | 代码无需事务包装 | 中途失败会只拦截一个协议族，出现漏洞或无法预期的网络行为 |

## 结论与理由

选择 A：确定性 key 让添加变成幂等覆盖，事务回滚避免单向过滤；`.NET Guid(byte[16])` 的字节布局与大小写归一化保证跨语言稳定。P1 的 IP 过滤、程序作用域过滤与严格模式动态会话继续复用该确定性键与事务替换原则。代价是键种子和描述前缀成为兼容性契约，写入 `INV-006` 强制。

未来当 WFP 过滤器来源需要支持多实例区分、路径规范化规则改变、或旧 C# 持久过滤器迁移方案确定时，应重新评估键种子与迁移策略。

## 修订缘由

P5/P6 新增入站 IP 临时封禁沿用本决策，`inbound_ip_filter_key` 将地址与层 GUID 一起纳入确定性键，过滤器写入仍使用事务且 `persistent=false`。 P7–P9 复核：目标 IP 过滤器沿用确定性键（含远端 IP）与事务写入；首次请求动态会话复用子层但独立 key，当前结论仍有效。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[features/WFP过滤封装/WFP过滤封装.md](../WFP过滤封装.md)
- 核心文件：`crates/wfp/src/guid.rs:build_filter_key`、`crates/wfp/src/engine/filters.rs:WfpEngine::add_program_filter_scoped`、`crates/wfp/src/engine/filters.rs:WfpEngine::add_ip_block`、`crates/wfp/src/engine.rs:WfpEngine::replace_filters`、`crates/wfp/src/strict.rs:StrictSession`
