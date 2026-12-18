# 隐性依赖与模块拓扑

## 模块

### configguard  `crates/configguard/`

- 职责：只读采集 hosts/代理/PAC/WinHTTP/策略/DNS 配置，归一化 hosts，维护基线与观察值并产生变化事件。
- 对外暴露：`collect_snapshot`、`normalize_hosts`、`ConfigAnalyzer`、`ConfigState`、`ConfigEntry`、`ConfigChange`、`ConfigItem`。
- 关键依赖：`svc` → `configguard`；只依赖 `serde` 与只读注册表 Win32 API，不依赖该 workspace 其他 crate。
- 隐性牵连：修改 `ConfigEntry`/`ConfigState` 序列化字段会影响 config/state.json schema 1；修改 `KIND_*` 名称或 scope 规则会使既有基线与当前项 key 不匹配；修改冷却时间会影响事件频率。
- 相关约束：[INV-012](../../invariants.md)
- 代码索引：见 [本机配置完整性.md](本机配置完整性.md)
- 易错点：空 —— 暂无专属坑点
- 决策依据：见 [decisions/本机配置完整性只告警不回滚.md](../../decisions/本机配置完整性只告警不回滚.md)
