# IP 归属必须默认关闭且过滤内网地址

- 状态：已记录

IP 归属查询是 UI 进程唯一主动外连模块（`crates/ui/src/ip_ownership.rs`），边界要求：

- `UiSettings.ip_ownership_enabled` 默认 false；首次开启必须在设置页确认隐私提示并持久化 `ip_ownership_notice_shown`。不要在其他页面或后台自动开启。
- 只允许连接固定 `whois.cymru.com:43`，只发送公网 IP 字符串；不得顺带发送进程名、路径、PID、端口或其他主机信息。
- 新增任何 IP 展示入口/批量预取前必须复用 `is_queryable`（含 IPv4-mapped IPv6 归一化）；私有、回环、链路本地、CGNAT、组播、保留地址必须本地返回 `LocalOnly` 且不入队。测试 `private_and_local_addresses_are_never_queryable` 是最小回归基线。
- 查询必须后台执行（连接超时 3s/读取 10s，缓存 2000 条）；不要改为 UI 线程同步查询或默认启用。
- 修改 `UiSettings` 字段时保持 `RawSettings` serde 默认 false，避免旧 settings.json 加载失败或误开启。
