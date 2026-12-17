# IP 归属默认关闭且仅发送公网 IP

- 日期：2026-12-17
- 状态：已采纳

## 背景

原 C# 6.0 提供 Team Cymru WHOIS（`whois.cymru.com:43`）IP 归属 tooltip。用户选择“默认关闭、用户显式开启”，并明确隐私要求：开启会把公网 IP 发送到第三方，私有/回环/链路本地地址绝不发送。

## 决策

- 归属查询仅存在于 UI 进程（`crates/ui/src/ip_ownership.rs`），不进入服务端/协议命令；`UiSettings` 默认 `ip_ownership_enabled=false`，首次开启必须在设置页确认隐私提示。
- 只连接固定主机端口 `whois.cymru.com:43`，请求体只包含公网 IP 字符串（每批最多 50 个），不发送进程名/路径/PID/端口。
- `is_queryable` 先过滤回环、未指定、广播、多播、保留段、10/8、172.16/12、192.168/16、169.254/16、100.64/10、0/8、224/4、fe80::/9、fc00::/7、ff00::/8 与 IPv4-mapped IPv6；本机地址本地返回 `LocalOnly`，不入队、不出网。
- 后台 worker + 有界缓存（2000 条、24h TTL、失败 120s 重试）避免阻塞 UI；关闭功能时 `ownership_tooltip` 不调用查询。

## 影响

- 默认零额外网络流量；失败只显示 Failed，不影响主功能。
- 新增联网或展示入口必须复用 `is_queryable`/`ownership_tooltip`，不得绕过隐私过滤。
- 未来若增加其他外部情报源需单独评审并更新 system-resources 的网络边界说明。
