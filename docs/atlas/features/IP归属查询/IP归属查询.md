# IP 归属查询（Team Cymru WHOIS）

- 最后校验：2026-12-17（@ `master`）
- 状态：已上线（界面独立功能，默认关闭，显式开启）

## 1. 业务需求

- 使用角色：本机桌面用户。
- 使用场景：在设置页显式开启 IP 归属查询并确认隐私提示后，悬停连接页远端 IP、IDS 告警远端或网络检测告警远端时查看 AS 号、AS 名称、国家/地区、BGP 网段、注册局与分配日期。
- 解决的问题：补齐原 C# 6.0 的 Team Cymru WHOIS 归属提示，同时避免默认联网与泄露内网拓扑。
- 成功标准：默认关闭时零网络流量；只有公网 IP 且仅在用户确认开启后发送到 `whois.cymru.com:43`；私有/回环/链路本地/组播/保留地址本地判定 `LocalOnly` 绝不发送；后台查询不阻塞 UI；失败只显示 Failed 不影响主功能。

## 2. 入口与调用链

- 纯逻辑与后台服务：`crates/ui/src/ip_ownership.rs:is_queryable` 过滤非公网地址（含 IPv4-mapped IPv6 折叠）；`build_request` 生成 `begin/verbose/IP.../end`；`parse_response` 按 7 列解析并处理 NA/表头/注释；`IpOwnershipService` 维护 2000 条容量、24 小时 TTL/失败 120 秒重试缓存与后台 worker，每次最多 50 个 IP、连接 3 秒/读取 10 秒超时；不缓存或发送进程名/路径/PID/端口等其他信息。
- 设置：`UiSettings` 新增 `ip_ownership_enabled`/`ip_ownership_notice_shown`（serde 默认 false，兼容旧设置文件）；`crates/ui/src/app/pages/settings.rs:settings_page` 复选框首次开启先显示隐私提示，确认后才保存开启；关闭时 `ownership_tooltip` 直接返回 None，不调用查询。
- 提示展示：`ownership_tooltip` 生成以 `IP 归属（来源：whois.cymru.com）` 开头的多行文本；连接页远端列、IDS 告警远端列、网络检测告警远端列在开启时挂 hover 提示；后台结果写入缓存后随 egui 200ms 重绘自动更新。

## 3. 涉及文件

| 文件 | 角色 | 关键符号 | 依赖与备注 |
|---|---|---|---|
| `crates/ui/src/ip_ownership.rs` | 查询逻辑/缓存/后台线程 | `is_queryable`、`build_request`、`parse_response`、`IpOwnershipService`、`OwnershipInfo` | 唯一主动外连 UI 模块；固定主机/端口 |
| `crates/ui/src/main.rs` | 模块声明 | `mod ip_ownership` | — |
| `crates/ui/src/app.rs` | 设置字段 | `UiSettings` | 默认关闭；确认后保存 |
| `crates/ui/src/app/pages/settings.rs` | 设置页入口 | `settings_page` | 默认关闭；确认后保存 |
| `crates/ui/src/app/format.rs` | 远端 IP 归属 tooltip | `ownership_tooltip` | 连接/IDS/网络检测表共用 |
| `crates/ui/src/refresh.rs` | 刷新任务 | `RefreshTask::Profiles`、`RefreshTask::DnsMonitor` | 相关页面刷新节流 |
| `crates/contracts/src/process.rs` | 画像 DTO（共用健康页联动） | `ProcessProfileDto` 等 | 不属于查询请求，但联网权限页可展示画像数据 |

## 4. 数据流 / 关键流程

1. 设置页默认关闭；开启时先出现隐私提示，确认后写入 `settings.json`。
2. 悬停公网 IP → `lookup_or_enqueue` 先查缓存；未命中则入 pending 队列并返回 None（UI 显示“查询中…”）。
3. 后台 worker 收到 key 后批量（<=50）连接 `whois.cymru.com:43`，发送公网 IP 列表，解析响应写入缓存；移除 pending。
4. 连接失败/超时返回 `Failed(detail)`；服务返回 NA 的行保留 `NotCovered`；本地地址直接 `LocalOnly` 且不入队、不发送。
5. UI 下一帧读取缓存更新 tooltip；关闭功能后不再发起任何请求。

## 5. 对外接口

- 无服务端命令/状态文件；仅 `%LOCALAPPDATA%\WinAppGuard\settings.json` 中两个布尔字段（schema 1，旧文件 serde 默认 false）。
- 网络：仅 TCP 连接 `whois.cymru.com:43`，请求体仅公网 IP 字符串。
- 单测：隐私地址分类（IPv4/IPv6/mapped）、请求格式与批量上限 50、响应解析（表头/NA/未知 IP 过滤由 query_chunk 做）、tooltip 抬头、本地地址不入队、缓存上限与 IPv6 规范化、设置旧文件默认 false/往返。

## 6. 配置与依赖

- 仅标准库 TCP/ToSocketAddrs，无第三方 HTTP/WHOIS 库；不新增文件或服务端口。
- 超时与缓存常量在 `ip_ownership.rs`；失败自动缓存 120 秒以避免频繁重试。

## 7. 已知限制与注意事项

- 唯一外连主机固定为 `whois.cymru.com:43`；按主机名建立连接前会进行一次本地 DNS 解析。
- 仅提示悬停可见的远端 IP（连接/IDS/网络检测告警表）；不批量预取整页地址，也不发送私网地址。
- 归属数据来自第三方，仅作附加信息；服务不可达/响应异常只显示 Failed。
- 后台线程随 UI 进程存活；关闭功能只停止新请求，不清除已缓存结果（不产生网络流量）。

- 本功能的隐性依赖与跨模块牵连见 [map.md](map.md)。

## 8. 业务规则

- [INV-029](../../invariants.md) —— IP 归属默认关闭、必须显式确认开启；只发公网 IP、固定主机端口、绝不发送私网/回环/链路本地/组播地址。
- [INV-008](../../invariants.md) —— 设置开启属于本地 UI 偏好，不改变控制面写权限边界。

## 9. 设计理由

- [IP归属默认关闭且仅发送公网IP](decisions/IP归属默认关闭且仅发送公网IP.md) —— 用户选择默认关闭显式开启，避免默认外连与内网拓扑泄露。

## 10. 已知坑点

- [IP归属必须默认关闭且过滤内网地址](pitfalls/IP归属必须默认关闭且过滤内网地址.md) —— 任何新增展示入口不得绕过 `is_queryable` 或默认开启。
