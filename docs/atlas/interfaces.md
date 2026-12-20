# 对外接口契约与第三方对接

> 只记契约：URL / 方法 / 鉴权 / 关键字段 / 限流 / 错误码；不写密钥。功能文档只写「调用了哪个服务」并链此。

## 对外 API

空 —— 本程序不对外提供 HTTP API，控制面使用本地命名管道。

## 消息队列

空 —— 本程序不使用消息队列。

## 第三方服务对接

### ipwho.is

- 用途：查询公网 IP 的实际接入地理位置、城市、运营商、ASN 与经纬度，修正 WHOIS 注册国家与实际位置不一致。
- 文档地址：https://ipwhois.io/docs
- 认证与密钥管理：免 Key，无凭据。
- 超时 / 重试 / 限流：WinHTTP 解析与连接 3 秒、发送 5 秒、接收 10 秒超时；失败结果缓存 120 秒后重试；后台单线程顺序请求，仅在悬停或点击详情时按需查询，不批量预取。
- 已知怪癖：成功响应含 `success=true` 与数值经纬度；失败返回 `success=false` 与 `message`；`connection` 或个别字段可能为 null；IPv6 地址直接拼入路径；`isp` 缺失时可退回 `org`。
- 降级方案：解析失败、缺经纬度或越界、HTTP 非 200、超时与响应过大均返回 `Failed(detail)`；tooltip 继续展示 Team Cymru 归属，地图显示失败占位。
- 对接的功能：[IP归属查询](features/IP归属查询/IP归属查询.md)

### Team Cymru WHOIS

- 用途：批量查询公网 IP 的 ASN、AS 名称、BGP 前缀、注册国家与注册局、分配日期。
- 文档地址：https://www.team-cymru.com/ip-asn-mapping
- 认证与密钥管理：无需认证。
- 超时 / 重试 / 限流：TCP 连接 `whois.cymru.com:43`，连接 3 秒、读取 10 秒超时；每批最多 50 个公网 IP；失败结果缓存 120 秒后重试。
- 已知怪癖：响应为 `AS | IP | BGP Prefix | CC | Registry | Allocated | AS Name` 7 列；`NA` 表示未覆盖；`CC` 是注册国家，不能代表实际接入地；需发送 `begin/verbose/IP.../end`。
- 降级方案：连接失败或超时返回 `Failed(detail)`，`NA` 行返回 `NotCovered`，不阻塞 UI。
- 对接的功能：[IP归属查询](features/IP归属查询/IP归属查询.md)
