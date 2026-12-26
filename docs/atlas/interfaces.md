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

### ThreatFox 导出

- 用途：手动获取 ThreatFox IOC `full.csv` 作为 IDS 本地情报源；程序不自动下载。
- 文档地址：https://threatfox.abuse.ch/export/#csv
- 认证与密钥管理：2026-10-21 起 abuse.ch 文件导出需要免费 Auth-Key，在 https://auth.abuse.ch/ 获取；程序不保存密钥，仅由用户在浏览器导出后经文件选择器导入。
- 超时 / 重试 / 限流：不适用，浏览器手动下载；导入时服务校验 CSV 与最低置信度，失败保留旧库。
- 已知怪癖：旧导出 URL `https://threatfox.abuse.ch/export/csv/full/` 已返回 410；CSV 需含 ThreatFox 表头且满足当前最低置信度，否则解析失败或无可用条目。
- 降级方案：缺失时状态返回 `iocExpectedPath`/`iocFileExists=false` 与 `iocLoaded=false`，IDS 页展示期望路径、下载链接与 CSV 选择入口。
- 对接的功能：[IDS检测](features/IDS检测/IDS检测.md)

### ET Open Suricata 规则包

- 用途：为网络检测提供 ET Open 分类规则，界面可自动下载解压或手动选择规则包导入。
- 文档地址：https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz（固定版本路径，2026-12-21 核实返回 200、约 5.7MB）
- 认证与密钥管理：无需认证。
- 超时 / 重试 / 限流：UI WinHTTP 连接/发送 5 秒、读取 30 秒超时；单文件上限 64MB；失败提示且保留已安装规则，不自动重试。
- 已知怪癖：压缩包内为 `rules/emerging-<分类>.rules` 等文件，需映射为 `rules/standard/<category>.rules`；`emerging-misc.rules` 映射 `other`；固定 `suricata-7.0.3` 路径需随 Suricata 规则版本升级更新；下载进度依赖 `Content-Length`，响应未提供时界面只显示已下载字节数。
- 降级方案：下载或导入失败保留原规则并展示错误；状态通过 `rulesReady`/`missingRuleFiles`/`rulesDir` 暴露缺失项。
- 对接的功能：[网络检测](features/网络检测/网络检测.md)

### Suricata

- 用途：网络被动检测外部引擎，由服务以独立子进程运行并读取 `eve.json`，不嵌入当前软件。
- 文档地址：https://www.openinfosecfoundation.org/download/windows/
- 认证与密钥管理：无；用户自行下载安装，界面只提供下载页面与「重新检测并启动」，不提供 Suricata 文件选择器。
- 超时 / 重试 / 限流：不自动下载，不自动重试；准备与子进程读写受服务生命周期管理，eve 轮询间隔 1 秒。
- 已知怪癖：可执行文件按已保存 `suricataPath`、`WAG_SURICATA_EXE`、`%ProgramData%\WinAppGuard\network-detection\suricata\suricata.exe`、`C:\Program Files\Suricata\suricata.exe` 顺序查找；缺失时保持停止且不写 `last_error`，由 `suricataPath`/`suricataCandidates` 诊断。
- 降级方案：缺少引擎或规则时保持未启动，界面展示原因、路径、下载链接与重试按钮。
- 对接的功能：[网络检测](features/网络检测/网络检测.md)

### GitHub Releases API

- 用途：软件更新模块检查最新发布版本并获取 Windows 安装包下载地址。
- 文档地址：https://docs.github.com/en/rest/releases/releases#get-the-latest-release
- 端点：`GET https://api.github.com/repos/lsnu73/WinAppGuard-Rust/releases/latest`；安装包地址取响应 `assets[].browser_download_url`，GitHub 可能 302 重定向到对象存储。
- 认证与密钥管理：免认证，不发令牌；请求固定携带 `User-Agent: WinAppGuard` 与 `Accept: application/vnd.github+json`。
- 超时 / 重试 / 限流：检查更新 WinHTTP 连接/发送 8 秒、接收 15 秒，响应上限 1MB；下载安装包连接/发送 8 秒、接收 20 秒，上限 512MB；失败不自动重试，由用户手动重试；未处理 GitHub 未认证 API 的 IP 限流与 `403`/`429` 提示。
- 已知怪癖：API 要求非空 `User-Agent`；仓库尚未发布 Release 时返回 404；资产重定向需允许 HTTPS 重定向但禁止 HTTPS 降级；`releases/latest` 不返回草稿或预发布；安装包按 `.exe`（优先名称含 `setup`/`install`）、`.msi`、`.zip` 顺序选择；进度依赖 `Content-Length`，缺失时只显示已下载字节数。
- 降级方案：HTTP 非 200、超时、连接失败、响应无法解析、找不到安装包与下载中断均转为 `UpdateError` 文案，通过右下角通知提示并在重新切入设置页时重报，不修改已安装程序。
- 对接的功能：[软件更新](features/软件更新/软件更新.md)
- 核实状态：2026-12-26 按实现核对；更新地址已指向 `lsnu73/WinAppGuard-Rust`。
