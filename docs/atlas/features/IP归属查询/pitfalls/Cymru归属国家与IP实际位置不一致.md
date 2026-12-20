# Cymru归属国家与IP实际位置不一致

- 影响范围：远端 IP tooltip 与详情弹窗的「地理位置」展示；WHOIS 返回的注册国家可能让用户误判 IP 实际所在地。
- 复现条件：查询注册局登记国家与 IP 实际接入地不同的地址，例如 `4.145.79.81` 在 Team Cymru 中登记为 US，实际接入新加坡。

## 表象

悬停或打开详情时显示国家/地区为 US，而浏览器或 ipwho.is 查询显示新加坡；或同时显示 Cymru 的 US 与地理位置的新加坡造成矛盾。

## 根因

`whois.cymru.com` 的 `CC` 字段表示该网段在注册局登记的国家，不是 IP 实际接入地；仅按 WHOIS 归属展示位置时会把注册地当作地理所在地。

## 已采用的修复

- 新增 `crates/ui/src/ip_geo.rs:parse_geo_response` 与 `IpGeoService` 查询 ipwho.is 的实际地理位置、城市、经纬度、运营商与 ASN。
- `crates/ui/src/ip_geo.rs:combined_ip_tooltip` 在地理位置为 Known 时优先展示 ipwho.is 位置，并跳过 Cymru 的注册国家字段；Cymru 仅补充 AS 名称、网段、注册局与分配日期。
- `detail_rows` 的地理位置、ASN、运营商与经纬度来自 ipwho.is，Cymru 只补充广播 IP 前缀推导。

## 复发防护

- 单测 `combined_tooltip_prefers_geo_location_over_cymru_registration_country` 断言地理位置已知时不显示注册国家；`detail_rows_match_reference_card_fields` 校验卡片六项来源；`parses_successful_geo_response_for_singapore` 用新加坡真实响应覆盖解析。
- [INV-029](../../../invariants.md) 固定外部主机与只发送公网 IP 的约束，新增来源需同步更新接口文档与隐私提示。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 触发位置：`crates/ui/src/ip_geo.rs:combined_ip_tooltip`、`crates/ui/src/ip_geo.rs:parse_geo_response`、`crates/ui/src/ip_geo.rs:detail_rows`
