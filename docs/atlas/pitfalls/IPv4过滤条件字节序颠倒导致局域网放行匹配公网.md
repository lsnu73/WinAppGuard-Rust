# IPv4过滤条件字节序颠倒导致局域网放行匹配公网

- 影响范围：`crates/wfp/src/engine.rs` 构造的 IPv4 `FWPM_CONDITION_IP_REMOTE_ADDRESS` 条件，包括首次请求局域网放行范围、目标 IP 放行/阻止与出站/入站 IP 封禁。
- 复现条件：在 Windows 小端平台写入 IPv4 单地址或地址范围过滤器时使用 `u32::from_ne_bytes` 编码 IP 字节，而不是按网络序数值编码。

## 表象

开启“允许局域网流量”且防火墙启用时，未获联网权限的 STranslate.exe 仍可连接公网 `47.102.128.206:443`；关闭该开关后 STranslate.exe 立即被拦截。针对单个 IPv4 的阻止或放行规则也可能命中错误地址。

## 根因

WFP 的 IPv4 地址条件使用 `FWP_UINT32`，期望按网络序数值比较，例如 `10.0.0.0` 应为 `0x0A000000`、`192.168.0.0` 应为 `0xC0A80000`。`u32::from_ne_bytes` 在 Windows 小端平台把 `10.0.0.0` 编成 `0x0000000A`、把 `10.255.255.255` 编成 `0xFFFFFF0A`，使 `10.0.0.0 - 10.255.255.255` 的放行范围变成 `0x0000000A - 0xFFFFFF0A`，几乎覆盖全部 IPv4 地址，公网远端地址因此命中 `FirstRequestLanAllow` 的 Permit 过滤器并绕过 block-all。

## 已采用的修复

`crates/wfp/src/engine/specs.rs:ipv4_wfp_value` 统一使用 `u32::from_be_bytes(addr.octets())` 计算 IPv4 条件值，单地址与 `ip_range` 两处均改用该函数。同时 `crates/wfp/src/first_request.rs:lan_ipv4_ranges` 与 `lan_ipv6_ranges` 移除回环范围，回环流量不再随 `allow_lan` 放行。

## 复发防护

`crates/wfp/src/engine/tests.rs:ipv4_filter_values_use_network_order_numbers` 断言 `192.168.0.0` 编码为 `0xC0A80000`、`10/8` 范围不包含 `47.102.128.206`。新增或修改 IPv4 的 `FWP_UINT32` 条件时必须走 `ipv4_wfp_value`，不得使用 `from_ne_bytes`。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/WFP过滤封装/WFP过滤封装.md](../features/WFP过滤封装/WFP过滤封装.md)
- 触发位置：`crates/wfp/src/engine/specs.rs:ipv4_wfp_value`
