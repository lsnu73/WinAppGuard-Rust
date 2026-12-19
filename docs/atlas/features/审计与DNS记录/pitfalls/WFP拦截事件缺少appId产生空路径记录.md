# WFP拦截事件缺少appId产生空路径记录

- 影响范围：审计/记录页的 `blocked` 记录进程列与拦截噪声数量。
- 复现条件：WFP `CLASSIFY_DROP` 事件头中的 `appId` 为空（常见于 ICMPv6/邻居发现等系统或内核流量）。

## 表象

记录页出现 `kind="blocked"`、进程为“-”、远端端口为 `0` 或高位的记录，短时间内重复出现；连接列表无法对应到具体进程。

## 根因

`crates/wfp/src/block_events.rs:parse_net_event` 在 `header.appId.size == 0` 时把 `BlockEvent.process_path` 置为空字符串；`AuditInner::record_block_event` 原先无条件保存该空路径，界面 `display_file_name("")` 返回 `None` 后只显示“-”。这类事件本身没有进程路径，尤其空路径的 ICMPv6 端口 0 邻居发现流量属于系统噪声。

## 已采用的修复

- `crates/svc/src/records/audit.rs:is_noise_block_event` 丢弃“空进程路径 + 协议 58 + 远端端口 0”的 ICMPv6 噪声拦截，不再写入新审计记录；其他空路径拦截仍保留。
- `crates/ui/src/app/format.rs:audit_process_placeholder` 在记录页把空路径的 `blocked` 记录显示为“系统/内核流量”并悬浮说明，空路径的 `connect` 记录显示“（系统/受保护进程）”，不再显示裸“-”。
- 历史已写入的 ICMPv6 空路径记录不做迁移删除，在清空记录后消失。

## 复发防护

`crates/svc/src/records/tests.rs` 的 `empty_path_block_events_skip_icmpv6_noise_but_keep_system_udp` 覆盖 ICMPv6 噪声被丢弃而空路径 UDP 拦截仍保留，`crates/ui/src/app/tests.rs` 的 `local_time_and_audit_labels_format_safely` 覆盖空路径占位文案；修改拦截事件解析或审计写入时不得把空 `appId` 直接渲染为无信息占位或重新放回 ICMPv6 噪声。

## 修订缘由

空

## 相关功能代码

- 功能文档：[../审计与DNS记录.md](../审计与DNS记录.md)
- 核心文件：`crates/wfp/src/block_events.rs:parse_net_event`、`crates/svc/src/records/audit.rs:AuditInner::record_block_event`、`crates/ui/src/app/format.rs:audit_process_placeholder`
