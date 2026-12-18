# WFP事件进程路径为NT设备路径需先转盘符

- 影响范围：`crates/wfp/src/block_events.rs` 事件解析的所有消费方，包括首次联网申请弹窗、规则决策与审计拦截记录。
- 复现条件：未放行程序首次出站命中 block-all，WFP `CLASSIFY_DROP` 事件的 `appId` 返回 `\Device\HarddiskVolumeN\...` 形式的 NT 设备路径，且调用方直接对该路径执行 `std::path::absolute`。

## 表象

联网申请弹窗的完整路径显示为 `C:\device\harddiskvolume3\program files\...`，PID 显示为 `0`；点击“允许联网”时规则校验提示找不到该程序文件。审计记录中的拦截进程路径同样带有 `C:\device\...` 前缀。

## 根因

`FWPM_NET_EVENT5.header.appId` 携带的是 NT 设备路径，例如 `\device\harddiskvolume3\program files\keylink\resources\bin\keylinkcore.exe`。`std::path::absolute` 在 Windows 上把以单个反斜杠开头的路径当作当前盘符下的根路径解析，于是追加 `C:` 生成不存在的 `C:\device\harddiskvolume3\...`。错误路径与内置白名单、进程表路径和规则路径均无法匹配，PID 查询因此返回 0。

## 已采用的修复

`crates/wfp/src/block_events.rs:parse_net_event` 在解析 `appId` 后调用 `normalize_process_path`。`normalize_process_path` 通过 `device_path_to_dos` 与 `dos_device_mapping` 使用 `GetLogicalDriveStringsW` 和 `QueryDosDeviceW` 建立 `\Device\HarddiskVolumeN` 到盘符的映射，转换 `\Device\...`、`\\?\GLOBALROOT\Device\...` 与 `\??\...` 前缀，并兼容旧版本已写成 `C:\device\...` 的路径。`crates/svc/src/first_request.rs:FirstRequestGuardService::new` 在加载 `first-request-prompts.json` 时规范化 pending 与 history 的 `process_path`，`handle_block_event_inner` 在再次处理事件前也调用 `normalize_process_path`。

## 复发防护

`crates/wfp/src/block_events.rs` 的 `device_paths_map_to_drive_letters` 与 `dos_paths_and_unknown_devices_are_left_unchanged` 单测覆盖设备前缀大小写、多盘符、`GLOBALROOT`、`\??\` 与旧 `C:\device\...` 格式。修改 `parse_net_event` 或事件路径消费逻辑时必须保留 `normalize_process_path`，未知设备保持原样。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/首次联网拦截询问/首次联网拦截询问.md](../features/首次联网拦截询问/首次联网拦截询问.md)
- 触发位置：`crates/wfp/src/block_events.rs:normalize_process_path`
