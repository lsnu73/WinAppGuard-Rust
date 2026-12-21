# 测试数据清理后IDS采集未恢复

- 影响范围：IDS 页统计面板的采集状态与流/DNS 观察；`enabled=true` 但维护线程已停止时不会产生告警。
- 复现条件：IDS 模块处于运行态时执行设置页「测试数据清理」，随后在 IDS 页保持或重新勾选启用 IDS，期间不重启服务。

## 表象

IDS 页「状态」显示已启用，但「采集」一直显示「未采集」，流数量与事件数不再增长；服务日志只有 `write.ids.configure` 操作记录，没有 `WAG-IDS-010` 等后续维护活动。

## 根因

`write.cleanup.test-data` 处理流程调用 `IdsService::stop()` 停止维护线程并把 `started` 置为 false；清理后原来的 `IdsService::configure` 只更新 `settings.enabled` 与持久化状态，未在 `enabled && !started` 时重新调用 `IdsService::start()`。`IdsStatusDto.collecting` 由 `enabled && started` 计算，因此显示未采集。

## 已采用的修复

- `crates/svc/src/ids_service.rs:IdsService::configure` 在规范化设置后检测 `enabled && !started`，自动调用 `start()` 恢复维护线程，并避免重复加载 IOC。
- `crates/svc/src/router/handlers_detect.rs:register_cleanup_handlers` 在停止 IDS 前记录其运行状态，清理文件完成后若原本在运行则重新 `start()`，启动失败写入 notes。
- 维护线程启动时仍通过 `load_ioc` 加载可用 IOC；清理删除 `full.csv` 后状态会正确转为「未加载」并显示导入入口。

## 复发防护

- 单测 `crates/svc/src/ids_service/tests.rs:configure_restarts_collection_after_service_was_stopped` 断言停止后再次配置启用会恢复 `collecting=true`。
- 修改 `IdsService::configure`、`IdsModule` 生命周期或清理编排时必须保留“清理后恢复 IDS 运行态”或“启用时自愈启动”两条路径之一；检查 `collecting` 仍由 `enabled && started` 计算。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IDS检测.md](../IDS检测.md)、[../../测试数据清理/测试数据清理.md](../../测试数据清理/测试数据清理.md)
- 触发位置：`crates/svc/src/ids_service.rs:IdsService::configure`、`crates/svc/src/ids_service.rs:IdsService::start`、`crates/svc/src/router/handlers_detect.rs:register_cleanup_handlers`
