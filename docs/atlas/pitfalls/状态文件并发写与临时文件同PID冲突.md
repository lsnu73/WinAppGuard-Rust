# 状态文件并发写与临时文件同PID冲突

- 影响范围：`crates/corelib/src/state_file.rs` 所有 JSON 状态文件；`crates/processmon/src/profile.rs` 程序画像保存。
- 复现条件：同一进程内多个线程同时调用同一状态文件的 `save`（例如多模块并发更新），或两个线程分别写同一路径导致 `.tmp-<pid>` 同名。

## 表象

临时文件名同为 `state.json.tmp-<pid>`：一个线程刚写入半截内容尚未 rename，另一个线程截断重写或先 rename，导致 rename 失败、临时文件残留，甚至状态文件短暂写入对方内容/更新丢失；只靠原子 rename 不能消除同进程临时文件冲突。

## 根因

旧实现只把 PID 放入临时文件名，没有按路径互斥，也没有全局唯一序号；同进程多线程共享 PID。且 load 与 save 各自无锁，读改写窗口可能覆盖。

## 已采用的修复

`crates/corelib/src/state_file.rs` 增加全局路径锁表（`std::path::absolute` + 小写字符串键 → `Arc<Mutex<()>>`），`load`/`save` 获取同一路径锁贯穿整个读取/写入/备份/rename 流程；临时文件名改为 `.tmp-<pid>-<AtomicU64 序号>`，失败清理临时文件。`crates/processmon/src/profile.rs` 保存也改为带原子序号的唯一临时名。

## 复发防护

`crates/corelib/src/state_file.rs` 新增多线程测试：8 线程各 50 次并发保存同一文件后文件始终合法且无 `.tmp-*` 残留；并发 load+save 不撕裂；不同路径独立；Windows 大小写路径共享同一锁。`crates/processmon/src/profile.rs` 新增 4 线程并发保存测试。遵循 [INV-026](../invariants.md)。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../features/状态与日志存储/README.md](../features/状态与日志存储/README.md)
- 触发位置：`crates/corelib/src/state_file.rs:JsonStateFile::save`、`crates/processmon/src/profile.rs:ProgramProfileStore::save`
