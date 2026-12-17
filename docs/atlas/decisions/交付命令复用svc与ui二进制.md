# 交付命令复用svc与ui二进制

- 状态：已采纳
- 关联约束：INV-018
- 关联坑点：空

## 背景

原 C# 版本把安装/修复/卸载/密钥生命周期放在独立 `WinAppGuardSetup.exe`，把查询/规则/诊断命令放在 `WinAppGuard.exe`。Rust 重写目前只交付 `svc.exe` 与 `ui.exe` 两个核心二进制，没有独立安装器工程与 MSI 打包，但仍需覆盖 P9 的安装修复、受保护模式密钥生命周期、旧数据迁移、完整 CLI 与诊断包。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：服务管理/受保护生命周期/迁移复用 `svc.exe` 子命令（`--install-service [--protected-mode]`、`--repair`、`--rotate-key`、`--reset-owner`、`--uninstall-service [--keep-data]`、`--migrate`、`--recover`）；用户查询/网络操作/doctor/诊断包/CSV 导出复用 `ui.exe` CLI | 不新增二进制与打包依赖；权限边界清晰（svc 管理命令需管理员，ui CLI 走控制面管道与提权助手）；测试可直接覆盖 | 命令行入口分散在两个 exe；无桌面快捷方式/应用列表注册/Npcap 安装引导等独立安装器体验 |

## 结论与理由

选择 A：当前交付以功能闭环与安全边界为先，`svc` 负责本机服务与密钥生命周期（仅管理员），`ui` 负责面向用户的只读/规则/检测/诊断命令并输出 JSON/CSV/表格。卸载清理 WFP 持久对象、`protected-mode` 密钥（即使 `--keep-data` 也删除）与数据目录（非 keep-data），守卫失败关闭；迁移仅搬运/校验旧数据不覆盖冲突。诊断包只收集状态、doctor、环境与服务日志，不包含私钥或受保护配置。

当需要正式发布安装包、开始菜单/卸载器、PATH/应用列表注册或按用户会话部署时，应重新评估是否新增独立安装器二进制或打包器。

## 修订缘由

空 —— 未修订。 本轮旧版修复复核：已同步严格模式范围放行/篡改巡检、局域网运行时 TTL/上限、高 PPS 采样标注、审计 SQLite 迁移、ThreatFox IOC 运维/dataset、受保护安装回滚与服务 DACL、状态文件路径锁/唯一临时文件及对应 DTO/测试，当前描述仍有效。

## 相关功能代码

- 功能文档：[../features/受保护模式与交付/README.md](../features/受保护模式与交付/README.md)、[../features/界面外壳与连接扫描/README.md](../features/界面外壳与连接扫描/README.md)
- 核心文件：`crates/svc/src/main.rs:main`、`crates/svc/src/scm.rs:uninstall_service`、`crates/svc/src/migration.rs:run_legacy_migration`、`crates/ui/src/cli.rs:parse_args`、`crates/ui/src/cli.rs:run`
