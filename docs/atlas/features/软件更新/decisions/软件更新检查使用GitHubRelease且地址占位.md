# 软件更新检查使用 GitHub Release 且地址占位

- 状态：已采纳（占位地址已在仓库确定后替换）
- 关联约束：空
- 关联坑点：空

## 背景

项目后续发布在 GitHub 上，需要让桌面端检查新版本并下载安装包。当前仓库地址尚未最终确定，同时界面应保持低权限、低常驻，不应为了更新引入后台常驻进程或自建更新服务器。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：界面手动触发 WinHTTP 请求 GitHub Releases API `releases/latest`，解析 `tag_name`/`assets` 并选择 Windows 安装包下载；API 地址以 `OWNER/REPO` 占位常量保留 | 无需自建服务与额外依赖；发布流程直接复用 GitHub Release 资产；地址集中在一处便于发布后替换 | GitHub 未发布前检查必然失败；依赖 GitHub API 限流与资产命名约定；无法校验签名或增量下载 |
| B：自建更新清单服务器或静态 JSON | 可自定义签名、灰度与增量字段 | 需要额外部署与域名，当前阶段成本过高 |
| C：界面抓取 GitHub Releases HTML 页面解析链接 | 不依赖 API 配额 | 页面结构易变，解析脆弱；无法区分资产大小与类型 |

## 结论与理由

选择 A：发布工作流已经把 `WinAppGuard-Setup-<version>.exe` 上传到 GitHub Release，直接读取 `releases/latest` 与 `assets[].browser_download_url` 可保持单一发布来源。检查与下载由用户点击触发并在后台线程执行，不增加常驻线程；WinHTTP 限制超时、大小并检测中断，失败通过面板与通知提示。当时以占位地址避免提前写死错误仓库；仓库确定为 `lsnu73/WinAppGuard-Rust` 后，`crates/ui/src/update.rs:UPDATE_RELEASE_API_URL` 已替换为 `https://api.github.com/repos/lsnu73/WinAppGuard-Rust/releases/latest`，其余方案取舍不变。

当需要安装包签名校验、增量更新或静默自动升级、或仓库地址迁移时，应重新评估更新源与地址配置方式。当前更新下载完成后自动启动交互式安装包并退出旧界面，不属于静默升级。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../软件更新.md](../软件更新.md)
- 核心文件：`crates/ui/src/update.rs:UPDATE_RELEASE_API_URL`、`crates/ui/src/update.rs:fetch_latest_release`、`crates/ui/src/update.rs:parse_release_json`、`crates/ui/src/download.rs:download_https_to_file`
