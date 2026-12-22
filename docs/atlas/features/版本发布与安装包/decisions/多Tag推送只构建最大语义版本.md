# 多 Tag 推送只构建最大语义版本

- 状态：已采纳
- 关联约束：空
- 关联坑点：空

## 背景

GitHub Actions 对同一次推送的多个 tag 会分别触发工作流运行。若每个 tag 都构建并发布，可能产生重复产物、旧版本后完成导致 Release 回退，或并行任务争用发布权限。需要保证一次多 tag 推送只由最大版本产出安装包。

## 候选方案

| 方案 | 优点 | 缺点 |
|---|---|---|
| A（最终采用）：`select-tag` 作业拉取全部 tag，由 `scripts/select_latest_tag.py` 比较语义版本，仅最大 tag 的 `is_latest=true` 进入构建；工作流使用唯一 concurrency 组串行排队 | 每个触发运行都有明确结论；旧 tag 或被后续更大 tag 覆盖时直接跳过；构建前还校验源码版本与 tag 一致 | 每个触发运行都要排队执行一次轻量选择作业；tag 列表需完整拉取 |
| B：每个 tag 都构建发布 | 逻辑简单 | 重复构建消耗 runner；旧版本可能覆盖新版本或产生多余 Release；并行写 Release 易冲突 |
| C：仅在推送分支时构建或在 workflow 中按时间取消旧任务 | 减少触发 | 无法保证多 tag 推送最终产物是最大版本；取消可能留下半成品 |

## 结论与理由

选择 A：GitHub 的 tag 触发粒度是单个 ref，工作流内无法直接看到同批推送的其他 tag，但 `fetch-depth: 0` 后本地 tag 列表完整，比较全部 tag 即可判定当前触发 tag 是否为最大语义版本。选择逻辑保持为可单测的 Python 纯函数，并与 easyTodo 发布流程保持一致；`concurrency` 使用 `cancel-in-progress: false` 与 `queue: max` 保证最大版本作业不会被错误取消。

当需要支持重发旧版本安装包、允许手动指定构建任意 tag，或改为单次推送事件触发 Workflow 时，应重新评估该选择逻辑。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../版本发布与安装包.md](../版本发布与安装包.md)
- 核心文件：`scripts/select_latest_tag.py:select_latest_tag`、`.github/workflows/windows-release.yml:select-tag`、`.github/workflows/windows-release.yml:build`
