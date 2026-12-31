# Tag 推送自动构建安装包与生成发行版说明

- 首次记录：2026-12-29 ／ 最近修订：2026-12-29
- 一句话总结：以工作区唯一版本源生成 Git Tag，推送 Tag 后由 GitHub Actions 选出最大语义版本构建安装包，并按 Tag 间提交历史自动生成 Release 发行版说明。
- 适用场景：需要发布 Windows 桌面安装包或其他二进制产物、希望版本号与 Git Tag 保持一致、并且由提交历史自动生成更新说明的项目。
- 阅读前提：了解 Git 基本操作、语义化版本 `x.y.z`、GitHub Actions 的 workflow 与 job 概念；不需要了解原项目任何代码。

> **先读这里（TL;DR）**：手工改版本号、提交、打 Tag 容易漏改，手写更新说明容易漏项，一次推送多个 Tag 时每个 Tag 都会触发独立工作流运行。做法分三段：用版本脚本把版本文件更新、发布提交和 Tag 一次完成；在工作流里先拉全量 Tag 并比较语义版本，只让最大版本进入构建；构建时根据当前 Tag 与上一语义版本 Tag 之间的提交自动生成 Release 正文，再把安装包与说明一起发布到 GitHub Release。

---

## 0. 已验证的外部事实

| 对象 | 已验证的结论 | 来源 | 验证方法 | 最后核实 |
|---|---|---|---|---|
| GitHub Actions 标签推送事件 | 推送多个 Tag 时为每个 Tag 分别触发工作流运行；触发运行的环境变量 `GITHUB_REF_NAME` 等于当前 Tag 名 | GitHub Docs：触发工作流的事件 | 一次推送多个 Tag，观察 Actions 生成多个运行并比较各自 `GITHUB_REF_NAME` | 2026-12-29 |
| actions/checkout 抓取范围 | 默认只拉取触发 ref 的浅克隆；设置 `fetch-depth: 0` 与 `fetch-tags: true` 才能拿到完整提交历史与全部 Tag | actions/checkout 仓库 README | 对比默认配置与全量配置下 `git tag --list` 的输出数量 | 2026-12-29 |
| GitHub Actions 步骤输出 | 步骤向 `GITHUB_OUTPUT` 追加 `key=value` 后，后续步骤通过 `steps.<id>.outputs.<key>` 读取，下游作业通过 `needs.<job>.outputs.<key>` 读取 | GitHub Docs：工作流命令与上下文 | 在选择作业写入 `tag`、`version`、`is_latest`，在构建作业条件中读取并观察是否进入构建 | 2026-12-29 |
| GitHub Actions 并发控制 | 同一 `concurrency.group` 的运行串行排队；`cancel-in-progress: false` 不取消已运行任务；`queue: max` 允许更多运行等待 | GitHub Docs：控制工作流的并发 | 一次推送多个 Tag，观察运行依次排队且均未被取消 | 2026-12-29 |
| softprops/action-gh-release@v2 | 支持 `tag_name`、`name`、`body_path`、`files`、`fail_on_unmatched_files`；对同一 Tag 重复运行会更新已存在的 Release | action-gh-release 仓库 README | 查看 Release 正文与资产上传结果；重跑同一 Tag 工作流观察 Release 被更新 | 2026-12-29 |
| Inno Setup 输出目录 | `OutputDir` 相对路径按脚本所在目录解析；绝对路径可直接指定产物目录 | Inno Setup 文档：Setup 段参数 | 分别传相对路径与绝对路径编译，观察安装包实际落点 | 2026-12-29 |
| Conventional Commits 格式 | 提交标题采用 `<type>[(<scope>)][!]: <description>`，常见类型有 feat、fix、docs、ci、chore 等 | conventionalcommits.org | 对照提交历史与解析结果 | 2026-12-29 |

**来源与复核入口**：

- GitHub Docs：`https://docs.github.com/actions`（复核：查阅 Events that trigger workflows、Workflow commands、Contexts、Control workflow concurrency；重新复核触发：GitHub Actions 大版本变更或 `queue` 行为调整）
- actions/checkout：`https://github.com/actions/checkout`（复核：查看 README 的 fetch-depth 与 fetch-tags 说明；重新复核触发：action 主版本升级）
- action-gh-release：`https://github.com/softprops/action-gh-release`（复核：查看 README 的输入参数与重复运行行为；重新复核触发：action 主版本升级）
- Inno Setup：`https://jrsoftware.org/ishelp/`（复核：查看 Setup 段 OutputDir 说明；重新复核触发：Inno Setup 大版本升级）
- Conventional Commits：`https://www.conventionalcommits.org/`（复核：查看规范正文；重新复核触发：规范版本更新）

---

## 1. 要解决什么，为什么难

- **从一个具体事故说起**：维护者发布新版本时手动把根清单版本从 2.4.0 改成 2.4.1，提交后直接执行 `git tag v2.4.1`，却忘了同步锁文件中的自家包版本。工作流按 Tag 构建出的安装包名为 2.4.1，程序关于页读取到的版本仍是 2.4.0，更新检查判断出错。另一次同时推送 `v2.4.1` 与 `v2.5.0`，两个 Tag 各自触发构建与发布，较慢完成的旧版本把新 Release 的产物覆盖了。更新说明则每次由人工翻提交记录编写，经常漏掉修复项。
- **成功长什么样**：版本号只维护一处，任何位置不一致都能在校验阶段失败；一次命令同时产生版本提交与 Tag；一次推送多个 Tag 只让最大语义版本进入构建与发布；Release 正文由两个 Tag 之间的提交自动生成并按类型分组。
- **硬约束**：只使用 Git 与 GitHub Actions 自带能力；产物命名稳定且可被更新模块识别；同一 Tag 重跑工作流结果幂等；不要求发布者手工比较 Tag 大小。
- **为什么直觉做法不行**：最直接的做法是每个 Tag 都构建并发布，但 GitHub 为每个 Tag 触发独立运行，运行之间没有天然顺序，旧版本完成得晚就会覆盖新版本；如果改为只监听主分支推送，又拿不到“发布某个 Tag”的精确版本语义，用户下载地址与版本说明也失去对应关系。

## 2. 核心概念（2~4 个，逐个讲透）

**概念 A：单一版本源**
- 是什么：整个仓库只在一处保存权威版本号，其余包声明继承该版本，锁文件由脚本同步。
- 解决什么：消除多个清单文件各写一份版本导致的漂移。

**概念 B：最大语义版本选择**
- 是什么：工作流触发后拉取仓库全部 Tag，按语义版本比较选出最大值，只有触发 Tag 等于最大值时才继续构建。
- 解决什么：多 Tag 推送时只产出一次最新版本的安装包与 Release。

**概念 C：提交历史驱动发行说明**
- 是什么：取当前 Tag 与上一语义版本 Tag 之间的非合并提交，跳过发布提交，按提交类型分组生成 Markdown。
- 解决什么：不用手写更新内容，发布说明与代码变更保持一致。

**核心链路（快速认知）**：
`版本脚本 --commit` →（更新唯一版本源、同步锁文件、提交、打 Tag）→ `推送 Tag` →（拉全量 Tag、比较语义版本）→ `仅最新 Tag 的构建作业` →（校验版本、测试、编译、打包）→（提交历史生成发行说明）→ `发布 GitHub Release`

## 3. 规则与决策（先给场景，再给结论）

### 3.1 规则总览

R1 确定版本事实来源，R2 负责一次命令产出发布提交与 Tag，R3 决定哪个 Tag 可以构建，R4 保证多运行串行，R5 在构建前拦截版本不一致，R6 固定安装包输出与命名，R7 与 R8 决定发行说明的内容与质量，R9 负责发布，R10 约束本地推送动作。R2 依赖 R1 的校验；R3 是 R5–R9 的唯一入口；R5 失败时 R6–R9 均不执行。

### 3.2 版本号与 Tag 管理

- **R1 只保留一个权威版本号**
  - 输入：项目存在多个子包或多个清单文件。
  - 动作：根清单 `[workspace.package]` 段保存唯一版本，子包使用继承声明；版本脚本扫描子包清单，发现未登记的显式版本声明时退出失败；锁文件中只同步自家包版本，不改第三方依赖。
  - 结果：校验命令只读检查所有位置版本一致，发现不一致时输出各文件版本并返回非零退出码。
  - 理由：手改根清单后漏改锁文件或子包，安装包版本与程序内版本对不上。
  - 关系：R2 的前提。
  - 例：示例项目根版本为 2.4.0，两个子包继承根版本；新增子包硬编码 `version = "1.0.0"`，校验直接列出未登记文件并失败。

- **R2 版本更新与打 Tag 由同一命令完成**
  - 输入：发布者指定新版本，或使用 `--patch`、`--minor`、`--major` 累加。
  - 动作：命令先检查工作区干净，再检查 `vX.Y.Z`、`VX.Y.Z`、`X.Y.Z` 三种 Tag 均不存在；只提交版本文件，提交信息固定为 `chore(release): 发布 vX.Y.Z`；创建 `vX.Y.Z` Tag。
  - 结果：一次命令产生一个发布提交和一个 Tag；预发布版本只接受显式版本号，累加命令对预发布版本报错。
  - 理由：手工执行改文件、提交、打 Tag 三步容易漏步或造成版本与 Tag 错位。
  - 关系：补充 R1。
  - 例：当前 2.4.0，执行 `--patch --commit` 得到 2.4.1、提交 `chore(release): 发布 v2.4.1` 与 Tag `v2.4.1`；工作区有未提交改动时命令拒绝执行。

### 3.3 工作流构建与发布

- **R3 推送 Tag 只让最大语义版本进入构建**
  - 输入：一次推送一个或多个匹配 `v*`、`V*`、`[0-9]*` 的 Tag。
  - 动作：选择作业拉取完整历史与全部 Tag，把每个 Tag 解析为语义版本，解析时支持 `v`、`V` 或无前缀，支持预发布标识与构建元数据；比较时先比主次修订号，再按 semver 规则比较预发布标识；只有最大 Tag 与本次触发 Tag 完全一致时输出 `is_latest=true`。
  - 结果：每个触发运行都执行轻量选择作业；`is_latest` 为 `false` 的运行跳过构建作业；只有最大 Tag 的运行为该 Tag 构建并发布。
  - 理由：每个 Tag 都构建会重复消耗运行资源，旧版本晚完成会覆盖新 Release 或造成并行写冲突。
  - 关系：R4 与 R5 的前置。
  - 例：同时推送 `v2.5.0`、`v2.4.1`、`V2.5.0-rc.1`，最大为 `v2.5.0`；`v2.4.1` 与 `V2.5.0-rc.1` 的运行输出 `is_latest=false`，不进入构建。

- **R4 同一发布流水线串行且不取消**
  - 输入：多个 Tag 触发多个工作流运行。
  - 动作：工作流设置固定 `concurrency.group`，`cancel-in-progress: false`，并使用 `queue: max` 允许排队。
  - 结果：同组运行排队执行，不会中途取消正在进行的构建。
  - 理由：取消正在运行的构建会留下半成品或让排队中的最新版本作业被误杀。
  - 关系：补充 R3。
  - 例：`v2.4.1` 先进入选择作业、`v2.5.0` 的运行随后排队；两个运行都完成选择后只有 `v2.5.0` 执行构建，且没有被取消。

- **R5 构建前校验源码版本等于 Tag 版本**
  - 输入：`is_latest=true` 的运行进入构建作业并检出选中 Tag 的源码。
  - 动作：运行版本校验命令并传入选中版本号作为期望值。
  - 结果：源码版本与期望值一致才继续测试与编译；不一致时构建作业失败，不产出安装包。
  - 理由：手动打 Tag 或漏改版本会让安装包文件名与程序内版本不一致。
  - 关系：依赖 R2 产出的 Tag 与版本文件一致。
  - 例：Tag `v2.5.0` 指向的源码版本仍是 2.4.0，校验输出「版本 2.4.0 与期望值 2.5.0 不一致」并失败。

- **R6 安装包输出目录与命名固定**
  - 输入：构建作业编译 release 二进制后调用 Inno Setup 编译安装包。
  - 动作：通过 `/DAppVersion=<version>` 注入版本，通过 `/DOutputDir=<仓库根/dist 绝对路径>` 指定输出目录；安装器定义 `OutputBaseFilename=AppName-Setup-{version}`；编译后检查目标安装包文件存在。
  - 结果：仓库根 `dist/` 下生成 `AppName-Setup-<version>.exe`；文件缺失时构建失败并打印 `dist` 目录内容。
  - 理由：相对 `OutputDir` 按脚本所在目录解析，会落到 `installer/dist` 而不是预期目录；更新模块依赖固定资产名识别安装包。
  - 关系：依赖 R5 通过。
  - 例：在工作流中传相对路径 `dist`，产物落到 `installer/dist/AppName-Setup-2.5.0.exe`，校验报错；改为仓库根绝对路径后产物落在 `dist/`。

### 3.4 发行版说明与发布

- **R7 发行版说明由两个 Tag 之间的提交自动生成**
  - 输入：构建通过后，工作流执行发行说明脚本并传入当前 Tag。
  - 动作：脚本以当前 Tag 指向提交为基准，列出已合并到该提交的所有 Tag，选出小于当前版本的最大语义版本 Tag 作为上一版本；取 `上一版本..当前版本` 之间非合并提交；跳过空主题、`Merge` 开头与 `chore(release):` 开头的提交；按 Conventional Commits 类型分组；每条附带提交短哈希链接；末尾附加两个 Tag 的 compare 链接。
  - 结果：生成 Markdown 写入 `release-notes.md`，作为 GitHub Release 正文。
  - 理由：手写更新说明容易漏项，提交历史已经包含全部变更。
  - 关系：R8 细化分组内容，R9 消费生成结果。
  - 例：`v1.1.1..v1.1.2` 只有一条 `test(network-detect): 修复告警测试固定过期时间导致的失败`，生成「测试」分组与 `v1.1.1...v1.1.2` 对比链接。

- **R8 提交信息规范决定分组质量**
  - 输入：待发布的普通提交与发布提交。
  - 动作：日常提交遵循 `<type>[(<scope>)]: <description>`；发布提交使用 `chore(release): 发布 vX.Y.Z`。
  - 结果：类型映射为「新增 / 修复 / 性能 / 重构 / 文档 / 构建与 CI / 测试 / 维护 / 其他变更」；无法识别类型的提交归入「其他变更」；发布提交被跳过；无有效提交时输出「本次发布没有新的功能或修复提交。」
  - 理由：`chore(release)` 不跳过会把发布动作本身写进更新内容；提交格式不规范会让说明难以阅读。
  - 关系：细化 R7。
  - 例：`feat(ui): 增加深色模式` 归入新增；`update stuff` 归入其他变更；`chore(release): 发布 v2.5.0` 不出现在正文。

- **R9 以选中 Tag 创建或更新 GitHub Release**
  - 输入：发行说明文件与 `dist` 下安装包都已生成。
  - 动作：使用 Release 动作，传入 `tag_name` 为选中 Tag、`name` 为产品名加版本、`body_path` 为发行说明文件、`files` 为 `dist/*`，并开启资产不匹配即失败。
  - 结果：选中 Tag 对应一个 Release，正文为自动生成的更新内容，资产包含安装包与 GitHub 自动附带的源码归档；重跑同一 Tag 时更新原 Release。
  - 理由：重复运行保持幂等，不产生重复 Release 或缺失资产。
  - 关系：依赖 R6 与 R7。
  - 例：重跑 `v2.5.0` 工作流后，Release 正文与安装包被更新，Release 列表仍只有一个 `v2.5.0`。

- **R10 本地只推送本次发布 Tag**
  - 输入：本地已产生发布提交与 Tag，准备推送到远程。
  - 动作：先推送主分支，再推送本次具体 Tag，例如 `git push origin v2.5.0`。
  - 结果：远程只新增本次 Tag，只触发本次发布工作流。
  - 理由：`git push --tags` 会把本地遗留的未推送旧 Tag 一并推送，触发多条历史 Tag 的工作流；这些运行虽会被 R3 判定为非最新并跳过构建，但仍占用排队资源。
  - 关系：补充 R3。
  - 例：本地存在未推送的 `v1.0.0` 与新 Tag `v2.5.0`，执行 `git push --tags` 触发两条工作流；按本规则只推 `v2.5.0` 则只触发一条。

### 3.5 决策对照

| 多 Tag 处理方案 | 关键差异 | 选它的时机 |
|---|---|---|
| 每个 Tag 都构建发布 | 逻辑简单，但重复构建且旧版本可能覆盖新 Release | 不推荐，仅用于所有 Tag 都需独立产物的场景 |
| 拉全量 Tag 选最大语义版本 | 每个触发运行都有明确结论，只有最大版本构建 | 一次推送多 Tag 且只希望发布最新版本 |
| 只监听分支推送 | 不依赖 Tag 数量，但丢失精确的发布版本入口 | 不推荐用于按 Tag 发布的项目 |

### 3.6 把整条流程串起来

发布者执行一条版本命令后得到版本提交与 Tag；把主分支与具体 Tag 推到远程。远程为每个推送的 Tag 各启动一次工作流，每次运行先拉全量 Tag 并比较语义版本，只有最大 Tag 的运行进入构建。构建作业检出该 Tag 源码，先校验源码版本等于 Tag 版本，再测试、编译并生成固定名称的安装包；随后根据上一语义版本 Tag 到当前 Tag 的提交历史生成发行说明，最后用当前 Tag 创建或更新 GitHub Release，把安装包与说明一起挂到 Release 上。

## 4. 实现思路（讲为什么这样组织，不逐行解释）

- **数据怎么放**：版本事实放根清单的 `[workspace.package]`；Tag 是版本在 Git 中的只读映射；工作流只通过选择作业输出的 `tag`、`version`、`is_latest` 三个值在作业间传递结论，避免构建作业重复比较 Tag。
- **关键过程怎么走**：发布前本地校验与打 Tag；选择作业拉全量历史与 Tag 并运行纯函数选择器；构建作业用版本校验拦截错配，再执行测试、编译、打包；发行说明脚本用两个 Tag 的提交区间生成正文；发布动作上传资产。
- **边界怎么处理**：非法 Tag 不参与比较；没有有效 Tag 时选择脚本报错；工作区不干净或目标 Tag 已存在时版本命令拒绝提交；源码版本与 Tag 不一致时构建失败；`--patch` 等累加不支持预发布版本；无有效提交时发行说明输出兜底句。
- **与规则对应**：R1、R2 对应版本脚本与清单结构；R3、R4、R5 对应工作流的选择与构建作业；R6 对应安装器定义与输出校验；R7、R8 对应发行说明脚本；R9 对应 Release 发布步骤；R10 对应发布操作顺序。

```yaml
# 示例：最小可运行的标签发布工作流，名称均为占位符
name: release
on:
  push:
    tags: ["v*", "V*", "[0-9]*"]
permissions:
  contents: write
concurrency:
  group: release
  cancel-in-progress: false
  queue: max
jobs:
  select-tag:
    runs-on: ubuntu-latest
    outputs:
      tag: ${{ steps.select.outputs.tag }}
      version: ${{ steps.select.outputs.version }}
      is_latest: ${{ steps.select.outputs.is_latest }}
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
          fetch-tags: true
      - id: select
        run: python3 tools/select-latest-tag.py --current "$GITHUB_REF_NAME" --github-output "$GITHUB_OUTPUT"
  build:
    needs: select-tag
    if: needs.select-tag.outputs.is_latest == 'true'
    runs-on: windows-latest
    env:
      RELEASE_TAG: ${{ needs.select-tag.outputs.tag }}
      RELEASE_VERSION: ${{ needs.select-tag.outputs.version }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ needs.select-tag.outputs.tag }}
          fetch-depth: 0
          fetch-tags: true
      - run: node tools/version.mjs --check "$env:RELEASE_VERSION"
        shell: pwsh
      - run: cargo test --workspace
      - run: cargo build --workspace --release
      - name: Package installer
        shell: pwsh
        run: |
          $dist = Join-Path $env:GITHUB_WORKSPACE "dist"
          # 相对路径按脚本目录解析，会落错位置，因此这里必须用绝对路径
          & "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" "/DAppVersion=$env:RELEASE_VERSION" "/DOutputDir=$dist" "installer/app.iss"
          if (-not (Test-Path (Join-Path $dist "DemoApp-Setup-$env:RELEASE_VERSION.exe"))) { throw "installer missing" }
      - name: Release notes
        shell: pwsh
        run: node tools/release-notes.mjs --tag "$env:RELEASE_TAG" --output release-notes.md
      - uses: softprops/action-gh-release@v2
        with:
          tag_name: ${{ needs.select-tag.outputs.tag }}
          name: DemoApp ${{ needs.select-tag.outputs.version }}
          body_path: release-notes.md
          files: dist/*
          fail_on_unmatched_files: true
```

## 5. 逐步示例（用一份完整输入，一步步走到结果）

**示例输入**：示例项目当前版本 2.4.0，最近已有 Tag `v2.4.0`，主分支工作区干净。提交历史中有一条新功能 `feat(ui): 增加深色模式`，之后重复发布准备两个 Tag：`v2.4.1` 与 `v2.5.0`。

### 步骤 1 · 提升修订版本并打 Tag

- 依据：R1、R2
- 操作：执行 `node tools/version.mjs --patch --commit`
- 结果（中间态，原文）：根版本由 `2.4.0` 变为 `2.4.1`；提交信息为 `chore(release): 发布 v2.4.1`；新 Tag 为 `v2.4.1`。
- 说明：版本命令同时校验工作区干净且不存在同名 Tag，所以版本与 Tag 必然一致。

### 步骤 2 · 提升次版本并打第二个 Tag

- 依据：R2
- 操作：执行 `node tools/version.mjs --minor --commit`
- 结果（中间态，原文）：根版本变为 `2.5.0`；提交信息为 `chore(release): 发布 v2.5.0`；新 Tag 为 `v2.5.0`。
- 说明：累加基于稳定版本 2.4.1，中版本加一后修订归零。

### 步骤 3 · 同时推送两个 Tag

- 依据：R3、R4、R10
- 操作：执行 `git push origin main`，再执行 `git push origin v2.4.1` 与 `git push origin v2.5.0`。
- 结果（中间态，原文）：GitHub Actions 生成两个运行，分别以 `v2.4.1` 和 `v2.5.0` 为 `GITHUB_REF_NAME`，在同一个 `release` 并发组中排队。
- 说明：每个 Tag 一个运行；固定并发组让两个运行串行。

### 步骤 4 · 选择作业比较全部 Tag

- 依据：R3
- 操作：每个运行执行选择脚本，拉取完整 Tag 列表 `v2.4.0`、`v2.4.1`、`v2.5.0`。
- 结果（中间态，原文）：两个运行比较结果相同，最大 Tag 都是 `v2.5.0`、版本 `2.5.0`；`v2.4.1` 运行写入 `is_latest=false`，`v2.5.0` 运行写入 `is_latest=true`。
- 说明：比较基于全部 Tag，与当前触发 Tag 是否最大决定是否继续。

### 步骤 5 · 非最新运行跳过构建

- 依据：R3
- 操作：`v2.4.1` 运行的 `build` 作业判断 `needs.select-tag.outputs.is_latest == 'true'`。
- 结果（中间态，原文）：条件为假，`build` 作业被跳过，没有编译、打包或发布动作。
- 说明：只有最大 Tag 的运行进入构建，旧版本不会覆盖 Release。

### 步骤 6 · 最新运行校验版本并构建

- 依据：R5、R6
- 操作：`v2.5.0` 运行检出 `v2.5.0` 源码，执行 `node tools/version.mjs --check 2.5.0`，通过后测试、编译 release 二进制并调用 Inno Setup。
- 结果（中间态，原文）：校验输出「版本 2.5.0 一致，与期望值一致」；`dist/DemoApp-Setup-2.5.0.exe` 生成，文件存在校验通过。
- 说明：源码版本与 Tag 一致才允许进入打包，安装包版本来自选中 Tag。

### 步骤 7 · 生成发行版说明

- 依据：R7、R8
- 操作：执行 `node tools/release-notes.mjs --tag v2.5.0 --output release-notes.md`。
- 结果（中间态，原文）：

```markdown
## 更新内容

### 新增

- **ui**：增加深色模式 ([abc1234](https://github.com/example/demo/commit/abc1234...))

**完整变更**：[v2.4.1...v2.5.0](https://github.com/example/demo/compare/v2.4.1...v2.5.0)
```

- 说明：上一版本自动选为 `v2.4.1`；`chore(release): 发布 v2.5.0` 被跳过，`feat(ui)` 归入新增。

### 步骤 8 · 发布 GitHub Release

- 依据：R9
- 操作：Release 动作以 `tag_name: v2.5.0`、`body_path: release-notes.md`、`files: dist/*` 创建或更新 Release。
- 结果（中间态，原文）：GitHub Release 页面标题为 `DemoApp 2.5.0`，正文显示「更新内容」与完整变更链接，资产包含 `DemoApp-Setup-2.5.0.exe` 以及源码归档。
- 说明：每个最大版本 Tag 对应一个 Release，重复运行更新同一 Release。

### 反例与边界

- **反例**：工作区有未提交改动时执行 `--patch --commit` → 命令输出「创建发布提交前，工作区必须干净」并退出，不修改文件、不提交、不打 Tag（依据 R2）。
- **反例**：手动打 Tag `v2.5.0` 但源码版本仍为 2.4.0 → 选择作业通过，构建作业在校验步骤失败并输出「版本 2.4.0 与期望值 2.5.0 不一致」（依据 R5）。
- **反例**：`2.5.0` 修改为预发布版本 `2.5.0-rc.1` 后使用 `--patch --commit` → 命令输出「版本累加只支持 x.y.z 稳定版本」并退出（依据 R2）。
- **边界**：推送无效 Tag `release-final` 不匹配工作流触发规则，不触发运行；推送合法格式但没有有效版本 Tag 的仓库时，选择脚本输出「没有找到有效的版本 Tag」并失败（依据 R3）。
- **边界**：`v2.5.1` 相对 `v2.5.0` 只有发布提交与合并提交 → 生成的正文为「本次发布没有新的功能或修复提交。」，仍保留 compare 链接（依据 R7、R8）。

## 6. 为什么有效，什么时候失效

- **有效的原因**：Git Tag 是只读引用，选中 Tag 后检出源码就能复现同一份版本；比较全部 Tag 能在每个触发运行内独立得出“当前 Tag 是否最大”的结论，不需要跨运行通信；提交历史本身就是变更清单，按规范格式即可稳定分组。
- **失效的前提**：如果一次发布存在多个并行的版本分支且需要同时保留多个最新版本，R3 只保留一个最大语义版本就不够；如果项目不采用语义化 Tag 或 Tag 可任意手工创建，R3 的比较与 R5 的校验会频繁失败；如果打包产物命名不固定，R9 与更新模块的约定失效；如果提交信息完全不遵循约定格式，R8 的分组会退化为「其他变更」。失效后可调整 R3 为手动指定 Tag 触发，或调整 R1、R2 适配多版本组。
- **已知取舍**：每个 Tag 触发运行都会先执行一次轻量选择作业，牺牲少量运行时间换取判定独立且可单测；发行说明依赖提交历史，无法记录提交之外的发布说明，需要在 Release 页面手工补充。

## 7. 常见误区

- **误区**：只用 `git tag` 打 Tag，不通过版本脚本更新版本文件。
  - 后果：Tag 版本与源码版本不一致，构建阶段失败或产物版本错误。
  - 正确做法：统一使用带提交与打 Tag 的版本命令（见 R1、R2、R5）。
- **误区**：只监听最新 Tag 名称或按推送时间判断最新版本。
  - 后果：同时推送多个 Tag 时无法确定顺序，旧版本可能后完成并覆盖产物。
  - 正确做法：拉取全部 Tag 按语义版本比较，只有最大版本进入构建（见 R3）。
- **误区**：在 Inno Setup 中传相对 `dist` 作为输出目录。
  - 后果：安装包落到脚本所在子目录，工作流校验找不到产物而失败。
  - 正确做法：传入仓库根目录下 `dist` 的绝对路径（见 R6）。
- **误区**：不跳过 `chore(release)` 提交。
  - 后果：每次更新说明都出现「发布 vX.Y.Z」这类无意义条目。
  - 正确做法：在发行说明脚本中过滤发布提交、合并提交和空主题（见 R7）。
- **误区**：一次推送多个 Tag 但没有配置并发组。
  - 后果：多个构建并行争用 Release 写入权限，任务可能互相取消或顺序错乱。
  - 正确做法：固定并发组并禁止取消正在运行的作业（见 R4）。
- **误区**：本地使用 `git push --tags` 推送本次发布。
  - 后果：历史遗留 Tag 一并推送并触发多余运行。
  - 正确做法：只推送本次具体 Tag（见 R10）。

## 8. 迁移到其他产品形态

- **不变的**：单一版本源、原子化版本提交与打 Tag、Tag 推送选最大语义版本、构建前版本校验、提交历史生成发行说明、Release 创建或更新这几条规则可原样迁移。
- **须改的**：清单文件与版本脚本随语言生态调整；安装包工具与命令随产物形态调整；工作流运行环境与构建步骤随平台调整。
- **改动清单**：按目标语言确定唯一版本源并编写 `--check` 校验；盘点子包清单防止独立版本声明；按目标安装包工具确认输出目录相对路径规则并固定产物命名；确认工作流模板使用目标平台 runner。
- **迁移假设**：目标项目使用语义化版本 Tag；发布产物有稳定命名；提交信息遵循 Conventional Commits 或可映射到固定分组；工作流能拉取完整 Git 历史与 Tag。

## 9. 验证清单

- **V1（R1 · 正例）** 输入：根版本 2.4.0，两个子包继承，锁文件自家包均为 2.4.0；期望输出：校验命令输出「版本 2.4.0 一致」；期望副作用：无。
- **V2（R1 · 反例）** 输入：根版本改为 2.4.1，锁文件仍为 2.4.0；期望输出：非零退出并列出两份文件版本；期望副作用：无文件改动。
- **V3（R1 · 边界）** 输入：新增子包清单硬编码 `version = "1.0.0"`；期望输出：报错列出未登记版本文件；期望副作用：无文件改动。
- **V4（R2 · 正例）** 输入：工作区干净，当前 2.4.0，执行 `--patch --commit`；期望输出：版本更新为 2.4.1，新增提交 `chore(release): 发布 v2.4.1` 与 Tag `v2.4.1`；期望副作用：仅版本文件被提交。
- **V5（R2 · 反例）** 输入：存在未提交文件，执行 `--patch --commit`；期望输出：报错「创建发布提交前，工作区必须干净」；期望副作用：无提交、无 Tag。
- **V6（R2 · 边界）** 输入：当前版本 2.5.0-rc.1，执行 `--patch`；期望输出：报错「版本累加只支持 x.y.z 稳定版本」；期望副作用：无。
- **V7（R3 · 正例）** 输入：仓库 Tag 为 `v2.4.0`、`v2.4.1`、`v2.5.0`，当前触发 `v2.5.0`；期望输出：`tag=v2.5.0`、`version=2.5.0`、`is_latest=true`，构建作业执行；期望副作用：仅该运行进入构建。
- **V8（R3 · 反例）** 输入：同上，当前触发 `v2.4.1`；期望输出：`tag=v2.5.0`、`version=2.5.0`、`is_latest=false`，构建作业跳过；期望副作用：无构建、无 Release。
- **V9（R3 · 边界）** 输入：Tag 同时含 `v2.5.0` 与 `v2.5.0-rc.1`；期望输出：最大 Tag 为 `v2.5.0`；期望副作用：预发布 Tag 的运行不构建。
- **V10（R4 · 正例）** 输入：同时推送两个 Tag 触发两个运行；期望输出：两个运行按并发组排队全部完成；期望副作用：无运行被取消。
- **V11（R4 · 反例）** 输入：移除 `concurrency` 配置后同时推送两个 Tag；期望输出：两个构建可能并行启动；期望副作用：可能出现运行冲突或覆盖。
- **V12（R4 · 边界）** 输入：连续推送三个 Tag；期望输出：选择作业依次完成，只有最大 Tag 执行构建；期望副作用：无取消。
- **V13（R5 · 正例）** 输入：Tag `v2.5.0`，源码版本 2.5.0；期望输出：校验通过，继续测试与构建；期望副作用：无。
- **V14（R5 · 反例）** 输入：Tag `v2.5.0`，源码版本 2.4.0；期望输出：报错「版本 2.4.0 与期望值 2.5.0 不一致」，构建失败；期望副作用：无安装包、无 Release。
- **V15（R5 · 边界）** 输入：Tag `v2.5.0-rc.1`，源码版本 2.5.0-rc.1；期望输出：校验通过；期望副作用：无。
- **V16（R6 · 正例）** 输入：ISCC 传入 `/DAppVersion=2.5.0` 与仓库根 `dist` 绝对路径；期望输出：生成 `dist/AppName-Setup-2.5.0.exe`；期望副作用：无。
- **V17（R6 · 反例）** 输入：ISCC 传入相对路径 `dist`；期望输出：产物落到脚本所在子目录，工作流校验报错并列出实际文件；期望副作用：工作流失败。
- **V18（R6 · 边界）** 输入：版本为 `2.5.0-rc.1`；期望输出：生成 `AppName-Setup-2.5.0-rc.1.exe`；期望副作用：无。
- **V19（R7 · 正例）** 输入：`v1.1.1..v1.1.2` 含一条 `test(network-detect): 修复告警测试固定过期时间导致的失败`；期望输出：正文含「测试」分组、提交短链接与 `v1.1.1...v1.1.2` 对比链接；期望副作用：写入 `release-notes.md`。
- **V20（R7 · 反例）** 输入：提交历史没有上一语义版本 Tag；期望输出：以当前 Tag 可达全部提交生成说明并输出查看全部提交链接；期望副作用：无报错。
- **V21（R7 · 边界）** 输入：区间内只有 `chore(release)` 与 Merge 提交；期望输出：正文为「本次发布没有新的功能或修复提交。」；期望副作用：无。
- **V22（R8 · 正例）** 输入：提交 `feat(ui): 增加深色模式`；期望输出：归入「新增」，显示 `**ui**：增加深色模式`；期望副作用：无。
- **V23（R8 · 反例）** 输入：提交 `update stuff`；期望输出：归入「其他变更」；期望副作用：无。
- **V24（R8 · 边界）** 输入：提交 `chore(release): 发布 v2.5.0`；期望输出：不出现在正文；期望副作用：无。
- **V25（R9 · 正例）** 输入：`release-notes.md` 与 `dist/AppName-Setup-2.5.0.exe` 就绪；期望输出：Tag `v2.5.0` 的 Release 标题为 `DemoApp 2.5.0`，正文与资产正确；期望副作用：上传安装包。
- **V26（R9 · 反例）** 输入：`files: dist/*` 无匹配文件；期望输出：发布步骤失败；期望副作用：不创建空 Release。
- **V27（R9 · 边界）** 输入：同一 Tag 重跑工作流；期望输出：更新原 Release 正文与资产；期望副作用：Release 数量不增加。
- **V28（R10 · 正例）** 输入：本地有未推送旧 Tag `v1.0.0` 与新 Tag `v2.5.0`，执行 `git push origin v2.5.0`；期望输出：远程仅新增 `v2.5.0`，只触发一条工作流；期望副作用：无。
- **V29（R10 · 反例）** 输入：执行 `git push --tags`；期望输出：旧 Tag 与新 Tag 均被推送并触发多条运行；期望副作用：多余运行被选择作业跳过构建。
- **V30（R10 · 边界）** 输入：只推送主分支不推送 Tag；期望输出：不触发发布工作流；期望副作用：无。

## 10. 修订缘由

- 空 —— 未修订。
