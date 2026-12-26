# WinAppGuard-Rust 界面演示（纯 HTML 静态版）

不用下载安装软件，直接用浏览器体验 WinAppGuard-Rust 桌面界面的 12 个页面与主要交互。

- 纯静态：只有 HTML / CSS / 原生 JS，无构建步骤、无外部依赖，可直接部署到 GitHub Pages 或任意静态托管。
- 示例数据：所有连接、规则、日志、告警与状态均为前端演示数据（mock），**不连接真实服务、不执行真实拦截、不访问本地文件或外部链接**。
- 视觉还原：配色、字号与尺寸对齐 [`crates/ui/src/design.rs`](../crates/ui/src/design.rs) 的浅/深色设计令牌与界面截图，支持浅色 / 深色主题。

## 本地体验

直接双击打开 [`index.html`](index.html) 即可（支持 `file://`），也可以用任意静态服务器：

```bash
npx serve web-demo
# 或
python -m http.server 8080 --directory web-demo
```

## 复刻的页面

| 页面 | 对应内容 |
| --- | --- |
| 网络连接 | 连接数/上次扫描状态条、连接表、搜索、隐藏回环/监听/已结束、按程序汇总、列显示、排序、右键菜单 |
| 联网权限 | 已禁止/待审批/已允许统计、防火墙开关、权限列表、右键允许联网/禁止联网/添加规则 |
| 规则 | 规则统计、筛选、列显示、排序；**新建规则弹窗**（通用 / 规则 / 程序页签、目标 IP 与端口校验、进程选择器）、保存规则、右键编辑/启停/删除、删除所有规则气泡确认 |
| 流量统计 | Npcap 状态条、采集设置、10 分钟实时速率曲线（SVG）、清空确认、程序流量与网卡统计表 |
| 记录 | 审计状态条、审计设置、类型筛选与搜索、清空记录气泡确认 |
| 防护 | 本机配置完整性（配置项 / 变更事件）、反扫描、局域网与安全（设备发现 / IPv6 / DNS 安全 / 名称解析） |
| DNS | 采集设置、DNS 记录搜索与清空 |
| IDS | 状态条、IOC 数据缺失提示、检测设置、IDS 告警 / 抑制规则页签 |
| 网络检测 | 状态条、检测设置与规则分类、网络检测告警 / 封禁列表 |
| 事件链 | 状态条、Story 开关、事件链列表筛选 |
| 健康度 | 三张键值卡片、功能总控（模块开关可点击，运行中计数与详情同步） |
| 设置 | 语言、主题（跟随系统 / 浅色 / 深色，实时生效）、开机自启、受保护模式、数据目录、测试数据清理、关于（检查更新演示） |

全局交互：顶部导航切换（支持 `#connections` 等 hash）、底部状态栏运行时间实时递增、点击「服务在线」查看服务模块弹层、勾选/取消「自动刷新」、刷新按钮与 `Ctrl+R`、右下角堆叠通知（5 秒自动关闭，可手动关闭）、`Esc` 关闭弹窗/弹层、各列表「列显示」菜单与表头排序。

> 说明：为避开个人隐私信息，截图中的模糊行与本地用户名在演示数据里用占位内容替换；未截图的「反扫描 / 局域网与安全」子页按源码标签做了简化还原。

## 部署到 GitHub Pages

仓库新增一个 Pages 工作流即可（把下面的内容保存为 `.github/workflows/pages.yml`），然后在仓库 **Settings → Pages → Build and deployment → Source** 选择 **GitHub Actions**：

```yaml
name: Deploy Web Demo

on:
  push:
    branches: [master]
    paths: ['web-demo/**']
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write

concurrency:
  group: pages
  cancel-in-progress: true

jobs:
  deploy:
    runs-on: ubuntu-latest
    environment:
      name: github-pages
      url: ${{ steps.deployment.outputs.page_url }}
    steps:
      - uses: actions/checkout@v4
      - uses: actions/configure-pages@v5
      - uses: actions/upload-pages-artifact@v3
        with:
          path: web-demo
      - id: deployment
        uses: actions/deploy-pages@v4
```

推送后访问 `https://<用户名>.github.io/<仓库名>/`（页面通过 `#页面id` 切页，例如 `#rules`、`#traffic`）。

也可以把 `web-demo/` 目录内容放到任意静态托管（Vercel、Netlify、对象存储等），无需任何后端。

## 目录结构

```text
web-demo/
├── index.html          入口页面
├── css/style.css       设计令牌与全部组件样式（浅/深色）
├── js/
│   ├── data.js         示例数据（连接、权限、日志、配置项、模块等）
│   ├── core.js         状态、通用组件、表格排序/列显隐、通知、主题、事件分发
│   ├── overlays.js     列显示菜单、气泡确认、服务模块弹层、右键菜单、新建/编辑规则弹窗、进程选择器
│   ├── pages-a.js      网络连接 / 联网权限 / 规则 / 流量统计
│   ├── pages-b.js      记录 / DNS / 防护（配置完整性、反扫描、局域网与安全）
│   └── pages-c.js      IDS / 网络检测 / 事件链 / 健康度 / 设置
└── README.md
```

## 更新维护

界面截图或文案变更时，只需同步对应 `js/data.js` 与页面渲染函数；色板与基础组件样式集中在 `css/style.css` 顶部的 `:root` / `html[data-theme="dark"]` 变量中。真实实现以 `crates/ui/src` 为准，本目录仅用于免安装预览。
