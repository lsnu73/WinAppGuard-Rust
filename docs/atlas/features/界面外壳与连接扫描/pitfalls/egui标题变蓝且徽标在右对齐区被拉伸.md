# egui标题变蓝且徽标在右对齐区被拉伸

- 影响范围：所有 `design::title` 面板标题、表头以及放在 `panel_head` / `kv_row` 右对齐区域的 `design::chip` 徽标。
- 复现条件：在 `design::install` 中把 `widgets.active.fg_stroke` 设为强调色，或让 `chip` 在 `Layout::right_to_left` 的父布局里用 `Frame` + `with_layout` 绘制。

## 表象

移植后所有面板标题、表单标签与表头文字变成强调蓝；联网权限防火墙标题行出现整行浅蓝底，徽标文字被吞掉半截；健康度与设置页右对齐的徽标圆点跑到文字后面（显示为“未配置 ●”）。

## 根因

egui 的 `Visuals::strong_text_color()` 取 `widgets.active.text_color()`，`RichText::strong()` 只改变颜色而非字重，因此把 active 前景色设为强调色会让所有强文本变蓝。`chip` 的 `Frame::show` 子 Ui 继承父级右对齐布局，内部的 `with_layout(left_to_right)` 在右对齐容器中按剩余宽度铺满并把圆点排到右侧，于是徽标被拉伸、反序。标题需要真正加粗还需额外字体，egui 默认字体没有粗体字重。

## 已采用的修复

`crates/ui/src/design.rs:install` 把 `widgets.active` 前景色改回主文本色；`crates/ui/src/design.rs:chip` 改为按文本测量尺寸后用 painter 手绘圆角底、圆点与文字，不再依赖嵌套布局；`crates/ui/src/theme.rs:install_fonts` 加载系统 `msyhbd.ttc` 作为 `wag-bold` 字族，`design::title` 与 `sortable_header` 使用该字族。

## 复发防护

`crates/ui/src/design.rs` 的 `install_sets_flat_table_and_no_shadow` 测试断言 `visuals.widgets.active.fg_stroke.color == LIGHT.text`，改回强调色会失败；徽标统一只经 `design::chip` 绘制，页面不再自行拼 Frame 徽标。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/design.rs:install`、`crates/ui/src/design.rs:chip`、`crates/ui/src/theme.rs:install_fonts`
