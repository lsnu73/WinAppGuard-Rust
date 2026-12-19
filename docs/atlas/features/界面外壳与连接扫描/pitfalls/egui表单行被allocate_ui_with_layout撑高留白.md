# egui表单行被allocate_ui_with_layout撑高留白

- 影响范围：所有使用 `design::form_grid` / `form_grid_with_columns` / `form_row_width_with_separator` 的设置面板，如网络检测、IDS、审计、设置、联网权限防火墙面板。
- 复现条件：表单行的标签列或控件列用 `ui.allocate_ui_with_layout(Vec2::new(width, 0.0), Layout::top_down(..), …)` 创建子 Ui，且期望行高跟随内容。

## 表象

网络检测与设置页的每个设置项上下出现大块空白，单行高度约为设计值的 3 倍；无头布局探针实测一个复选框表单行高 69（预期 40–44），而标签列与控件列各自内容高度仅 34/38。

## 根因

在横向 `ui.horizontal` 内调用 `allocate_ui_with_layout` 并传入高度 0.0 时，子 Ui 的分配矩形会额外扩张，行最小矩形被撑到 65 以上，表单行分隔线与控件之间因此出现大片留白。控件列原本用纵向布局也导致多个复选框和下拉竖排，进一步放大高度。

## 已采用的修复

`crates/ui/src/design/layout.rs:form_item_content` 改为在横向行内用 `ui.vertical` + `ui.set_width` 组织标签列与控件列，控件区改用 `ui.horizontal_wrapped`（间距 12/8）让同类控件同行并按宽换行；行高由内容决定，文案区与控件区分隔线由 `form_grid_with_columns` 按面板全宽绘制。分隔线在函数入口按 `ui.max_rect().x_range()` 锁定为面板全宽。

## 复发防护

`crates/ui/src/design.rs` 的无头布局测试 `form_row_keeps_compact_height` 在 `Context::run_ui` 中渲染真实 `form_grid_with_columns`，断言无提示行高在 36–52、带提示行高不超过 80；新增或改动表单行布局若再次撑高会直接失败。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/design/layout.rs:form_item_content`、`crates/ui/src/design/layout_tests.rs:form_row_keeps_compact_height`
