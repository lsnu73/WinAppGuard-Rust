# 弹窗底栏使用 with_layout 撑满剩余高度

- 影响范围：规则编辑等 egui `Modal` 弹窗的底部右对齐按钮行
- 复现条件：内容区使用 `ScrollArea` 且当前标签页内容少于弹窗可用高度，在垂直布局中直接调用 `ui.with_layout(Layout::right_to_left(...))` 绘制底栏

## 表象

切换到内容较少的标签页时，底部按钮与弹窗下边框之间出现大块空白，弹窗高度不随内容收缩。

## 根因

`egui::Ui::with_layout` 会创建占用全部剩余可用空间的子 `Ui`；在垂直布局底栏中调用后，声明的最小矩形向下扩张到弹窗可用高度，Modal 区域按扩张后的尺寸布局。

## 已采用的修复

规则弹窗底部按钮行改为 `ui.allocate_ui_with_layout(egui::vec2(footer_width, 28.0), Layout::right_to_left(...), ...)`，并保持按钮顺序为取消、重置、保存规则，确保只占一行高度。

## 复发防护

弹窗底栏右对齐统一使用固定高度的 `allocate_ui_with_layout`；代码审查时检查垂直布局中的 `with_layout` 不会用于底栏；规则创建/编辑弹窗的 UI 仍由手工验证切换标签页后的底部间距。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/app/pages/rules.rs:rules_page`
