# egui输入框内嵌清空图标偏离中心

- 影响范围：连接页、规则页、联网权限页、记录页、DNS 页、IDS 页、网络检测页、局域网安全页、反配置列表、流量页、事件链页与设置页中所有使用统一样式的输入框。
- 复现条件：输入框内容非空并显示右侧清空图标；在水平表单、表格工具栏或固定宽度小输入框中渲染。

## 表象

清空图标落在输入框下半部，不垂直居中且没有圆形边框；在水平布局中通过 `ui.put` 叠加按钮时还会额外占用横向空间。

## 根因

第一因是把清空控件作为独立子 `Ui`/`Button` 叠在 `TextEdit` 响应上，并依赖子布局居中；子布局垂直对齐与 `Button` 自身间距使 `×` 偏离 `TextEdit` 视觉中心。`ui.put` 会推进父级布局游标，进一步造成输入框后的控件错位。

## 已采用的修复

`crates/ui/src/design.rs:text_input_inner` 改为以 `TextEdit` 的 `response.rect` 计算图标中心，单行取 `response.rect.center().y`、多行取右上角固定偏移；用 `ui.painter` 直接绘制圆形描边与 `×`，并用 `ui.interact(response.id.with("clear"), Sense::click())` 绑定点击清空，不再叠加 `Button` 或调用 `ui.put`。

## 复发防护

所有输入框统一经 `design::singleline_input`、`design::singleline_input_limit` 与 `design::multiline_input` 渲染，页面禁止在 `TextEdit` 上另叠清空按钮；组件修改后需人工核对连接页搜索框、规则弹窗端口输入框与多行文本框的图标位置。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../界面外壳与连接扫描.md](../界面外壳与连接扫描.md)
- 触发位置：`crates/ui/src/design.rs:text_input_inner`
