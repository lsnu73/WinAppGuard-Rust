# egui路径填充仅支持凸多边形

- 影响范围：离线地图陆地与国家填充；直接使用 egui 路径填充凹多边形会绘制错误。
- 复现条件：把国家或省界等凹多边形环直接以 `egui::Shape::Path` 或 `Shape::convex_polygon` 填充，而不是先三角化。

## 表象

地图陆地区域出现三角形缺口、跨接或错画；凹形国家边界内部未被正确填充。epaint 的 `fill_closed_path` 固定使用 `triangulate_convex_path`，对非凸环只做扇形三角化。

## 根因

epaint tessellator 的填充路径三角化假设输入为凸多边形，不执行耳切或通用多边形剖分。

## 已采用的修复

- `crates/ui/src/ip_geo/map.rs:ear_clip` 实现耳切法三角剖分，支持凹多边形、任意绕向与重复点，并只检测凹顶点以降低复杂度。
- `paint_map` 用 `ear_clip` 生成的三角形写入 `egui::Mesh` 填充陆地，边界改用 `Shape::closed_line` 描边；省界与海岸线只描边不填充。

## 复发防护

- 单测 `ear_clip_triangulates_square_and_concave_polygon` 校验正方形与 L 形凹多边形的三角形数量和面积和；`ear_clip_accepts_reversed_and_closed_rings` 覆盖绕向与闭环；`ear_clip_rejects_degenerate_inputs` 覆盖退化输入。
- `world_index_triangulates_all_countries_including_singapore` 校验全部国家环可完成剖分且三角形数量达标。

## 修订缘由

空 —— 未修订。

## 相关功能代码

- 功能文档：[../IP归属查询.md](../IP归属查询.md)
- 触发位置：`crates/ui/src/ip_geo/map.rs:ear_clip`、`crates/ui/src/ip_geo/map.rs:paint_map`
