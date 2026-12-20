//! 离线地图绘制：基于 Natural Earth 国界数据，按 Web 等经纬投影裁剪到可视范围。

use super::detail::{detail_map, DetailBounds};
use super::map_data::{COUNTRIES, COUNTRY_NAMES};
use crate::design::Palette;
use eframe::egui::{self, Color32, CornerRadius, FontId, Pos2, Rect, Shape, Stroke, Vec2};
use std::sync::OnceLock;

pub const MAP_BASE_LAT_SPAN_DEG: f64 = 18.0;
pub const MIN_MAP_LAT_SPAN: f64 = 0.15;
pub const MAX_MAP_LAT_SPAN: f64 = 60.0;
pub const MAX_MAP_LAT: f64 = 85.0;

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MapViewport {
    pub center_lat: f64,
    pub center_lon: f64,
    pub lat_span: f64,
    pub lon_span: f64,
}

impl MapViewport {
    pub fn min_lon(&self) -> f64 {
        self.center_lon - self.lon_span / 2.0
    }

    pub fn max_lon(&self) -> f64 {
        self.center_lon + self.lon_span / 2.0
    }

    pub fn min_lat(&self) -> f64 {
        self.center_lat - self.lat_span / 2.0
    }

    pub fn max_lat(&self) -> f64 {
        self.center_lat + self.lat_span / 2.0
    }
}

/// 归一化经度到 [-180, 180)。
pub fn normalize_lon(lon: f64) -> f64 {
    ((lon + 180.0).rem_euclid(360.0)) - 180.0
}

/// 把经度平移到距离 `center` 最近的等价值，处理跨 180 度经线。
pub fn wrap_lon_near(lon: f64, center: f64) -> f64 {
    let mut delta = normalize_lon(lon) - normalize_lon(center);
    if delta > 180.0 {
        delta -= 360.0;
    } else if delta < -180.0 {
        delta += 360.0;
    }
    center + delta
}

/// 依据容器宽高比与中心纬度选择地图视窗：纬度跨度固定，经度按 cos(纬度) 补偿。
pub fn choose_viewport(center_lat: f64, center_lon: f64, aspect: f32) -> MapViewport {
    let center_lat = if center_lat.is_finite() {
        center_lat.clamp(-MAX_MAP_LAT, MAX_MAP_LAT)
    } else {
        0.0
    };
    let center_lon = if center_lon.is_finite() {
        normalize_lon(center_lon)
    } else {
        0.0
    };
    let aspect = if aspect.is_finite() && aspect > 0.05 {
        aspect as f64
    } else {
        1.0
    };
    let cos_lat = center_lat.to_radians().cos().abs().max(0.2);
    let mut lat_span = MAP_BASE_LAT_SPAN_DEG;
    let mut lon_span = lat_span * aspect / cos_lat;
    if lon_span > 360.0 {
        lon_span = 360.0;
        lat_span = (lon_span * cos_lat / aspect).max(1.0);
    }
    MapViewport {
        center_lat,
        center_lon,
        lat_span: lat_span.max(1.0),
        lon_span: lon_span.max(1.0),
    }
}

/// 按比例缩放视窗；纬度跨度限制在 `[MIN_MAP_LAT_SPAN, MAX_MAP_LAT_SPAN]`。
pub fn zoom_viewport(viewport: &MapViewport, factor: f64) -> MapViewport {
    let factor = if factor.is_finite() && factor > 0.0 {
        factor
    } else {
        1.0
    };
    let lat_span = (viewport.lat_span * factor).clamp(MIN_MAP_LAT_SPAN, MAX_MAP_LAT_SPAN);
    let ratio = lat_span / viewport.lat_span.max(1e-9);
    let lon_span = (viewport.lon_span * ratio).clamp(1.0, 360.0);
    MapViewport {
        center_lat: viewport.center_lat,
        center_lon: viewport.center_lon,
        lat_span,
        lon_span,
    }
}

/// 按屏幕拖拽像素平移地图：内容跟随指针移动，经度做环绕归一化。
pub fn pan_viewport(viewport: &MapViewport, delta: (f32, f32), size: (f32, f32)) -> MapViewport {
    if size.0 <= 0.0
        || size.1 <= 0.0
        || !delta.0.is_finite()
        || !delta.1.is_finite()
    {
        return *viewport;
    }
    let dlon = delta.0 as f64 / size.0 as f64 * viewport.lon_span;
    let dlat = delta.1 as f64 / size.1 as f64 * viewport.lat_span;
    MapViewport {
        center_lat: (viewport.center_lat + dlat).clamp(-MAX_MAP_LAT, MAX_MAP_LAT),
        center_lon: normalize_lon(viewport.center_lon - dlon),
        ..*viewport
    }
}

/// 依据当前纬度跨度决定显示哪些城市等级：视窗越窄显示越多小城镇。
pub fn should_show_city(rank: u8, lat_span: f64) -> bool {
    let max_rank = if !lat_span.is_finite() {
        2
    } else if lat_span >= 30.0 {
        0
    } else if lat_span >= 12.0 {
        2
    } else if lat_span >= 6.0 {
        3
    } else if lat_span >= 2.5 {
        4
    } else if lat_span >= 1.0 {
        6
    } else if lat_span >= 0.35 {
        8
    } else {
        10
    };
    rank <= max_rank
}

/// 缩放过远时隐藏省/州边界，避免线条过密。
pub fn should_show_admin1(lat_span: f64) -> bool {
    lat_span.is_finite() && lat_span <= 45.0
}

/// 返回归一化坐标 (x, y)，左上为 (0, 0)、右下为 (1, 1)。
pub fn project_normalized(viewport: &MapViewport, lat: f64, lon: f64) -> (f32, f32) {
    let wrapped = wrap_lon_near(lon, viewport.center_lon);
    let x = ((wrapped - viewport.min_lon()) / viewport.lon_span) as f32;
    let y = ((viewport.max_lat() - lat) / viewport.lat_span) as f32;
    (x, y)
}

/// 经纬网格线间隔（度）：视窗越窄网格越密。
pub fn graticule_step(span: f64) -> f64 {
    if !span.is_finite() || span <= 0.0 {
        return 1.0;
    }
    if span <= 1.0 {
        0.2
    } else if span <= 3.0 {
        0.5
    } else if span <= 8.0 {
        1.0
    } else if span <= 20.0 {
        2.0
    } else if span <= 45.0 {
        5.0
    } else if span <= 90.0 {
        10.0
    } else if span <= 180.0 {
        20.0
    } else {
        30.0
    }
}

/// 查询 ISO 代码对应的本地化国家名；中文缺失时退回英文名。
pub fn country_display_name(code: &str, zh: bool) -> Option<&'static str> {
    let code = code.trim();
    if code.is_empty() {
        return None;
    }
    COUNTRY_NAMES
        .iter()
        .find(|(iso, _, _)| iso.eq_ignore_ascii_case(code))
        .map(|(_, name_zh, name_en)| {
            if zh && !name_zh.is_empty() {
                *name_zh
            } else {
                *name_en
            }
        })
}

fn cross(ax: f64, ay: f64, bx: f64, by: f64, cx: f64, cy: f64) -> f64 {
    (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
}

fn point_in_triangle(p: (f64, f64), a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> bool {
    let eps = 1e-12;
    cross(a.0, a.1, b.0, b.1, p.0, p.1) > eps
        && cross(b.0, b.1, c.0, c.1, p.0, p.1) > eps
        && cross(c.0, c.1, a.0, a.1, p.0, p.1) > eps
}

/// 耳切法三角剖分；返回引用输入点下标的三角形列表。
/// 输入可为凹多边形、任意绕向；重复点、退化环返回空或回退扇形。
pub fn ear_clip(points: &[(f64, f64)]) -> Vec<[u32; 3]> {
    if points.len() < 3 {
        return Vec::new();
    }
    let mut order: Vec<usize> = Vec::with_capacity(points.len());
    for (index, point) in points.iter().enumerate() {
        if let Some(&last) = order.last() {
            let prev = points[last];
            if (point.0 - prev.0).abs() < 1e-9 && (point.1 - prev.1).abs() < 1e-9 {
                continue;
            }
        }
        order.push(index);
    }
    while order.len() > 1 {
        let first = points[order[0]];
        let last = points[*order.last().unwrap()];
        if (first.0 - last.0).abs() < 1e-9 && (first.1 - last.1).abs() < 1e-9 {
            order.pop();
        } else {
            break;
        }
    }
    if order.len() < 3 {
        return Vec::new();
    }
    let mut area = 0.0;
    for index in 0..order.len() {
        let a = points[order[index]];
        let b = points[order[(index + 1) % order.len()]];
        area += a.0 * b.1 - b.0 * a.1;
    }
    if area.abs() < 1e-12 {
        return Vec::new();
    }
    if area < 0.0 {
        order.reverse();
    }
    let mut triangles = Vec::with_capacity(order.len().saturating_sub(2));
    let mut guard = order.len() * order.len() + 32;
    while order.len() > 3 && guard > 0 {
        guard -= 1;
        let len = order.len();
        let mut reflex_positions = Vec::new();
        for position in 0..len {
            let prev = points[order[(position + len - 1) % len]];
            let current = points[order[position]];
            let next = points[order[(position + 1) % len]];
            if cross(prev.0, prev.1, current.0, current.1, next.0, next.1) < -1e-12 {
                reflex_positions.push(position);
            }
        }
        let mut clipped = false;
        for index in 0..len {
            let prev_index = (index + len - 1) % len;
            let next_index = (index + 1) % len;
            let prev = points[order[prev_index]];
            let current = points[order[index]];
            let next = points[order[next_index]];
            if cross(prev.0, prev.1, current.0, current.1, next.0, next.1) <= 1e-12 {
                continue;
            }
            // 凹多边形中只有凹顶点可能落在耳朵三角形内，只检测这些候选。
            let mut contains = false;
            for &other in &reflex_positions {
                if other == prev_index || other == index || other == next_index {
                    continue;
                }
                if point_in_triangle(points[order[other]], prev, current, next) {
                    contains = true;
                    break;
                }
            }
            if contains {
                continue;
            }
            triangles.push([
                order[prev_index] as u32,
                order[index] as u32,
                order[next_index] as u32,
            ]);
            order.remove(index);
            clipped = true;
            break;
        }
        if clipped {
            continue;
        }
        let mut removed_collinear = false;
        for index in 0..len {
            let prev = points[order[(index + len - 1) % len]];
            let current = points[order[index]];
            let next = points[order[(index + 1) % len]];
            if cross(prev.0, prev.1, current.0, current.1, next.0, next.1).abs() <= 1e-12 {
                order.remove(index);
                removed_collinear = true;
                break;
            }
        }
        if !removed_collinear {
            for index in 1..order.len() - 1 {
                triangles.push([
                    order[0] as u32,
                    order[index] as u32,
                    order[index + 1] as u32,
                ]);
            }
            return triangles;
        }
    }
    if order.len() == 3 {
        triangles.push([order[0] as u32, order[1] as u32, order[2] as u32]);
    }
    triangles
}

#[derive(Debug, Clone, Copy)]
struct Bounds {
    min_lon: f64,
    max_lon: f64,
    min_lat: f64,
    max_lat: f64,
}

struct PolygonShape {
    points: &'static [(i16, i16)],
    triangles: Vec<[u32; 3]>,
}

struct CountryShape {
    bounds: Bounds,
    polygons: Vec<PolygonShape>,
}

fn world_index() -> &'static [CountryShape] {
    static INDEX: OnceLock<Vec<CountryShape>> = OnceLock::new();
    INDEX.get_or_init(|| {
        COUNTRIES
            .iter()
            .map(|country| {
                let mut min_lon = f64::INFINITY;
                let mut max_lon = f64::NEG_INFINITY;
                let mut min_lat = f64::INFINITY;
                let mut max_lat = f64::NEG_INFINITY;
                let polygons = country
                    .polygons
                    .iter()
                    .filter_map(|ring| {
                        let points: Vec<(f64, f64)> = ring
                            .iter()
                            .map(|&(lon, lat)| (lon as f64 / 100.0, lat as f64 / 100.0))
                            .collect();
                        if points.len() < 3 {
                            return None;
                        }
                        for &(lon, lat) in &points {
                            min_lon = min_lon.min(lon);
                            max_lon = max_lon.max(lon);
                            min_lat = min_lat.min(lat);
                            max_lat = max_lat.max(lat);
                        }
                        let triangles = ear_clip(&points);
                        Some(PolygonShape {
                            points: ring,
                            triangles,
                        })
                    })
                    .collect();
                CountryShape {
                    bounds: Bounds {
                        min_lon,
                        max_lon,
                        min_lat,
                        max_lat,
                    },
                    polygons,
                }
            })
            .collect()
    })
}

fn lonlat_bounds_visible(
    min_lon: f64,
    max_lon: f64,
    min_lat: f64,
    max_lat: f64,
    viewport: &MapViewport,
) -> bool {
    if max_lat < viewport.min_lat() || min_lat > viewport.max_lat() {
        return false;
    }
    let view_min = viewport.min_lon();
    let view_max = viewport.max_lon();
    [-360.0, 0.0, 360.0]
        .iter()
        .any(|&shift| max_lon + shift >= view_min && min_lon + shift <= view_max)
}

fn country_visible(bounds: &Bounds, viewport: &MapViewport) -> bool {
    lonlat_bounds_visible(
        bounds.min_lon,
        bounds.max_lon,
        bounds.min_lat,
        bounds.max_lat,
        viewport,
    )
}

fn detail_bounds_visible(bounds: &DetailBounds, viewport: &MapViewport) -> bool {
    lonlat_bounds_visible(
        bounds.min_lon,
        bounds.max_lon,
        bounds.min_lat,
        bounds.max_lat,
        viewport,
    )
}

fn to_screen(rect: Rect, viewport: &MapViewport, lat: f64, lon: f64) -> Pos2 {
    let (x, y) = project_normalized(viewport, lat, lon);
    Pos2::new(
        rect.left() + x * rect.width(),
        rect.top() + y * rect.height(),
    )
}

fn near_point(point: Pos2, center: Pos2, dx: f32, dy: f32) -> bool {
    (point.x - center.x).abs() < dx && (point.y - center.y).abs() < dy
}

fn any_point_near_rect(points: &[Pos2], rect: Rect, margin: f32) -> bool {
    let Some(first) = points.first().copied() else {
        return false;
    };
    let (mut min_x, mut max_x, mut min_y, mut max_y) = (first.x, first.x, first.y, first.y);
    for point in points {
        min_x = min_x.min(point.x);
        max_x = max_x.max(point.x);
        min_y = min_y.min(point.y);
        max_y = max_y.max(point.y);
    }
    !(max_x < rect.left() - margin
        || min_x > rect.right() + margin
        || max_y < rect.top() - margin
        || min_y > rect.bottom() + margin)
}

fn draw_admin1_borders(
    painter: &egui::Painter,
    rect: Rect,
    viewport: &MapViewport,
    palette: &Palette,
) {
    if !should_show_admin1(viewport.lat_span) {
        return;
    }
    let stroke = Stroke::new(0.8, palette.border);
    for ring in &detail_map().rings {
        if !detail_bounds_visible(&ring.bounds, viewport) {
            continue;
        }
        let points: Vec<Pos2> = ring
            .points
            .iter()
            .map(|&(lon, lat)| {
                to_screen(rect, viewport, lat as f64 / 100.0, lon as f64 / 100.0)
            })
            .collect();
        if !any_point_near_rect(&points, rect, 2.0) {
            continue;
        }
        painter.add(Shape::closed_line(points, stroke));
    }
}

fn draw_places(
    painter: &egui::Painter,
    rect: Rect,
    viewport: &MapViewport,
    palette: &Palette,
    zh: bool,
    marker: Pos2,
    placed: &mut Vec<Rect>,
) {
    let font_normal = FontId::proportional(10.0);
    let font_capital = FontId::proportional(11.0);
    for city in &detail_map().cities {
        if !should_show_city(city.rank, viewport.lat_span) {
            continue;
        }
        let pos = to_screen(rect, viewport, city.lat, city.lon);
        if pos.x < rect.left() + 4.0
            || pos.x > rect.right() - 4.0
            || pos.y < rect.top() + 4.0
            || pos.y > rect.bottom() - 4.0
        {
            continue;
        }
        if near_point(pos, marker, 30.0, 22.0) {
            continue;
        }
        let dot_radius = if city.capital { 2.4 } else { 1.7 };
        let dot_color = if city.capital {
            palette.accent
        } else {
            palette.text3
        };
        painter.circle_filled(pos, dot_radius, dot_color);
        let name = if zh && !city.name_zh.is_empty() {
            city.name_zh.as_str()
        } else if !city.name_en.is_empty() {
            city.name_en.as_str()
        } else {
            city.name_zh.as_str()
        };
        if name.is_empty() {
            continue;
        }
        let color = if city.capital {
            palette.text
        } else {
            palette.text2
        };
        let font = if city.capital {
            font_capital.clone()
        } else {
            font_normal.clone()
        };
        let galley = painter.layout_no_wrap(name.to_string(), font, color);
        let label_pos = Pos2::new(pos.x + dot_radius + 2.5, pos.y - galley.size().y / 2.0);
        let label_rect = Rect::from_min_size(label_pos, galley.size());
        if label_rect.right() > rect.right() - 4.0
            || label_rect.bottom() > rect.bottom() - 4.0
        {
            continue;
        }
        if placed
            .iter()
            .any(|existing| existing.expand(2.0).intersects(label_rect))
        {
            continue;
        }
        placed.push(label_rect);
        painter.galley(label_pos, galley, color);
    }
}

/// 在 `rect` 内绘制以 `viewport` 为中心的离线矢量地图与定位标记。
#[allow(clippy::too_many_arguments)]
pub fn paint_map(
    painter: &egui::Painter,
    rect: Rect,
    viewport: &MapViewport,
    marker_lat: f64,
    marker_lon: f64,
    zh: bool,
    marker_label: &str,
    palette: &Palette,
) {
    let painter = painter.with_clip_rect(rect);
    painter.rect_filled(rect, CornerRadius::same(6), palette.accent_bg);
    if rect.width() <= 4.0 || rect.height() <= 4.0 {
        return;
    }
    let viewport = *viewport;

    // 经纬网格
    let lon_step = graticule_step(viewport.lon_span);
    let lat_step = graticule_step(viewport.lat_span);
    let grid_stroke = Stroke::new(1.0, palette.rowline);
    let mut lon = (viewport.min_lon() / lon_step).ceil() * lon_step;
    while lon <= viewport.max_lon() + 1e-6 {
        let x = rect.left()
            + ((lon - viewport.min_lon()) / viewport.lon_span) as f32 * rect.width();
        painter.line_segment(
            [Pos2::new(x, rect.top()), Pos2::new(x, rect.bottom())],
            grid_stroke,
        );
        lon += lon_step;
    }
    let mut lat = (viewport.min_lat() / lat_step).ceil() * lat_step;
    while lat <= viewport.max_lat() + 1e-6 {
        let y = rect.top()
            + ((viewport.max_lat() - lat) / viewport.lat_span) as f32 * rect.height();
        painter.line_segment(
            [Pos2::new(rect.left(), y), Pos2::new(rect.right(), y)],
            grid_stroke,
        );
        lat += lat_step;
    }

    // 陆地与国界
    let border_stroke = Stroke::new(1.0, palette.border_strong);
    let land = palette.panel;
    let mut visible_marks: Vec<(f64, f64, &'static str)> = Vec::new();
    let index = world_index();
    for (country_index, country) in index.iter().enumerate() {
        if !country_visible(&country.bounds, &viewport) {
            continue;
        }
        let meta = &COUNTRIES[country_index];
        let mut any_visible = false;
        for polygon in &country.polygons {
            let screen: Vec<Pos2> = polygon
                .points
                .iter()
                .map(|&(lon, lat)| {
                    to_screen(rect, &viewport, lat as f64 / 100.0, lon as f64 / 100.0)
                })
                .collect();
            if !any_point_near_rect(&screen, rect, 2.0) {
                continue;
            }
            any_visible = true;
            if !polygon.triangles.is_empty() {
                let mut mesh = egui::Mesh::default();
                mesh.reserve_triangles(polygon.triangles.len());
                for triangle in &polygon.triangles {
                    let base = mesh.vertices.len() as u32;
                    for &point_index in triangle {
                        let point = screen[point_index as usize];
                        mesh.colored_vertex(point, land);
                    }
                    mesh.add_triangle(base, base + 1, base + 2);
                }
                painter.add(Shape::mesh(mesh));
            }
            painter.add(Shape::closed_line(screen, border_stroke));
        }
        if any_visible {
            let name = if zh && !meta.name_zh.is_empty() {
                meta.name_zh
            } else {
                meta.name_en
            };
            if !name.is_empty() && meta.label_rank <= 6 {
                visible_marks.push((meta.label_lon as f64, meta.label_lat as f64, name));
            }
        }
    }

    let marker = to_screen(rect, &viewport, marker_lat, marker_lon);
    let mut placed: Vec<Rect> = Vec::new();

    // 省/州边界
    draw_admin1_borders(&painter, rect, &viewport, palette);

    // 国家名标签（视窗足够大时显示并参与避让）
    if viewport.lat_span >= 6.0 {
        let label_color = palette.text2;
        for (lon, lat, name) in visible_marks {
            let pos = to_screen(rect, &viewport, lat, lon);
            if !rect.contains(pos) || near_point(pos, marker, 46.0, 26.0) {
                continue;
            }
            let galley = painter.layout_no_wrap(
                name.to_string(),
                FontId::proportional(11.0),
                label_color,
            );
            let label_pos = Pos2::new(
                pos.x - galley.size().x / 2.0,
                pos.y - galley.size().y / 2.0,
            );
            let label_rect = Rect::from_min_size(label_pos, galley.size());
            if label_rect.left() < rect.left() + 4.0
                || label_rect.right() > rect.right() - 4.0
                || label_rect.top() < rect.top() + 4.0
                || label_rect.bottom() > rect.bottom() - 4.0
            {
                continue;
            }
            if placed
                .iter()
                .any(|existing| existing.expand(2.0).intersects(label_rect))
            {
                continue;
            }
            placed.push(label_rect);
            painter.galley(label_pos, galley, label_color);
        }
    }

    // 城市点位与标签
    draw_places(&painter, rect, &viewport, palette, zh, marker, &mut placed);

    // 定位点
    painter.circle_filled(marker, 9.0, palette.accent.gamma_multiply(0.25));
    painter.circle_filled(marker, 5.5, palette.accent);
    painter.circle_filled(marker, 2.0, Color32::WHITE);

    let label_text = marker_label.trim();
    if !label_text.is_empty() {
        let galley = painter.layout_no_wrap(
            label_text.to_string(),
            FontId::proportional(12.0),
            palette.text,
        );
        let pad = Vec2::new(8.0, 4.0);
        let size = galley.size() + pad * 2.0;
        let mut x = marker.x + 14.0;
        if x + size.x > rect.right() - 6.0 {
            x = marker.x - 14.0 - size.x;
        }
        x = x.clamp(
            rect.left() + 6.0,
            (rect.right() - size.x - 6.0).max(rect.left() + 6.0),
        );
        let y = (marker.y - size.y / 2.0).clamp(
            rect.top() + 6.0,
            (rect.bottom() - size.y - 6.0).max(rect.top() + 6.0),
        );
        let box_rect = Rect::from_min_size(Pos2::new(x, y), size);
        painter.rect_filled(box_rect, CornerRadius::same(4), palette.panel);
        painter.rect_stroke(
            box_rect,
            CornerRadius::same(4),
            Stroke::new(1.0, palette.border_strong),
            egui::StrokeKind::Inside,
        );
        painter.galley(box_rect.min + pad, galley, palette.text);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn triangle_area(a: (f64, f64), b: (f64, f64), c: (f64, f64)) -> f64 {
        ((b.0 - a.0) * (c.1 - a.1) - (b.1 - a.1) * (c.0 - a.0)).abs() / 2.0
    }

    fn polygon_area(points: &[(f64, f64)]) -> f64 {
        let mut area = 0.0;
        for index in 0..points.len() {
            let a = points[index];
            let b = points[(index + 1) % points.len()];
            area += a.0 * b.1 - b.0 * a.1;
        }
        area.abs() / 2.0
    }

    #[test]
    fn viewport_centers_and_preserves_aspect() {
        let view = choose_viewport(1.29, 103.85, 2.0);
        assert!((view.center_lat - 1.29).abs() < 1e-9);
        assert!((view.center_lon - 103.85).abs() < 1e-9);
        assert_eq!(view.lat_span, MAP_BASE_LAT_SPAN_DEG);
        let expected_lon_span =
            MAP_BASE_LAT_SPAN_DEG * 2.0 / 1.29_f64.to_radians().cos();
        assert!((view.lon_span - expected_lon_span).abs() < 1e-6);
        assert!(view.min_lon() < 103.85 && view.max_lon() > 103.85);
        assert!(view.min_lat() < 1.29 && view.max_lat() > 1.29);
    }

    #[test]
    fn viewport_compensates_high_latitude_and_caps_world_width() {
        let high = choose_viewport(60.0, 10.0, 2.0);
        assert!((high.lat_span - MAP_BASE_LAT_SPAN_DEG).abs() < 1e-9);
        // cos(60°) = 0.5，经度跨度翻倍
        assert!((high.lon_span - MAP_BASE_LAT_SPAN_DEG * 2.0 / 0.5).abs() < 1e-6);

        let polar = choose_viewport(89.0, 0.0, 10.0);
        assert!(polar.center_lat <= MAX_MAP_LAT + 1e-9);
        assert!(polar.lon_span <= 360.0 + 1e-9);
        assert!(polar.lat_span >= 1.0);

        let fallback = choose_viewport(f64::NAN, f64::INFINITY, f32::NAN);
        assert_eq!(fallback.center_lat, 0.0);
        assert_eq!(fallback.center_lon, 0.0);
        assert!(fallback.lon_span >= 1.0 && fallback.lat_span >= 1.0);
    }

    #[test]
    fn projection_maps_center_and_directions() {
        let view = choose_viewport(1.29, 103.85, 2.0);
        let (cx, cy) = project_normalized(&view, 1.29, 103.85);
        assert!((cx - 0.5).abs() < 1e-3);
        assert!((cy - 0.5).abs() < 1e-3);

        let (nx, ny) = project_normalized(&view, 5.0, 103.85);
        assert!(nx > 0.49 && nx < 0.51);
        assert!(ny < 0.5, "北侧应更靠上");
        let (ex, _) = project_normalized(&view, 1.29, 110.0);
        assert!(ex > 0.5, "东侧应更靠右");
    }

    #[test]
    fn zoom_viewport_scales_and_clamps_spans() {
        let view = choose_viewport(1.29, 103.85, 2.0);
        let zoomed = zoom_viewport(&view, 0.5);
        assert_eq!(zoomed.center_lat, view.center_lat);
        assert_eq!(zoomed.center_lon, view.center_lon);
        assert!((zoomed.lat_span - view.lat_span * 0.5).abs() < 1e-9);
        assert!((zoomed.lon_span - view.lon_span * 0.5).abs() < 1e-9);

        let deepest = zoom_viewport(&view, 1e-6);
        assert_eq!(deepest.lat_span, MIN_MAP_LAT_SPAN);
        assert!(deepest.lon_span > 0.0);

        let widest = zoom_viewport(&view, 1e6);
        assert_eq!(widest.lat_span, MAX_MAP_LAT_SPAN);
        assert!(widest.lon_span <= 360.0);

        let invalid = zoom_viewport(&view, f64::NAN);
        assert_eq!(invalid.lat_span, view.lat_span);
        assert_eq!(invalid.lon_span, view.lon_span);
    }

    #[test]
    fn pan_viewport_follows_drag_and_wraps_longitude() {
        let view = choose_viewport(1.29, 103.85, 2.0);
        let dragged = pan_viewport(&view, (100.0, 0.0), (1000.0, 500.0));
        assert!((dragged.center_lon - (103.85 - view.lon_span * 0.1)).abs() < 1e-9);
        assert_eq!(dragged.center_lat, view.center_lat);

        let dragged_down = pan_viewport(&view, (0.0, 50.0), (1000.0, 500.0));
        assert!((dragged_down.center_lat - (view.center_lat + view.lat_span * 0.1)).abs() < 1e-9);

        let clamped = pan_viewport(&view, (0.0, 1e6), (1000.0, 500.0));
        assert!((clamped.center_lat - MAX_MAP_LAT).abs() < 1e-9);

        let near_dateline = MapViewport {
            center_lon: 179.5,
            ..view
        };
        let wrapped = pan_viewport(&near_dateline, (-100.0, 0.0), (1000.0, 500.0));
        assert!(wrapped.center_lon < 0.0 && wrapped.center_lon >= -180.0);

        let invalid = pan_viewport(&view, (10.0, 10.0), (0.0, 500.0));
        assert_eq!(invalid, view);
    }

    #[test]
    fn city_visibility_scales_with_zoom() {
        assert!(should_show_city(0, 18.0));
        assert!(should_show_city(2, 18.0));
        assert!(!should_show_city(3, 18.0));
        assert!(should_show_city(3, 7.0));
        assert!(!should_show_city(4, 7.0));
        assert!(should_show_city(4, 3.0));
        assert!(should_show_city(6, 1.5));
        assert!(!should_show_city(7, 1.5));
        assert!(should_show_city(7, 0.8));
        assert!(should_show_city(8, 0.8));
        assert!(!should_show_city(9, 0.8));
        assert!(should_show_city(8, 0.5));
        assert!(should_show_city(9, 0.2));
        assert!(should_show_city(10, 0.2));
        assert!(!should_show_city(2, 40.0));
        assert!(should_show_city(0, 40.0));
        assert!(should_show_city(2, f64::NAN));
    }

    #[test]
    fn admin1_visibility_limits_zoom_out() {
        assert!(should_show_admin1(18.0));
        assert!(should_show_admin1(45.0));
        assert!(!should_show_admin1(45.5));
        assert!(!should_show_admin1(60.0));
        assert!(!should_show_admin1(f64::NAN));
    }

    #[test]
    fn longitude_wrapping_handles_antimeridian() {
        assert!((normalize_lon(190.0) - (-170.0)).abs() < 1e-9);
        assert!((normalize_lon(-190.0) - 170.0).abs() < 1e-9);
        assert!((wrap_lon_near(-179.0, 179.0) - 181.0).abs() < 1e-9);
        assert!((wrap_lon_near(179.0, -179.0) - (-181.0)).abs() < 1e-9);

        let view = choose_viewport(0.0, 179.5, 1.5);
        let (west_x, _) = project_normalized(&view, 0.0, -179.0);
        // -179 相当于 181，应位于中心 179.5 的东侧
        assert!(west_x > 0.5);
    }

    #[test]
    fn graticule_step_grows_with_span() {
        assert!(graticule_step(0.5) > 0.0);
        let spans = [0.5, 2.0, 5.0, 15.0, 30.0, 60.0, 120.0, 400.0];
        for pair in spans.windows(2) {
            assert!(graticule_step(pair[1]) >= graticule_step(pair[0]));
        }
        assert!(graticule_step(f64::NAN) > 0.0);
        assert!(graticule_step(-5.0) > 0.0);
    }

    #[test]
    fn ear_clip_triangulates_square_and_concave_polygon() {
        let square = [(0.0, 0.0), (2.0, 0.0), (2.0, 2.0), (0.0, 2.0)];
        let triangles = ear_clip(&square);
        assert_eq!(triangles.len(), 2);
        let area: f64 = triangles
            .iter()
            .map(|[a, b, c]| {
                triangle_area(
                    square[*a as usize],
                    square[*b as usize],
                    square[*c as usize],
                )
            })
            .sum();
        assert!((area - 4.0).abs() < 1e-9);

        // L 形凹多边形
        let l_shape = [
            (0.0, 0.0),
            (3.0, 0.0),
            (3.0, 1.0),
            (1.0, 1.0),
            (1.0, 3.0),
            (0.0, 3.0),
        ];
        let triangles = ear_clip(&l_shape);
        assert_eq!(triangles.len(), 4);
        let area: f64 = triangles
            .iter()
            .map(|[a, b, c]| {
                triangle_area(
                    l_shape[*a as usize],
                    l_shape[*b as usize],
                    l_shape[*c as usize],
                )
            })
            .sum();
        assert!((area - polygon_area(&l_shape)).abs() < 1e-9);
    }

    #[test]
    fn ear_clip_accepts_reversed_and_closed_rings() {
        let cw = [(0.0, 0.0), (0.0, 2.0), (2.0, 2.0), (2.0, 0.0)];
        assert_eq!(ear_clip(&cw).len(), 2);

        let closed = [
            (0.0, 0.0),
            (2.0, 0.0),
            (2.0, 2.0),
            (0.0, 2.0),
            (0.0, 0.0),
        ];
        assert_eq!(ear_clip(&closed).len(), 2);
    }

    #[test]
    fn ear_clip_rejects_degenerate_inputs() {
        assert!(ear_clip(&[]).is_empty());
        assert!(ear_clip(&[(0.0, 0.0), (1.0, 1.0)]).is_empty());
        assert!(ear_clip(&[(0.0, 0.0), (1.0, 0.0), (2.0, 0.0)]).is_empty());
        assert!(ear_clip(&[(0.0, 0.0), (0.0, 0.0), (0.0, 0.0)]).is_empty());
    }

    #[test]
    fn country_names_localize_and_fallback() {
        assert_eq!(country_display_name("SG", true), Some("新加坡"));
        assert_eq!(country_display_name("sg", false), Some("Singapore"));
        assert_eq!(country_display_name("CN", true), Some("中华人民共和国"));
        assert_eq!(country_display_name("", true), None);
        assert_eq!(country_display_name("ZZ", true), None);
    }

    #[test]
    fn world_index_triangulates_all_countries_including_singapore() {
        let index = world_index();
        assert_eq!(index.len(), COUNTRIES.len());
        let sg_index = COUNTRIES
            .iter()
            .position(|country| country.code == "SG")
            .unwrap();
        let sg = &index[sg_index];
        assert!(!sg.polygons.is_empty());
        assert!(sg.polygons.iter().all(|polygon| !polygon.triangles.is_empty()));
        let total_triangles: usize = index
            .iter()
            .flat_map(|country| country.polygons.iter())
            .map(|polygon| polygon.triangles.len())
            .sum();
        assert!(total_triangles > 10_000);
    }

    #[test]
    fn generated_map_data_contains_singapore_and_valid_coordinates() {
        let sg = COUNTRIES
            .iter()
            .find(|country| country.code == "SG")
            .expect("Singapore must exist in offline map data");
        assert_eq!(sg.name_zh, "新加坡");
        assert!(!sg.polygons.is_empty());
        for country in COUNTRIES {
            for ring in country.polygons {
                assert!(ring.len() >= 3);
                for &(lon, lat) in *ring {
                    assert!((-18000..=18000).contains(&lon));
                    assert!((-9000..=9000).contains(&lat));
                }
            }
        }
    }
}
