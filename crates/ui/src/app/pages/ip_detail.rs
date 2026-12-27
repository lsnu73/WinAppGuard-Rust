use super::super::*;
use crate::design::{self, Palette, ResponseTooltipExt as _};
use crate::ip_geo::{detail_rows, map, GeoInfo, GeoState};

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct IpDetailLayout {
    pub width: f32,
    pub scroll_height: f32,
}

/// 依据当前视口（主窗口或独立视口）计算详情弹窗尺寸，窗口变小时同步收缩，避免上下被裁切。
pub(crate) fn ip_detail_layout(viewport_width: f32, viewport_height: f32) -> IpDetailLayout {
    IpDetailLayout {
        width: (viewport_width - 48.0).clamp(360.0, 760.0),
        scroll_height: (viewport_height - 190.0).clamp(180.0, 560.0),
    }
}

impl WagApp {
    pub(crate) fn ip_detail_modal(&mut self, ui: &mut egui::Ui) {
        let Some(ip) = self.ip_detail.clone() else {
            return;
        };
        if !self.ip_ownership_enabled {
            self.ip_detail = None;
            self.ip_map_view = None;
            self.ip_detail_from_first_request = false;
            return;
        }
        let ownership = self.ip_ownership.lookup_or_enqueue(&ip);
        let geo = self.ip_geo.lookup_or_enqueue(&ip);
        let lang = self.lang;
        let dark = ui.visuals().dark_mode;
        let palette = design::palette(dark);
        let ctx = ui.ctx().clone();
        let viewport = ctx.content_rect().size();
        let layout = ip_detail_layout(viewport.x, viewport.y);
        let mut close = false;
        let mut map_view = self.ip_map_view.take();

        let modal = egui::Modal::new(egui::Id::unique("wag_ip_detail_modal"))
            .backdrop_color(egui::Color32::from_black_alpha(110))
            .frame(
                egui::Frame::new()
                    .fill(palette.panel)
                    .stroke(egui::Stroke::new(1.0, palette.border))
                    .inner_margin(egui::Margin::same(16))
                    .corner_radius(egui::CornerRadius::same(6)),
            )
            .show(&ctx, |ui| {
                render_ip_detail_content(
                    ui,
                    lang,
                    &ip,
                    ownership.as_ref(),
                    geo.as_ref(),
                    &mut map_view,
                    &mut close,
                    layout,
                );
            });
        if modal.should_close() || close {
            self.ip_detail = None;
            self.ip_map_view = None;
            self.ip_detail_from_first_request = false;
        } else {
            self.ip_map_view = map_view;
        }
    }

    pub(crate) fn ip_detail_window(&mut self, ctx: &egui::Context) {
        let Some(ip) = self.ip_detail.clone() else {
            self.ip_detail_from_first_request = false;
            return;
        };
        if !self.ip_ownership_enabled {
            self.ip_detail = None;
            self.ip_map_view = None;
            self.ip_detail_from_first_request = false;
            return;
        }
        let ownership = self.ip_ownership.lookup_or_enqueue(&ip);
        let geo = self.ip_geo.lookup_or_enqueue(&ip);
        let lang = self.lang;
        let viewport_id = egui::ViewportId::from_hash_of("wag_ip_detail_window");
        let title = lang.pick("WinAppGuard - IP 地理位置", "WinAppGuard - IP Geolocation");
        let builder = egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size([800.0, 680.0])
            .with_resizable(false)
            .with_always_on_top()
            .with_visible(true)
            .with_active(true);
        let mut close = false;
        let mut map_view = self.ip_map_view.take();
        let layout = ip_detail_layout(800.0, 680.0);
        ctx.show_viewport_immediate(viewport_id, builder, |ui, _class| {
            if ui.input(|i| i.viewport().close_requested()) {
                close = true;
            }
            let palette = design::palette(ui.visuals().dark_mode);
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::new()
                        .fill(palette.panel)
                        .inner_margin(egui::Margin::same(16)),
                )
                .show(ui, |ui| {
                    render_ip_detail_content(
                        ui,
                        lang,
                        &ip,
                        ownership.as_ref(),
                        geo.as_ref(),
                        &mut map_view,
                        &mut close,
                        layout,
                    );
                });
        });
        if close {
            self.ip_detail = None;
            self.ip_map_view = None;
            self.ip_detail_from_first_request = false;
        } else {
            self.ip_map_view = map_view;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn render_ip_detail_content(
    ui: &mut egui::Ui,
    lang: Lang,
    ip: &str,
    ownership: Option<&crate::ip_ownership::OwnershipInfo>,
    geo: Option<&GeoInfo>,
    map_view: &mut Option<(String, map::MapViewport)>,
    close: &mut bool,
    layout: IpDetailLayout,
) {
    let zh = lang == Lang::Zh;
    ui.set_width(layout.width);
    ui.horizontal(|ui| {
        ui.label(design::title(if zh {
            "IP 地理位置"
        } else {
            "IP geolocation"
        }));
        ui.label(design::mono(ip.to_string()).color(design::pal(ui).accent));
        ui.with_layout(
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                if modal_close_icon(ui, lang.pick("关闭", "Close")).clicked() {
                    *close = true;
                }
            },
        );
    });
    ui.add_space(10.0);
    egui::ScrollArea::vertical()
        .id_salt("wag_ip_detail_scroll")
        .max_height(layout.scroll_height)
        .show(ui, |ui| {
            render_basic_info(ui, lang, zh, ip, ownership, geo);
            ui.add_space(12.0);
            render_location_map(ui, lang, zh, ip, geo, map_view);
        });
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        ui.label(
            design::muted(if zh {
                "数据来源：ipwho.is（地理位置/运营商） · whois.cymru.com（ASN/网段） · 地图由本地 Natural Earth 数据绘制"
            } else {
                "Sources: ipwho.is (location/ISP) · whois.cymru.com (ASN/prefix) · map rendered locally from Natural Earth data"
            })
            .color(design::pal(ui).text3),
        );
        ui.with_layout(
            egui::Layout::right_to_left(egui::Align::Center),
            |ui| {
                if design::button(ui, lang.pick("关闭", "Close")).clicked() {
                    *close = true;
                }
            },
        );
    });
}

fn modal_close_icon(ui: &mut egui::Ui, tooltip: &str) -> egui::Response {
    let color = design::pal(ui).text2;
    ui.add(
        egui::Button::new(egui::RichText::new("×").size(20.0).color(color))
            .frame(false)
            .min_size(egui::Vec2::new(28.0, 28.0)),
    )
    .hover_tip(tooltip)
}

fn status_chip_text(
    zh: bool,
    ownership: Option<&crate::ip_ownership::OwnershipInfo>,
    geo: Option<&GeoInfo>,
) -> (&'static str, design::Tone) {
    let local = ownership.is_some_and(|info| {
        info.state == crate::ip_ownership::OwnershipState::LocalOnly
    }) || geo.is_some_and(|info| info.state == GeoState::LocalOnly);
    if local {
        return (if zh { "本机地址" } else { "Local" }, design::Tone::Mute);
    }
    let geo_known = geo.is_some_and(|info| info.state == GeoState::Known);
    let geo_failed = geo.is_some_and(|info| info.state == GeoState::Failed);
    let ownership_known = ownership.is_some_and(|info| {
        info.state == crate::ip_ownership::OwnershipState::Known
    });
    if geo_known {
        (if zh { "查询完成" } else { "Ready" }, design::Tone::Ok)
    } else if geo_failed && ownership_known {
        (
            if zh { "地理位置失败" } else { "Location failed" },
            design::Tone::Warn,
        )
    } else if geo_failed {
        (
            if zh { "查询失败" } else { "Lookup failed" },
            design::Tone::Bad,
        )
    } else {
        (
            if zh { "查询中…" } else { "Looking up…" },
            design::Tone::Info,
        )
    }
}

fn render_basic_info(
    ui: &mut egui::Ui,
    lang: Lang,
    zh: bool,
    ip: &str,
    ownership: Option<&crate::ip_ownership::OwnershipInfo>,
    geo: Option<&GeoInfo>,
) {
    let palette = design::pal(ui);
    design::panel(ui, |ui| {
        design::panel_head(ui, lang.pick("基础信息", "Basic info"), |ui| {
            let (text, tone) = status_chip_text(zh, ownership, geo);
            design::chip(ui, text, tone);
        });
        design::panel_body(ui, |ui| {
            let rows = detail_rows(zh, ip, ownership, geo);
            let cell_width = ((ui.available_width() - 12.0) / 2.0).max(160.0);
            for chunk in rows.chunks(2) {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 12.0;
                    for (label, value) in chunk {
                        info_cell(ui, cell_width, label, value, &palette);
                    }
                });
                ui.add_space(10.0);
            }
        });
    });
}

fn info_cell(
    ui: &mut egui::Ui,
    width: f32,
    label: &str,
    value: &str,
    palette: &Palette,
) {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(width, 54.0), egui::Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, egui::CornerRadius::same(6), palette.canvas);
    painter.rect_stroke(
        rect,
        egui::CornerRadius::same(6),
        egui::Stroke::new(1.0, palette.border),
        egui::StrokeKind::Inside,
    );
    let label_galley = painter.layout_no_wrap(
        label.to_string(),
        egui::FontId::proportional(12.5),
        palette.text2,
    );
    let label_pos = egui::pos2(rect.left() + 14.0, rect.center().y - label_galley.size().y / 2.0);
    let label_width = label_galley.size().x;
    painter.galley(label_pos, label_galley, palette.text2);

    let value_rect = egui::Rect::from_min_max(
        egui::pos2(rect.left() + 14.0 + label_width + 10.0, rect.top() + 4.0),
        egui::pos2(rect.right() - 14.0, rect.bottom() - 4.0),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .max_rect(value_rect)
            .layout(egui::Layout::right_to_left(egui::Align::Center)),
    );
    child
        .add(
            egui::Label::new(design::value(value.to_string()).color(palette.accent))
                .truncate()
                .show_tooltip_when_elided(false),
        )
        .hover_tip(value.to_string());
    response.hover_tip(value.to_string());
}

fn render_location_map(
    ui: &mut egui::Ui,
    lang: Lang,
    zh: bool,
    ip: &str,
    geo: Option<&GeoInfo>,
    map_view: &mut Option<(String, map::MapViewport)>,
) {
    let palette = design::pal(ui);
    design::panel(ui, |ui| {
        design::panel_head(ui, lang.pick("地理位置", "Location"), |ui| {
            ui.label(
                design::muted(lang.pick(
                    "离线矢量地图 · 滚轮缩放 · 拖拽平移 · 双击复位",
                    "Offline vector map · scroll to zoom · drag to pan · double-click to reset",
                ))
                .color(design::pal(ui).text3),
            );
        });
        design::panel_body(ui, |ui| {
            let (rect, response) = ui.allocate_exact_size(
                egui::vec2(ui.available_width(), 320.0),
                egui::Sense::click_and_drag(),
            );
            match geo {
                Some(info) if info.state == GeoState::Known => {
                    let aspect = rect.width() / rect.height();
                    let mut view = match map_view.take() {
                        Some((key, view)) if key == ip => view,
                        _ => map::choose_viewport(info.latitude, info.longitude, aspect),
                    };
                    if response.double_clicked() {
                        view = map::choose_viewport(info.latitude, info.longitude, aspect);
                    } else {
                        if response.dragged() {
                            let delta = response.drag_delta();
                            view = map::pan_viewport(
                                &view,
                                (delta.x, delta.y),
                                (rect.width(), rect.height()),
                            );
                        }
                        if response.hovered() {
                            let scroll_y = ui.input(|input| input.smooth_scroll_delta.y);
                            if scroll_y != 0.0 {
                                let exponent =
                                    (-scroll_y as f64 * 0.0015).clamp(-0.8, 0.8);
                                view = map::zoom_viewport(&view, exponent.exp());
                                // 悬停在地图上时消费滚轮，避免同时滚动弹窗内容。
                                ui.input_mut(|input| {
                                    input.smooth_scroll_delta = egui::Vec2::ZERO;
                                });
                            }
                        }
                    }
                    *map_view = Some((ip.to_string(), view));
                    let label = marker_label(info, zh);
                    map::paint_map(
                        ui.painter(),
                        rect,
                        &view,
                        info.latitude,
                        info.longitude,
                        zh,
                        &label,
                        &palette,
                    );
                    ui.painter().rect_stroke(
                        rect,
                        egui::CornerRadius::same(6),
                        egui::Stroke::new(1.0, palette.border),
                        egui::StrokeKind::Inside,
                    );
                    let cursor = if response.dragged() {
                        egui::CursorIcon::Grabbing
                    } else {
                        egui::CursorIcon::Grab
                    };
                    let _ = response.on_hover_cursor(cursor);
                }
                Some(info) if info.state == GeoState::LocalOnly => {
                    *map_view = None;
                    map_placeholder(
                        ui,
                        rect,
                        lang.pick(
                            "本机或局域网地址，不会显示地理位置。",
                            "Local or private address; no geolocation shown.",
                        ),
                        &palette,
                    );
                }
                Some(info) if info.state == GeoState::Failed => {
                    *map_view = None;
                    let text = if zh {
                        format!("地理位置查询失败：{}", info.detail)
                    } else {
                        format!("Location lookup failed: {}", info.detail)
                    };
                    map_placeholder(ui, rect, &text, &palette);
                }
                _ => {
                    *map_view = None;
                    map_placeholder(
                        ui,
                        rect,
                        lang.pick("正在查询地理位置…", "Looking up location…"),
                        &palette,
                    );
                }
            }
        });
    });
}

fn map_placeholder(ui: &mut egui::Ui, rect: egui::Rect, text: &str, palette: &Palette) {
    let painter = ui.painter().with_clip_rect(rect);
    painter.rect_filled(rect, egui::CornerRadius::same(6), palette.accent_bg);
    painter.rect_stroke(
        rect,
        egui::CornerRadius::same(6),
        egui::Stroke::new(1.0, palette.border),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        text,
        egui::FontId::proportional(13.0),
        palette.text2,
    );
}

fn marker_label(geo: &GeoInfo, zh: bool) -> String {
    let country = map::country_display_name(&geo.country_code, zh)
        .map(str::to_string)
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| geo.country.trim().to_string());
    let city = geo.city.trim();
    if city.is_empty() || city.eq_ignore_ascii_case(geo.country.trim()) {
        country
    } else if country.is_empty() {
        city.to_string()
    } else {
        format!("{city} · {country}")
    }
}

#[cfg(test)]
mod tests {
    use super::ip_detail_layout;

    #[test]
    fn layout_clamps_to_viewport_and_shrinks_with_window() {
        let large = ip_detail_layout(1180.0, 760.0);
        assert_eq!(large.width, 760.0);
        assert_eq!(large.scroll_height, 560.0);

        let small = ip_detail_layout(900.0, 600.0);
        assert_eq!(small.width, 760.0);
        assert!(small.scroll_height < large.scroll_height);
        assert_eq!(small.scroll_height, 410.0);

        let narrow = ip_detail_layout(560.0, 420.0);
        assert_eq!(narrow.width, 512.0);
        assert_eq!(narrow.scroll_height, 230.0);

        let tiny = ip_detail_layout(300.0, 200.0);
        assert_eq!(tiny.width, 360.0);
        assert_eq!(tiny.scroll_height, 180.0);
    }
}
