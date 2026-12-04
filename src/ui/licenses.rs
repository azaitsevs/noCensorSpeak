use super::theme::{self, ButtonKind};
use eframe::egui::{self, scroll_area::ScrollBarVisibility, FontId, PointerButton, Ui};
use std::{collections::BTreeSet, sync::LazyLock};

static NOTICES: LazyLock<String> = LazyLock::new(|| {
    concat!(
        "noCensorSpeak · Source-Available\n",
        include_str!("../../LICENSE"),
        "\n\nЛицензии сторонних компонентов\n\n",
        include_str!("../../assets/ThirdPartyNotices.txt"),
    )
    .replace('\t', "    ")
});
static CHARACTERS: LazyLock<BTreeSet<char>> =
    LazyLock::new(|| NOTICES.chars().filter(|c| !c.is_control()).collect());

#[derive(Default)]
pub(super) struct Reader {
    columns: usize,
    rows: Vec<&'static str>,
    offset: f32,
    anchor: Option<f32>,
}

impl Reader {
    /// Returns true when the user goes back to the profile.
    pub(super) fn show(&mut self, ui: &mut Ui) -> bool {
        super::caption(ui, "Лицензии");
        let mut jump = self.rows.is_empty().then_some(0.0);
        let back = ui
            .horizontal_wrapped(|ui| {
                let back = theme::control(ui, "К профилю", ButtonKind::Secondary).clicked();
                if theme::control(ui, "В начало", ButtonKind::Quiet).clicked() {
                    jump = Some(0.0);
                }
                if theme::control(ui, "В конец", ButtonKind::Quiet).clicked() {
                    jump = Some(f32::MAX);
                }
                back
            })
            .inner;
        if back {
            return true;
        }

        let font = FontId::monospace(13.0);
        let scale = ui.ctx().pixels_per_point();
        let (cell, height) = ui.fonts(|fonts| {
            let width = CHARACTERS
                .iter()
                .map(|&ch| fonts.glyph_width(&font, ch))
                .fold(0.0, f32::max);
            ((width * scale).ceil() / scale, fonts.row_height(&font))
        });
        let style = &mut ui.spacing_mut().scroll;
        *style = egui::style::ScrollStyle::solid();
        style.bar_width = 12.0;
        style.handle_min_length = 32.0;
        style.foreground_color = true;
        let gutter = style.allocated_width();
        ui.spacing_mut().item_spacing.y = 2.0;
        let columns = ((ui.available_width() - gutter - 2.0) / cell)
            .floor()
            .max(1.0) as usize;
        if columns != self.columns {
            self.columns = columns;
            self.rows.clear();
            for line in NOTICES.lines() {
                wrap_line(crate::i18n::tr(line), columns, &mut self.rows);
            }
        }
        let viewport = ui.available_rect_before_wrap();
        if ui.rect_contains_pointer(viewport) {
            // Wheel input is already converted to logical points by egui. Apply it once:
            // buffered motion from an earlier notch must not resume after a toolbar jump.
            ui.input_mut(|input| {
                input.smooth_scroll_delta = if input.modifiers.command || input.modifiers.ctrl {
                    egui::Vec2::ZERO
                } else {
                    input.raw_scroll_delta
                };
            });
        }
        let pitch = height + ui.spacing().item_spacing.y;
        let total_height = pitch * self.rows.len() as f32 - ui.spacing().item_spacing.y;
        let delta = self.middle_scroll(ui, viewport);
        let mut area = egui::ScrollArea::vertical()
            .id_salt("license-notices")
            .auto_shrink([false, false])
            .animated(false)
            .scroll_bar_visibility(ScrollBarVisibility::AlwaysVisible);
        if let Some(offset) = jump.or_else(|| (delta != 0.0).then_some(self.offset + delta)) {
            area = area.vertical_scroll_offset(
                offset.clamp(0.0, (total_height - viewport.height()).max(0.0)),
            );
        }
        let result = area.show_viewport(ui, |ui, visible| {
            ui.set_min_height(total_height);
            let first = (visible.min.y / pitch).floor() as usize;
            let end = ((visible.max.y / pitch).ceil() as usize).min(self.rows.len());
            let origin = ui.max_rect().min;
            for index in first..end {
                let line = self.rows[index];
                if line.is_empty() {
                    continue;
                }
                // Anchor every row to the document, independent of which earlier rows are painted.
                let rect = egui::Rect::from_min_size(
                    origin + egui::vec2(0., index as f32 * pitch),
                    egui::vec2(ui.available_width(), height),
                );
                let mut row = ui.new_child(egui::UiBuilder::new().id_salt(index).max_rect(rect));
                let text = egui::RichText::new(line)
                    .font(font.clone())
                    .color(theme::TEXT);
                row.add(egui::Label::new(text).halign(egui::Align::Min).extend());
            }
        });
        self.offset = result.state.offset.y;
        false
    }

    fn middle_scroll(&mut self, ui: &Ui, viewport: egui::Rect) -> f32 {
        let delta = ui.input(|input| {
            let pointer = &input.pointer;
            let Some(pos) = pointer.hover_pos() else {
                self.anchor = None;
                return 0.0;
            };
            if !input.focused
                || input.key_pressed(egui::Key::Escape)
                || input.raw_scroll_delta.y != 0.0
                || pointer.button_pressed(PointerButton::Primary)
                || pointer.button_pressed(PointerButton::Secondary)
            {
                self.anchor = None;
            } else if pointer.button_pressed(PointerButton::Middle) && viewport.contains(pos) {
                self.anchor = if self.anchor.is_some() {
                    None
                } else {
                    Some(pos.y)
                };
            }
            let Some(anchor) = self.anchor else {
                return 0.0;
            };
            let distance = pos.y - anchor;
            if pointer.button_released(PointerButton::Middle) && distance.abs() > 5.0 {
                self.anchor = None;
                return 0.0;
            }
            distance.signum()
                * (distance.abs() - 5.0).clamp(0.0, 300.0)
                * 14.0
                * input.stable_dt.min(0.05)
        });
        if self.anchor.is_some() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::AllScroll);
            if delta != 0.0 {
                ui.ctx().request_repaint();
            }
        }
        delta
    }
}

// The embedded notices contain long URLs and unbroken identifiers. Prefer a word
// boundary, falling back to a character boundary. Keep the original whitespace.
fn wrap_line<'a>(mut line: &'a str, columns: usize, rows: &mut Vec<&'a str>) {
    while let Some((end, _)) = line.char_indices().nth(columns) {
        let prefix = &line[..end];
        let split = prefix
            .char_indices()
            .rev()
            .find(|&(index, ch)| ch.is_whitespace() && !prefix[..index].trim().is_empty())
            .map_or(end, |(index, ch)| index + ch.len_utf8());
        rows.push(&line[..split]);
        line = &line[split..];
    }
    rows.push(line);
}
