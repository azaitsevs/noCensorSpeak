#[cfg(windows)]
mod caption;
#[cfg(windows)]
pub(super) use caption::install as install_window_caption;

use super::{theme, App, NAME_WARNING};
use crate::network::valid_name;
use eframe::egui::{self, pos2, vec2, Align, Frame, Layout, Sense, Stroke, Ui};
use std::time::Instant;
use theme::{
    button, input, note, text, ButtonKind, CANVAS, CONTROL, EDGE, GUTTER, MAX_WIDTH, RADIUS,
    SECONDARY, SURFACE, TEXT,
};

pub(super) fn column(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    let width = ui.available_width().min(MAX_WIDTH);
    ui.vertical_centered(|ui| {
        ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.set_width(width);
            body(ui);
        });
    });
}

fn waveform(ui: &mut Ui) {
    let (r, _) = ui.allocate_exact_size(vec2(50.0, 28.0), Sense::hover());
    for (i, height) in [4., 8., 14., 22., 12., 26., 18., 9., 5.]
        .into_iter()
        .enumerate()
    {
        let x = r.left() + 2.0 + i as f32 * 5.5;
        let y = r.center().y;
        ui.painter().line_segment(
            [pos2(x, y - height / 2.), pos2(x, y + height / 2.)],
            Stroke::new(2.5, egui::Color32::from_rgb(84, 134, 236)),
        );
    }
}

impl App {
    pub(super) fn home_screen(&mut self, ctx: &egui::Context) {
        egui::CentralPanel::default()
            .frame(Frame::NONE.fill(CANVAS))
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("home-form")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        Frame::NONE.inner_margin(GUTTER).show(ui, |ui| {
                            column(ui, |ui| self.home_form(ui));
                        });
                    });
            });
    }

    fn home_form(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            ui.label(text("Голосовые комнаты", 26., true, TEXT));
            if ui.available_width() >= 58.0 {
                ui.with_layout(Layout::right_to_left(Align::Center), waveform);
            }
        });
        ui.add_space(7.);
        ui.label(text("Ваше имя", 14., true, TEXT));
        let name_edit = input(
            ui,
            &mut self.cfg.username,
            "Имя в комнате",
            false,
            32,
            ui.available_width(),
            Some(egui::Id::new("home-name")),
        );
        if name_edit.changed() {
            self.dirty = Some(Instant::now());
            // Dismiss only this field's validation; unrelated diagnostics stay visible.
            if self.warning == NAME_WARNING && valid_name(self.cfg.username.trim()) {
                self.warning.clear();
            }
        }
        let name_enter = name_edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        let advance_to_invite = name_enter && valid_name(self.cfg.username.trim());
        if name_enter && !advance_to_invite {
            self.warning = NAME_WARNING.into();
            name_edit.request_focus();
        }
        if self.warning == NAME_WARNING {
            self.home_warning(ui);
        }
        let ready = self.auto_rx.is_none();
        ui.add_space(1.);
        if button(
            ui,
            "Создать комнату",
            vec2(ui.available_width(), CONTROL),
            if self.key.trim().is_empty() {
                ButtonKind::Primary
            } else {
                ButtonKind::Quiet
            },
            ready,
        )
        .clicked()
        {
            self.launch(ui.ctx(), true);
        }
        ui.add_space(6.);
        Frame::NONE
            .fill(SURFACE)
            .stroke(Stroke::new(1., EDGE))
            .corner_radius(RADIUS)
            .inner_margin(12)
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(text("Ключ приглашения", 15., true, TEXT));
                // Keep the masked field useful. Stack rather than clipping a long translation.
                let join_width = theme::label_width(ui, "Подключиться").max(124.);
                let row = ui.available_width() >= 212. + join_width + ui.spacing().item_spacing.x;
                let mut join = |ui: &mut Ui| {
                    let width = ui.available_width();
                    let action_width = if row { join_width } else { width };
                    let field_width = if row {
                        width - action_width - ui.spacing().item_spacing.x
                    } else {
                        width
                    };
                    let edit = input(
                        ui,
                        &mut self.key,
                        "Вставьте ключ комнаты",
                        true,
                        nocensorspeak_route::pv5::PV5_MAX_STRING_CHARS,
                        field_width,
                        Some(egui::Id::new("home-invite")),
                    );
                    if advance_to_invite {
                        // Move focus after laying out the field so the very same Enter cannot submit it.
                        edit.request_focus();
                    }
                    if edit.changed() && self.warning == "Неверный формат ключа" {
                        self.warning.clear();
                    }
                    let has_invite = !self.key.trim().is_empty();
                    let can_join = ready && has_invite;
                    let enter = !name_enter
                        && edit.lost_focus()
                        && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    let click = button(
                        ui,
                        "Подключиться",
                        vec2(action_width, CONTROL),
                        if has_invite {
                            ButtonKind::Primary
                        } else {
                            ButtonKind::Secondary
                        },
                        can_join,
                    )
                    .clicked();
                    if can_join && (enter || click) {
                        self.launch(ui.ctx(), false);
                    }
                };
                if row {
                    ui.horizontal(join);
                } else {
                    join(ui);
                }
            });
        if self.warning != NAME_WARNING {
            self.home_warning(ui);
        }
        self.show_save_warning(ui);
        ui.add_space(7.);
        if button(
            ui,
            if ready {
                "Настроить автоматически"
            } else {
                "Подбираем устройства…"
            },
            vec2(ui.available_width(), CONTROL),
            ButtonKind::Quiet,
            ready,
        )
        .clicked()
        {
            self.start_automatic(ui.ctx());
        }
        note(
            ui,
            if self.auto_message.is_empty() {
                "Подберём микрофон и наушники. При создании комнаты noCensorSpeak автоматически выберет способ подключения."
            } else {
                &self.auto_message
            },
        );
        ui.add_space(5.);
        ui.separator();
        ui.add_space(1.);
        ui.horizontal_top(|ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(16.0, 19.0), Sense::hover());
            let stroke = Stroke::new(1.4, SECONDARY);
            let shackle = egui::Rect::from_min_size(rect.min + vec2(4.5, 2.0), vec2(7.0, 10.0));
            let body = egui::Rect::from_min_size(rect.min + vec2(2.0, 8.0), vec2(12.0, 9.0));
            ui.painter().rect_stroke(shackle, 4, stroke, egui::StrokeKind::Inside);
            ui.painter().rect_filled(body, 2, CANVAS);
            ui.painter().rect_stroke(body, 2, stroke, egui::StrokeKind::Inside);
            note(
                ui,
                "Голос зашифрован. При прямом соединении IP собеседников доступен хосту, а его IP — подключившимся гостям.",
            );
        });
    }

    fn home_warning(&self, ui: &mut Ui) {
        let warning_id = ui.make_persistent_id("last-home-warning");
        let changed = ui.data_mut(|data| {
            let previous = data.get_temp_mut_or_default::<String>(warning_id);
            if previous == &self.warning {
                false
            } else {
                previous.clone_from(&self.warning);
                true
            }
        });
        if !self.warning.is_empty() {
            let warning =
                ui.add(egui::Label::new(text(&crate::i18n::message(&self.warning), 14., true, theme::WARNING)).wrap());
            if changed {
                warning.scroll_to_me(None);
            }
        }
    }
}
