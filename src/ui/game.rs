use super::{
    caption, card, field, note,
    theme::{self, ButtonKind},
    Command,
};
use crate::network::GameStatus;
use eframe::egui::{self, RichText, Ui};
use std::time::{Duration, Instant};

pub(super) struct GamePanel {
    status: GameStatus,
    port: String,
    configuring: bool,
    focus_port: bool,
    copied: Option<Instant>,
}

impl Default for GamePanel {
    fn default() -> Self {
        Self {
            status: GameStatus::Off,
            port: String::new(),
            configuring: false,
            focus_port: false,
            copied: None,
        }
    }
}

impl GamePanel {
    pub(super) fn update(&mut self, status: GameStatus) {
        if self.status == status {
            return;
        }
        self.status = status;
        self.configuring = false;
        self.focus_port = false;
        self.copied = None;
    }

    pub(super) fn show(&mut self, ui: &mut Ui, host: bool) -> Option<Command> {
        if matches!(self.status, GameStatus::Off) && !self.configuring {
            if host && theme::control(ui, "Поделиться игрой…", ButtonKind::Quiet).clicked()
            {
                self.configuring = true;
                self.focus_port = true;
                ui.ctx().request_repaint();
            }
            return None;
        }
        let mut command = None;
        card(ui, |ui| {
            caption(ui, "Игровой сервер");
            match &self.status {
                GameStatus::Available(address) => {
                    note(
                        ui,
                        "В игре выберите подключение по адресу и вставьте этот адрес.",
                    );
                    let address = address.to_string();
                    let copied = self
                        .copied
                        .is_some_and(|at| at.elapsed() < Duration::from_secs(2));
                    if address_actions(ui, &address, copied) {
                        ui.ctx().copy_text(address);
                        self.copied = Some(Instant::now());
                        ui.ctx().request_repaint_after(Duration::from_secs(2));
                    }
                }
                GameStatus::Sharing(port) => {
                    note(
                        ui,
                        &crate::i18n::insert(
                            "Участникам доступен порт {port} на этом компьютере (TCP и UDP).",
                            "{port}",
                            &port.to_string(),
                        ),
                    );
                    if theme::control(ui, "Закрыть доступ к игре", ButtonKind::Quiet).clicked()
                    {
                        command = Some(Command::ShareGame(None));
                    }
                }
                GameStatus::Off | GameStatus::Error(_) => {
                    if let GameStatus::Error(message) = &self.status {
                        ui.add(
                            egui::Label::new(theme::text(
                                &crate::i18n::message(message),
                                14.,
                                true,
                                theme::WARNING,
                            ))
                            .wrap(),
                        );
                    }
                    if host {
                        note(ui, "Запустите игровой сервер на этом компьютере. Укажите его порт, чтобы открыть участникам комнаты доступ по TCP и UDP.");
                        let label = ui.label(theme::text("Порт игры", 14., true, theme::TEXT));
                        let edit = field(
                            ui,
                            &mut self.port,
                            "Номер порта из настроек игры",
                            false,
                            usize::MAX,
                        )
                        .labelled_by(label.id);
                        if std::mem::take(&mut self.focus_port) {
                            edit.request_focus();
                            edit.scroll_to_me(None);
                        }
                        let port = game_port(&self.port);
                        if !self.port.is_empty() && port.is_none() {
                            ui.add(
                                egui::Label::new(theme::text(
                                    "Введите целое число от 1 до 65535.",
                                    13.,
                                    false,
                                    theme::WARNING,
                                ))
                                .wrap(),
                            );
                        }
                        let escape = edit.lost_focus()
                            && ui.input(|input| input.key_pressed(egui::Key::Escape));
                        ui.horizontal_wrapped(|ui| {
                            if theme::button(
                                ui,
                                "Открыть доступ",
                                egui::vec2(134.0_f32.min(ui.available_width()), theme::CONTROL),
                                ButtonKind::Secondary,
                                port.is_some(),
                            )
                            .clicked()
                            {
                                command = Some(Command::ShareGame(port));
                            }
                            if theme::control(ui, "Отмена", ButtonKind::Quiet).clicked() || escape
                            {
                                if matches!(self.status, GameStatus::Error(_)) {
                                    command = Some(Command::ShareGame(None));
                                }
                                self.status = GameStatus::Off;
                                self.configuring = false;
                            }
                        });
                    }
                }
            }
        });
        command
    }
}

/// A port always represents one decimal number; never silently truncate a pasted address.
fn game_port(value: &str) -> Option<u16> {
    let value = value.trim();
    if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    value.parse().ok().filter(|port| *port != 0)
}

/// The confirmation and original button share a stable width. A tight window puts the
/// copy action below the address instead of wrapping words into the leftover row width.
fn address_actions(ui: &mut Ui, address: &str, copied: bool) -> bool {
    let address_width = ui
        .painter()
        .layout_no_wrap(
            address.to_owned(),
            egui::FontId::monospace(13.),
            theme::TEXT,
        )
        .size()
        .x
        .ceil()
        + 16.;
    let button_width = ["Адрес скопирован", "Копировать адрес"]
        .iter()
        .map(|label| {
            ui.painter()
                .layout_no_wrap(
                    crate::i18n::tr(label).into(),
                    theme::font(14., true),
                    theme::TEXT,
                )
                .size()
                .x
                .ceil()
                + 2. * ui.spacing().button_padding.x
                + 2.
        })
        .fold(0., f32::max);
    let full_width = ui.available_width();
    let stacked = address_width + ui.spacing().item_spacing.x + button_width > full_width;
    let show = |ui: &mut Ui| {
        egui::Frame::NONE
            .fill(theme::INSET)
            .inner_margin(8)
            .corner_radius(theme::RADIUS)
            .show(ui, |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(address)
                            .font(egui::FontId::monospace(13.))
                            .color(theme::TEXT),
                    )
                    .selectable(true)
                    .wrap(),
                );
            });
        theme::button(
            ui,
            if copied {
                "Адрес скопирован"
            } else {
                "Копировать адрес"
            },
            egui::vec2(
                if stacked { full_width } else { button_width },
                theme::CONTROL,
            ),
            if copied {
                ButtonKind::Selected
            } else {
                ButtonKind::Secondary
            },
            true,
        )
        .clicked()
    };
    if stacked {
        ui.vertical(show).inner
    } else {
        ui.horizontal(show).inner
    }
}

#[cfg(test)]
mod tests {
    use super::game_port;

    #[test]
    fn validates_the_entire_port_and_does_not_change_its_value() {
        for (text, value) in [("1", 1), ("  27015  ", 27015), ("65535", 65535)] {
            assert_eq!(game_port(text), Some(value));
        }
        for text in [
            "",
            "0",
            "65536",
            "-1",
            "+123",
            "101.1",
            "127.0.0.1:42",
            "123x",
            "1 20",
        ] {
            assert_eq!(game_port(text), None, "{text}");
        }
    }
}
