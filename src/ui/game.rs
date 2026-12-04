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
                    ui.horizontal_wrapped(|ui| {
                        let address = address.to_string();
                        egui::Frame::NONE
                            .fill(theme::INSET)
                            .inner_margin(8)
                            .corner_radius(theme::RADIUS)
                            .show(ui, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&address)
                                            .size(13.0)
                                            .monospace()
                                            .color(theme::TEXT),
                                    )
                                    .selectable(true)
                                    .wrap(),
                                );
                            });
                        let copied = self
                            .copied
                            .is_some_and(|at| at.elapsed() < Duration::from_secs(2));
                        if theme::button(
                            ui,
                            if copied {
                                "Адрес скопирован"
                            } else {
                                "Копировать адрес"
                            },
                            egui::vec2(156.0_f32.min(ui.available_width()), theme::CONTROL),
                            ButtonKind::Secondary,
                            true,
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(address);
                            self.copied = Some(Instant::now());
                            ui.ctx().request_repaint_after(Duration::from_secs(2));
                        }
                    });
                }
                GameStatus::Sharing(port) => {
                    note(
                        ui,
                        &crate::i18n::insert("Участникам доступен порт {port} на этом компьютере (TCP и UDP).", "{port}", &port.to_string()),
                    );
                    if theme::control(ui, "Закрыть доступ к игре", ButtonKind::Quiet).clicked()
                    {
                        command = Some(Command::ShareGame(None));
                    }
                }
                GameStatus::Off | GameStatus::Error(_) => {
                    if let GameStatus::Error(message) = &self.status {
                        ui.add(
                            egui::Label::new(theme::text(&crate::i18n::message(message), 14., true, theme::WARNING))
                                .wrap(),
                        );
                    }
                    if host {
                        note(ui, "Запустите игровой сервер на этом компьютере. Укажите его порт, чтобы открыть участникам комнаты доступ по TCP и UDP.");
                        let label = ui.label(theme::text("Порт игры", 14., true, theme::TEXT));
                        let edit =
                            field(ui, &mut self.port, "Номер порта из настроек игры", false, 8)
                                .labelled_by(label.id);
                        if std::mem::take(&mut self.focus_port) {
                            edit.request_focus();
                            edit.scroll_to_me(None);
                        }
                        let port = self.port.trim().parse::<u16>().ok().filter(|p| *p != 0);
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
                            if theme::control(ui, "Отмена", ButtonKind::Quiet).clicked() {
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
