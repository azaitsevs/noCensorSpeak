use super::{theme, App, ButtonKind, Page};
use crate::update::{self, Offer};
use eframe::egui;
use std::sync::mpsc::{self, Receiver};

const FAILED: &str = "Не удалось обновить приложение. Повторите позже.";
const RESTART_NOTE: &str = "После установки приложение перезапустится. Во время звонка установка подождёт до выхода из комнаты.";

#[derive(Default)]
pub(super) struct Updates {
    task: Option<Receiver<Reply>>,
    offer: Option<Offer>,
    progress: Option<u8>,
    ready: Option<Vec<u8>>,
    status: &'static str,
}

enum Reply {
    Found(Option<Offer>),
    Progress(u8),
    Ready(Vec<u8>),
    Failed,
}

impl Updates {
    pub(super) fn start(ctx: &egui::Context) -> Self {
        let mut updates = Self::default();
        updates.check(ctx);
        updates
    }
    fn check(&mut self, ctx: &egui::Context) {
        let (tx, rx) = mpsc::channel();
        let wake = ctx.clone();
        self.task = Some(rx);
        self.status = "Проверяем обновления…";
        std::thread::spawn(move || {
            let _ = tx.send(update::check().map(Reply::Found).unwrap_or(Reply::Failed));
            wake.request_repaint();
        });
    }
    fn fetch(&mut self, ctx: &egui::Context) {
        let Some(offer) = self.offer.clone() else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let wake = ctx.clone();
        self.progress = Some(0);
        self.status = "";
        self.task = Some(rx);
        std::thread::spawn(move || {
            let mut last = 0;
            let response = offer.download(|pct| {
                if pct != last {
                    last = pct;
                    let _ = tx.send(Reply::Progress(pct));
                    wake.request_repaint();
                }
            });
            let _ = tx.send(response.map(Reply::Ready).unwrap_or(Reply::Failed));
            wake.request_repaint();
        });
    }
    pub(super) fn profile(&mut self, ui: &mut egui::Ui) {
        if self.offer.is_none() {
            let checking = self.task.is_some();
            ui.horizontal_wrapped(|ui| {
                // Keep this control in place during the check. It cannot queue a
                // second check, and the settings below no longer jump up and down.
                let request = ui
                    .add_enabled_ui(!checking, |ui| {
                        theme::control(ui, "Проверить обновления", ButtonKind::Quiet)
                    })
                    .inner;
                if request.clicked() {
                    self.check(ui.ctx());
                }
                if checking {
                    ui.spinner();
                }
            });
            self.show_status(ui);
        } else if self.ready.is_none() && self.progress.is_none() {
            theme::note(ui, RESTART_NOTE);
        }
    }

    fn show_status(&self, ui: &mut egui::Ui) {
        if self.status == FAILED {
            ui.add(egui::Label::new(theme::text(self.status, 13., false, theme::WARNING)).wrap());
        } else if !self.status.is_empty() {
            theme::note(ui, self.status);
        }
    }
    fn poll(&mut self) {
        while let Some(task) = &self.task {
            let result = match task.try_recv() {
                Ok(Reply::Progress(p)) => {
                    self.progress = Some(p);
                    continue;
                }
                Ok(end) => end,
                Err(mpsc::TryRecvError::Disconnected) => Reply::Failed,
                Err(mpsc::TryRecvError::Empty) => break,
            };
            self.task = None;
            self.progress = None;
            match result {
                Reply::Found(found) => {
                    self.status = if found.is_none() {
                        "Установлена последняя версия."
                    } else {
                        ""
                    };
                    self.offer = found;
                }
                Reply::Failed => self.status = FAILED,
                Reply::Ready(data) => self.ready = Some(data),
                Reply::Progress(_) => unreachable!(),
            }
        }
    }
    pub(super) fn banner(&mut self, ui: &mut egui::Ui) {
        let Some(offer) = self.offer.as_ref() else {
            return;
        };
        if let Some(pct) = self.progress {
            // A whole translated sentence does not fit inside a narrow progress
            // bar. Wrap the description normally and keep the percentage legible.
            theme::note(
                ui,
                &format!(
                    "{} · {}",
                    crate::i18n::tr("Скачивание обновления…"),
                    offer.tag
                ),
            );
            ui.add(egui::ProgressBar::new(f32::from(pct) / 100.).text(format!("{pct}%")));
        } else if self.ready.is_some() {
            theme::note(ui, "Обновление готово. Перезапуск после выхода из комнаты.");
        } else {
            let text = format!(
                "{} · {}",
                crate::i18n::tr("Установить обновление"),
                offer.tag
            );
            let install = theme::button(
                ui,
                &text,
                egui::vec2(ui.available_width(), 32.),
                ButtonKind::Primary,
                true,
            )
            .on_hover_text(crate::i18n::tr(RESTART_NOTE));
            if install.has_focus() {
                theme::note(ui, RESTART_NOTE);
            }
            if install.clicked() {
                self.fetch(ui.ctx());
            }
            self.show_status(ui);
        }
    }
}

impl App {
    pub(super) fn update_release(&mut self, ctx: &egui::Context) {
        self.updates.poll();
        if self.updates.ready.is_none()
            || self.page != Page::Home
            || self.session.is_some()
            || self.replacing.is_some()
            || self.fatal
            || !self
                .instance
                .as_ref()
                .is_some_and(|i| !i.has_previous() && !i.should_close())
        {
            return;
        }
        self.save();
        if self.save_failed {
            return;
        }
        let Some(data) = self.updates.ready.take() else {
            return;
        };
        let Some(offer) = self.updates.offer.as_ref() else {
            return;
        };
        if update::install(offer, &data).is_err() {
            self.updates.status = FAILED;
            return;
        }
        if let Some(tray) = &self.tray {
            tray.set_enabled(false);
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
    }
}
