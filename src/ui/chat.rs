use super::{card, note, theme, App, ButtonKind, Command};
use crate::network::{self, ChatLine};
use crate::session::ChatBuffer;
use eframe::egui::{self, RichText, Ui};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use zeroize::Zeroize;

#[derive(Default)]
pub(super) struct Chat {
    pub(super) open: bool,
    pub(super) available: bool,
    pub(super) buffer: Arc<Mutex<ChatBuffer>>,
    sent: Option<Instant>,
    focus: bool,
}

impl Chat {
    pub(super) fn receive(&mut self, line: ChatLine, own: u64) {
        let mut buffer = self.buffer.lock().unwrap();
        if buffer.closed {
            return;
        }
        if line.id != own {
            buffer.unread = (buffer.unread + 1).min(network::CHAT_HISTORY);
        }
        if buffer.lines.len() == network::CHAT_HISTORY {
            buffer.lines.pop_front();
        }
        buffer.lines.push_back(line);
    }

    pub(super) fn navigation(&mut self, ui: &mut Ui) {
        let unread = self.buffer.lock().unwrap().unread;
        ui.horizontal(|ui| {
            let label = if self.open {
                "К комнате".to_owned()
            } else if unread > 0 {
                format!("{} · {}", chat_label(), unread)
            } else {
                "Чат".to_owned()
            };
            let kind = if !self.open && unread > 0 {
                ButtonKind::Selected
            } else {
                ButtonKind::Quiet
            };
            let width = ui
                .painter()
                .layout_no_wrap(
                    crate::i18n::tr(&label).into(),
                    theme::font(14., true),
                    theme::TEXT,
                )
                .size()
                .x
                .ceil()
                + 26.;
            let remaining = (ui.available_width() - width - ui.spacing().item_spacing.x).max(60.);
            let heading = if self.open {
                "Чат комнаты"
            } else {
                "Голосовая комната"
            };
            ui.allocate_ui_with_layout(
                egui::vec2(remaining, 32.),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.add(egui::Label::new(theme::text(heading, 26., true, theme::TEXT)).wrap());
                },
            );
            if theme::button(ui, &label, egui::vec2(width, 32.), kind, true).clicked() {
                self.open = !self.open;
                self.focus = self.open;
            }
        });
    }
}

fn chat_label() -> &'static str {
    crate::i18n::tr("Чат")
}

impl App {
    pub(super) fn conversation(&mut self, ui: &mut Ui) {
        let own = self.own;
        let chat = &mut self.chat;
        let mut buffer = chat.buffer.lock().unwrap();
        if buffer.closed {
            return;
        }
        if !self.reconnecting && !chat.available {
            note(ui, "Для чата создателю комнаты нужно обновить приложение.");
        }
        if chat.available {
            note(
                ui,
                "Новые участники увидят до 100 сообщений. История очистится при закрытии комнаты.",
            );
        }
        let enabled = chat.available && !self.reconnecting;
        let mut submit = false;
        // Measure from the scroll content's origin so scrolling never grows the log.
        let used = ui.cursor().top() - ui.min_rect().top();
        let height = (ui.clip_rect().height() - used - 200.).max(96.);
        card(ui, |ui| {
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
            let log = egui::ScrollArea::vertical()
                .id_salt(("messages", own))
                .max_height(height)
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_min_height(height);
                    for line in &buffer.lines {
                        let color = if line.id == own {
                            egui::Color32::from_rgb(146, 187, 255)
                        } else {
                            theme::SECONDARY
                        };
                        ui.add(
                            egui::Label::new(
                                RichText::new(&line.name)
                                    .font(theme::font(13., true))
                                    .color(color),
                            )
                            .wrap(),
                        );
                        ui.add(
                            egui::Label::new(
                                RichText::new(&line.text)
                                    .font(theme::font(15., false))
                                    .color(theme::TEXT),
                            )
                            .wrap()
                            .selectable(true),
                        );
                        ui.add_space(5.);
                    }
                });
            if log.state.offset.y + log.inner_rect.height() + 2. >= log.content_size.y {
                buffer.unread = 0;
            }
            ui.add_space(4.);
            ui.horizontal(|ui| {
                let width = ui.available_width();
                let button = (width * 0.34).clamp(82., 116.);
                let editor = ui.make_persistent_id(("compose", own));
                if let Some(old) = buffer.editor.replace(editor).filter(|old| *old != editor) {
                    ui.ctx()
                        .data_mut(|data| data.remove::<egui::text_edit::TextEditState>(old));
                }
                let input = theme::input(
                    ui,
                    &mut buffer.draft,
                    "Сообщение",
                    false,
                    1024,
                    (width - button - ui.spacing().item_spacing.x).max(60.),
                    Some(editor),
                );
                if chat.focus {
                    input.request_focus();
                    chat.focus = false;
                }
                let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let delay = Duration::from_millis(550);
                let cooling = chat.sent.is_some_and(|t| t.elapsed() < delay);
                if cooling {
                    ui.ctx().request_repaint_after(delay);
                }
                let can_send = enabled && !cooling && network::valid_chat(buffer.draft.trim());
                let send = theme::button(
                    ui,
                    "Отправить",
                    egui::vec2(button, theme::CONTROL),
                    ButtonKind::Primary,
                    can_send,
                );
                submit = can_send && (enter || send.clicked());
                if enter || submit {
                    input.request_focus();
                }
            });
            let text = buffer.draft.trim();
            if !text.is_empty() && !network::valid_chat(text) {
                note(
                    ui,
                    "Введите одну строку до 256 символов без управляющих знаков.",
                );
            }
        });
        if submit {
            let text = buffer.draft.trim().to_owned();
            buffer.draft.zeroize();
            if let Some(editor) = buffer.editor.take() {
                ui.ctx()
                    .data_mut(|data| data.remove::<egui::text_edit::TextEditState>(editor));
            }
            drop(buffer);
            chat.sent = Some(Instant::now());
            self.send(Command::Chat(text));
        }
    }
}
