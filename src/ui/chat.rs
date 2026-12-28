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
    jump_to_latest: bool,
    show_jump: bool,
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

    pub(super) fn navigation_label(&self) -> String {
        let unread = self.buffer.lock().unwrap().unread;
        if self.open {
            "К комнате".to_owned()
        } else if unread > 0 {
            format!("{} · {}", chat_label(), unread)
        } else {
            "Чат".to_owned()
        }
    }

    pub(super) fn navigation_kind(&self) -> ButtonKind {
        if !self.open && self.buffer.lock().unwrap().unread > 0 {
            ButtonKind::Selected
        } else {
            ButtonKind::Quiet
        }
    }

    pub(super) fn navigate(&mut self) {
        self.open = !self.open;
        self.focus = self.open;
    }
}

fn chat_label() -> &'static str {
    crate::i18n::tr("Чат")
}

impl App {
    pub(super) fn conversation(&mut self, ui: &mut Ui) {
        // A wide translated neighbouring widget can expand egui's soft layout
        // rectangle beyond the viewport. The message log and composer should
        // still size to the visible column, not to that overflow.
        let preceding_height = ui.cursor().top() - ui.min_rect().top();
        let mut bounds = ui.available_rect_before_wrap();
        bounds.max.x = bounds
            .right()
            .min(ui.clip_rect().right())
            .min(ui.ctx().screen_rect().right() - f32::from(theme::GUTTER))
            .max(bounds.left());
        ui.scope_builder(egui::UiBuilder::new().max_rect(bounds), |ui| {
            self.conversation_content(ui, preceding_height);
        });
    }

    fn conversation_content(&mut self, ui: &mut Ui, preceding_height: f32) {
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
        // Budget from the outer viewport, not a cursor that moves when the
        // outer scroll is dragged. A single-row composer needs only one row.
        let used = preceding_height + ui.cursor().top() - ui.min_rect().top();
        let budget = ui.clip_rect().height() - used;
        card(ui, |ui| {
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
            // Measure actual translated action + the editor's usable width.
            let width = ui.available_width();
            let send_width = ui
                .painter()
                .layout_no_wrap(
                    crate::i18n::tr("Отправить").into(),
                    theme::font(14., true),
                    theme::TEXT,
                )
                .size()
                .x
                .ceil()
                + 2. * ui.spacing().button_padding.x
                + 2.;
            let gap = ui.spacing().item_spacing.x;
            let line_gap = ui.spacing().item_spacing.y;
            let stacked = width < 124. + gap + send_width.max(72.);
            let button_width = if stacked { width } else { send_width.max(72.) };
            let editor_width = if stacked {
                width
            } else {
                width - button_width - gap
            };
            let send_height = ui
                .painter()
                .layout(
                    crate::i18n::tr("Отправить").into(),
                    theme::font(14., true),
                    theme::TEXT,
                    (button_width - 2. * ui.spacing().button_padding.x).max(1.),
                )
                .size()
                .y
                + 2. * ui.spacing().button_padding.y;
            let compose_height = if stacked {
                theme::CONTROL + line_gap + send_height.max(theme::CONTROL)
            } else {
                send_height.max(theme::CONTROL)
            };
            // The feedback below the composer can wrap independently. Use
            // the previous log result to reserve the jump row only when needed.
            let draft = buffer.draft.trim();
            let count = draft.chars().count();
            let invalid = !draft.is_empty() && !network::valid_chat(draft);
            let warning = "Введите одну строку до 256 символов без управляющих знаков.";
            let warning_height = if invalid {
                ui.painter()
                    .layout(
                        crate::i18n::tr(warning).into(),
                        theme::font(13., false),
                        theme::WARNING,
                        width,
                    )
                    .size()
                    .y
                    + line_gap
            } else {
                0.
            };
            let count_height = if count >= 200 {
                ui.text_style_height(&egui::TextStyle::Small) + line_gap
            } else {
                0.
            };
            let jump_height = if chat.show_jump {
                theme::CONTROL + line_gap
            } else {
                0.
            };
            // Reserve real card padding (12 + border on each side), composer,
            // and feedback. Keep Leave below the outer scroll in a short window;
            // on a larger one retain a visible Leave without sacrificing two messages.
            let remaining = budget
                - 26.
                - (compose_height + line_gap + 4.)
                - warning_height
                - count_height
                - jump_height;
            let leave_height = theme::CONTROL + line_gap + 2.;
            let height = (if remaining >= 96. + leave_height {
                remaining - leave_height
            } else {
                remaining
            })
            .max(60.);
            let jump_to_latest = std::mem::take(&mut chat.jump_to_latest);
            let log = egui::ScrollArea::vertical()
                .id_salt(("messages", own))
                .max_height(height)
                .auto_shrink([false, false])
                .stick_to_bottom(true)
                .show(ui, |ui| {
                    ui.set_min_height(height);
                    if buffer.lines.is_empty() {
                        theme::note(ui, "Сообщений пока нет.");
                    }
                    for (index, line) in buffer.lines.iter().enumerate() {
                        if index != 0 {
                            // Extra 4 + the default 6 pt between message groups.
                            ui.add_space(4.);
                        }
                        let color = if line.id == own {
                            egui::Color32::from_rgb(146, 187, 255)
                        } else {
                            theme::SECONDARY
                        };
                        // A tight author/body group; larger gap only between messages.
                        ui.scope(|ui| {
                            ui.spacing_mut().item_spacing.y = 2.;
                            ui.add(
                                egui::Label::new(
                                    RichText::new(if line.id == own {
                                        crate::i18n::insert("{name} · вы", "{name}", &line.name)
                                    } else {
                                        line.name.clone()
                                    })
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
                        });
                    }
                    if jump_to_latest {
                        ui.scroll_to_cursor_animation(
                            Some(egui::Align::BOTTOM),
                            egui::style::ScrollAnimation::none(),
                        );
                    }
                });
            let at_bottom = log.state.offset.y + log.inner_rect.height() + 2. >= log.content_size.y;
            if at_bottom {
                buffer.unread = 0;
            }
            if chat.show_jump == at_bottom {
                chat.show_jump = !at_bottom;
                ui.ctx().request_repaint();
            }
            ui.add_space(4.);
            let editor = ui.make_persistent_id(("compose", own));
            if let Some(old) = buffer.editor.replace(editor).filter(|old| *old != editor) {
                ui.ctx()
                    .data_mut(|data| data.remove::<egui::text_edit::TextEditState>(old));
            }
            let compose = |ui: &mut Ui| {
                let input = theme::input(
                    ui,
                    &mut buffer.draft,
                    "Сообщение",
                    false,
                    1024,
                    editor_width,
                    Some(editor),
                );
                if std::mem::take(&mut chat.focus) {
                    input.request_focus();
                }
                let enter = input.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                let delay = Duration::from_millis(550);
                let remaining = chat
                    .sent
                    .map(|t| delay.saturating_sub(t.elapsed()))
                    .unwrap_or_default();
                if !remaining.is_zero() {
                    ui.ctx().request_repaint_after(remaining);
                }
                let can_send =
                    enabled && remaining.is_zero() && network::valid_chat(buffer.draft.trim());
                let send = theme::button(
                    ui,
                    "Отправить",
                    egui::vec2(button_width, theme::CONTROL),
                    ButtonKind::Primary,
                    can_send,
                );
                submit = can_send && (enter || send.clicked());
                if enter || submit {
                    input.request_focus();
                }
            };
            if stacked {
                ui.vertical(compose);
            } else {
                ui.horizontal(compose);
            }
            // No second copy of the draft/history: the session still owns and erases both.
            let text = buffer.draft.trim();
            let count = text.chars().count();
            let invalid = !text.is_empty() && !network::valid_chat(text);
            if !at_bottom {
                let action = crate::i18n::tr("К последним сообщениям");
                let label = if buffer.unread == 0 {
                    action.to_owned()
                } else {
                    format!("{action} · {}", buffer.unread)
                };
                if theme::control(ui, &label, ButtonKind::Quiet).clicked() {
                    chat.jump_to_latest = true;
                    ui.ctx().request_repaint();
                }
            }
            if count >= 200 {
                let color = if invalid {
                    theme::WARNING
                } else {
                    theme::SECONDARY
                };
                ui.label(theme::text(&format!("{count} / 256"), 13., false, color));
            }
            if invalid {
                ui.add(
                    egui::Label::new(theme::text(
                        "Введите одну строку до 256 символов без управляющих знаков.",
                        13.,
                        false,
                        theme::WARNING,
                    ))
                    .wrap(),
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
