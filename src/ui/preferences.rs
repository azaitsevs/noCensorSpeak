use super::theme::ButtonKind;
use super::*;
use crate::audio::VoiceMode;

impl App {
    pub(super) fn automatic_button(&mut self, ui: &mut Ui) {
        let busy = self.auto_rx.is_some();
        let button = ui
            .add_enabled_ui(!busy && !self.checking, |ui| {
                action(
                    ui,
                    if busy {
                        "Подбираем устройства…"
                    } else {
                        "Настроить автоматически"
                    },
                    false,
                )
            })
            .inner;
        if button.clicked() {
            self.start_automatic(ui.ctx());
        }
        if self.auto_message.is_empty() {
            note(
                ui,
                "Подберём микрофон и наушники и включим автонастройку подключения для будущих комнат.",
            );
        } else {
            note(ui, &self.auto_message);
        }
    }

    pub(super) fn start_automatic(&mut self, ctx: &egui::Context) {
        // Device enumeration may wait on a driver. Keep the window responsive.
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        self.auto_rx = Some(rx);
        self.auto_message.clear();
        std::thread::spawn(move || {
            let result = audio::automatic_settings();
            let _ = tx.send(result);
            ctx.request_repaint();
        });
    }

    pub(super) fn poll_automatic(&mut self) {
        let Some(result) = self.auto_rx.as_ref().map(Receiver::try_recv) else {
            return;
        };
        let (mut settings, input, output) = match result {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return,
            Err(mpsc::TryRecvError::Disconnected) => {
                self.auto_rx = None;
                self.auto_message =
                    "Не удалось проверить устройства. Повторите автонастройку.".into();
                return;
            }
        };
        self.auto_rx = None;
        settings.mode = self.cfg.audio.mode;
        settings
            .push_to_talk_key
            .clone_from(&self.cfg.audio.push_to_talk_key);
        self.cfg.audio = settings;
        self.cfg.port = Config::default().port;
        self.cfg.auto_network = true;
        self.external.clear();
        self.dirty = Some(Instant::now());
        self.send(Command::Settings(self.cfg.audio.clone()));
        self.auto_message = match (input, output) {
            (true, true) => {
                "Готово. Микрофон и наушники подобраны, громкость регулируется автоматически."
            }
            (false, true) => {
                "Микрофон не найден. Можно слушать комнату и подключить микрофон позже."
            }
            (true, false) => {
                "Микрофон найден. Подключите наушники или динамики и повторите автонастройку."
            }
            (false, false) => {
                "Звуковые устройства не найдены. Подключите гарнитуру и повторите автонастройку."
            }
        }
        .into();
    }

    pub(super) fn refresh_devices(&mut self, ctx: &egui::Context) {
        if self.devices.is_some() {
            return;
        }
        let (tx, rx) = mpsc::channel();
        self.devices = Some(rx);
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let found = (audio::input_devices(), audio::output_devices());
            let _ = tx.send(found);
            ctx.request_repaint();
        });
    }

    fn start_monitor(&mut self, ctx: &egui::Context) {
        if self.page == Page::Home {
            match Session::start(Start::Monitor, self.cfg.audio.clone(), ctx.clone()) {
                Ok(s) => {
                    self.session = Some(s);
                    self.checking = true;
                    self.warning.clear();
                }
                Err(e) => self.warning = e,
            }
        } else {
            self.send(Command::Monitor(true));
            self.checking = true;
        }
    }
    fn stop_monitor(&mut self) {
        if !self.checking {
            return;
        }
        self.checking = false;
        self.level = 0.;
        if self.page == Page::Home {
            self.stop_session();
        } else {
            self.send(Command::Monitor(false));
        }
    }

    fn monitor_controls(&mut self, ui: &mut Ui) {
        caption(ui, "Проверка микрофона");
        note(
            ui,
            if self.settings_tab == 0 {
                "Во время проверки вы слышите себя в выбранном устройстве вывода. Передача в комнату приостановлена."
            } else {
                // Preserve a usable scrolling area beneath the pinned monitoring card.
                "Передача голоса в комнату приостановлена."
            },
        );
        if self.checking {
            let label = "Завершить проверку";
            let width = preferred_button_width(ui, label).min(visible_settings_width(ui));
            if settings_button(
                ui,
                label,
                width,
                theme::CONTROL,
                ButtonKind::Secondary,
                true,
            )
            .clicked()
            {
                self.stop_monitor();
            } else {
                let label = ui.add(
                    egui::Label::new(theme::text(
                        "Уровень микрофона",
                        13.,
                        false,
                        theme::SECONDARY,
                    ))
                    .wrap(),
                );
                let level = self.level.clamp(0., 1.);
                let width = visible_settings_width(ui);
                ui.add(
                    egui::ProgressBar::new(level)
                        .fill(if level > 0. { GREEN } else { theme::INSET })
                        .desired_width(width)
                        .desired_height(12.),
                )
                .labelled_by(label.id)
                .widget_info(|| {
                    let mut info = egui::WidgetInfo::labeled(
                        egui::WidgetType::ProgressIndicator,
                        ui.is_enabled(),
                        tr("Уровень микрофона"),
                    );
                    info.value = Some((level as f64 * 100.).round());
                    info
                });
            }
        } else if ui
            .add_enabled_ui(self.auto_rx.is_none(), |ui| {
                let label = "Проверить микрофон";
                let width = preferred_button_width(ui, label).min(visible_settings_width(ui));
                settings_button(
                    ui,
                    label,
                    width,
                    theme::CONTROL,
                    ButtonKind::Secondary,
                    true,
                )
            })
            .inner
            .clicked()
        {
            self.start_monitor(ui.ctx());
        }
    }

    pub(super) fn close_settings(&mut self) {
        self.stop_monitor();
        self.save();
        self.settings = false;
        self.licenses = None;
    }
    pub(super) fn settings_navigation(&mut self, ui: &mut Ui) {
        title(ui, "Настройки");
        let labels = ["Аудио", "Сеть", "Профиль"];
        let usable = visible_settings_width(ui);
        let widths = labels.map(|label| preferred_button_width(ui, label).min(usable));
        // Explicit row breaks avoid nested button scopes extending a wrapped row
        // beyond the viewport when the translated labels are unusually long.
        let gap = ui.spacing().item_spacing.x;
        let mut start = 0;
        while start < labels.len() {
            let mut end = start + 1;
            let mut taken = widths[start];
            while end < labels.len() && taken + gap + widths[end] <= usable {
                taken += gap + widths[end];
                end += 1;
            }
            ui.horizontal(|ui| {
                for tab in start..end {
                    let label = labels[tab];
                    let selected = self.settings_tab == tab;
                    let response = settings_button(
                        ui,
                        label,
                        widths[tab],
                        32.,
                        if selected {
                            ButtonKind::Selected
                        } else {
                            ButtonKind::Quiet
                        },
                        true,
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::SelectableLabel,
                            response.enabled(),
                            selected,
                            tr(label),
                        )
                    });
                    if response.clicked() {
                        self.settings_tab = tab;
                    }
                }
            });
            start = end;
        }
        // Monitoring suspends room transmission. Keep its explicit stop control
        // reachable when the user browses other tabs; never unpause on navigation.
        if self.checking && self.settings_tab != 0 {
            card(ui, |ui| self.monitor_controls(ui));
        }
    }

    pub(super) fn preferences(&mut self, ui: &mut Ui) {
        match self.settings_tab {
            0 => self.audio_settings(ui),
            1 => {
                card(ui, |ui| {
                    caption(ui, "Прямое подключение (P2P)");
                    ui.add_enabled_ui(self.page == Page::Home, |ui| {
                        if ui
                            .checkbox(
                                &mut self.cfg.auto_network,
                                tr("Попросить роутер открыть порт для комнаты"),
                            )
                            .changed()
                        {
                            self.dirty = Some(Instant::now());
                        }
                        ui.horizontal(|ui| {
                            ui.label(tr("Локальный UDP-порт"));
                            if ui
                                .add(egui::DragValue::new(&mut self.cfg.port).range(1..=65535))
                                .changed()
                            {
                                self.dirty = Some(Instant::now())
                            }
                        });
                        caption(ui, "Адрес для приглашения");
                        let address = field(
                            ui,
                            &mut self.external,
                            "Автоматически · или укажите IP и порт",
                            false,
                            96,
                        );
                        if address.changed() && self.warning == ADDRESS_HINT {
                            self.warning.clear();
                        }
                        if !address.has_focus() && !valid_invite_address(&self.external) {
                            if self.warning == ADDRESS_HINT {
                                self.warning.clear(); // The same diagnostic is shown at its field.
                            }
                            ui.add(
                                egui::Label::new(theme::text(
                                    ADDRESS_HINT,
                                    13.,
                                    false,
                                    theme::WARNING,
                                ))
                                .wrap(),
                            );
                        }
                    });
                    ui.add_space(6.);
                    note(ui, "Оставьте адрес пустым для автоматического выбора. noCensorSpeak может искать комнату через публичные узлы. Если создатель настроил внешний ретранслятор, гости получат маршрут в ключе PV5.");
                    #[cfg(windows)]
                    settings_section(ui, "Свой ретранслятор", |ui| {
                        note(ui, "Если у вас есть сервер noCensorSpeak, откройте профиль, укажите его адрес и токен и включите запись. Настройки вступят в силу при создании новой комнаты. Гостям достаточно ключа.");
                        if theme::control(ui, "Открыть сетевой профиль", ButtonKind::Quiet)
                            .clicked()
                        {
                            if let Err(message) = crate::network::open_relay_profile() {
                                self.warning = message;
                            }
                        }
                    });
                });
                card(ui, |ui| {
                    caption(ui, "Приватный режим");
                    ui.label(tr("Пока недоступен. Планируется по подписке."));
                    note(ui, "В этом режиме голос будет идти через ретранслятор, чтобы участники могли общаться, не раскрывая друг другу свои IP-адреса.");
                });
                card(ui, |ui| {
                    caption(ui, "Конфиденциальность прямого соединения");
                    note(ui, "Голос шифруется между каждым гостем и хостом. При прямом звонке IP участников доступен другой стороне соединения. Публичные узлы поиска видят IP устройств, которые к ним обращаются. Ключ комнаты даёт доступ к разговору — передавайте его только приглашённым.");
                });
            }
            _ => {
                card(ui, |ui| {
                    caption(ui, "Имя пользователя");
                    ui.add_enabled_ui(self.page == Page::Home, |ui| {
                        if field(ui, &mut self.cfg.username, "Введите имя", false, 32).changed()
                        {
                            self.dirty = Some(Instant::now())
                        }
                    });
                    note(
                        ui,
                        if self.page != Page::Home {
                            "Имя можно изменить после выхода из комнаты."
                        } else if self
                            .instance
                            .as_ref()
                            .is_some_and(Instance::uses_primary_profile)
                        {
                            "Имя и настройки звука сохраняются на этом компьютере."
                        } else {
                            "Имя и настройки этого окна действуют до выхода из приложения."
                        },
                    );
                });
                ui.add_space(8.);
                let previous = self.cfg.language;
                let mut selected = previous;
                caption(ui, "Язык");
                egui::ComboBox::from_id_salt("interface-language")
                    .width(ui.available_width())
                    .selected_text(previous.name())
                    .show_ui(ui, |ui| {
                        for &language in i18n::Language::ALL {
                            ui.selectable_value(&mut selected, language, language.name());
                        }
                    });
                if selected != previous {
                    self.cfg.language = selected;
                    i18n::use_language(selected);
                    self.dirty = Some(Instant::now());
                    self.save();
                    ui.ctx().request_repaint();
                }
                ui.add_space(8.);
                #[cfg(windows)]
                if self.tray.is_some() {
                    note(ui, "Крестик скрывает окно рядом с часами. Нажмите значок noCensorSpeak, чтобы вернуться. Для полного выхода нажмите значок правой кнопкой и выберите «Выйти».");
                }
                note(ui, concat!("noCensorSpeak ", env!("CARGO_PKG_VERSION")));
                #[cfg(windows)]
                self.updates.profile(ui);
                if theme::control(ui, "Лицензии", ButtonKind::Quiet).clicked() {
                    self.licenses = Some(licenses::Reader::default());
                }
                ui.add_space(8.);
                ui.separator();
                ui.add_space(6.);
                if confirm_reset(
                    ui,
                    self.page == Page::Home && self.auto_rx.is_none(),
                    self.cfg.language,
                ) {
                    self.stop_monitor();
                    self.cfg = Config {
                        language: self.cfg.language,
                        ..Config::default()
                    };
                    self.external.clear();
                    self.auto_message.clear();
                    if self.warning == ADDRESS_HINT {
                        self.warning.clear();
                    }
                    self.dirty = Some(Instant::now());
                    self.send(Command::Settings(self.cfg.audio.clone()));
                }
            }
        }
    }

    fn audio_settings(&mut self, ui: &mut Ui) {
        self.automatic_button(ui);
        let mut changed = false;
        ui.add_enabled_ui(self.auto_rx.is_none(), |ui| {
            card(ui, |ui| {
                let a = &mut self.cfg.audio;
                caption(ui, "Микрофон");
                changed |= devices(
                    ui,
                    "input",
                    &self.inputs,
                    &mut a.input_device,
                    self.devices.is_some(),
                );
                changed |= ui
                    .checkbox(&mut a.automatic_gain, tr("Автогромкость микрофона"))
                    .changed();
                if ui
                    .add(
                        egui::Slider::new(&mut a.microphone_volume, 0..=200)
                            .suffix(" %")
                            .text(tr("Громкость")),
                    )
                    .changed()
                {
                    a.automatic_gain = false;
                    changed = true;
                }
                ui.separator();
                caption(ui, "Наушники или динамики");
                changed |= devices(
                    ui,
                    "output",
                    &self.outputs,
                    &mut a.output_device,
                    self.devices.is_some(),
                );
                changed |= ui
                    .add(
                        egui::Slider::new(&mut a.output_volume, 0..=200)
                            .suffix(" %")
                            .text(tr("Громкость")),
                    )
                    .changed();
                ui.horizontal_wrapped(|ui| {
                    let scanning = self.devices.is_some();
                    let refresh = ui
                        .add_enabled_ui(!scanning, |ui| {
                            theme::control(ui, "Обновить устройства", ButtonKind::Quiet)
                        })
                        .inner;
                    if scanning {
                        ui.spinner();
                    } else if refresh.clicked() {
                        self.refresh_devices(ui.ctx());
                    }
                });
            });
        });
        card(ui, |ui| self.monitor_controls(ui));
        ui.add_enabled_ui(self.auto_rx.is_none(), |ui| {
            settings_section(ui, "Дополнительно", |ui| {
                caption(ui, "Передача голоса");
                let a = &mut self.cfg.audio;
                ui.horizontal_wrapped(|ui| {
                    for (mode, label) in [
                        (VoiceMode::VoiceActivity, "По голосу"),
                        (VoiceMode::PushToTalk, "По клавише"),
                    ] {
                        let selected = a.mode == mode;
                        if theme::toggle(ui, label, selected).clicked() && !selected {
                            a.mode = mode;
                            changed = true;
                        }
                    }
                });
                if matches!(a.mode, VoiceMode::VoiceActivity) {
                    if ui
                        .add(egui::Slider::new(&mut a.vad_threshold, 0.0..=1.0).text(tr("Порог")))
                        .changed()
                    {
                        a.automatic_gain = false;
                        changed = true;
                    }
                } else {
                    egui::ComboBox::new("ptt-key", tr("Клавиша"))
                        .selected_text(&a.push_to_talk_key)
                        .show_ui(ui, |ui| {
                            for key in (b'A'..=b'Z')
                                .map(|b| (b as char).to_string())
                                .chain(std::iter::once("Space".into()))
                            {
                                changed |= ui
                                    .selectable_value(&mut a.push_to_talk_key, key.clone(), key)
                                    .changed();
                            }
                        });
                    #[cfg(not(windows))]
                    note(
                        ui,
                        "Горячая клавиша работает в активном окне noCensorSpeak.",
                    );
                }
                changed |= ui
                    .checkbox(&mut a.noise_suppression, tr("Подавление фонового шума"))
                    .changed();
                caption(ui, "Битрейт голоса");
                let mut kb = a.bitrate / 1000;
                if ui
                    .add(egui::Slider::new(&mut kb, 16..=32).suffix(tr(" кбит/с")))
                    .changed()
                {
                    a.bitrate = kb * 1000;
                    changed = true;
                }
            });
        });
        if changed {
            self.auto_message.clear();
            self.dirty = Some(Instant::now());
            self.send(Command::Settings(self.cfg.audio.clone()));
        }
    }
}

/// Keep buttons and their focus rings inside the actual clipped column, even
/// when a sibling widget previously enlarged the nominal horizontal extent.
fn visible_settings_width(ui: &Ui) -> f32 {
    (ui.available_rect_before_wrap()
        .right()
        .min(ui.clip_rect().right())
        - ui.cursor().left()
        - 4.)
        .max(1.)
}

fn preferred_button_width(ui: &Ui, label: &str) -> f32 {
    ui.painter()
        .layout_no_wrap(tr(label).into(), theme::font(14., true), theme::TEXT)
        .size()
        .x
        .ceil()
        + 2. * ui.spacing().button_padding.x
        + 2.
}

/// Estimate wrapping height with the same font and padding as theme::button.
/// The widget may grow further if new glyph metrics are loaded by egui.
fn settings_button(
    ui: &mut Ui,
    label: &str,
    width: f32,
    min_height: f32,
    kind: ButtonKind,
    enabled: bool,
) -> egui::Response {
    let padding = ui.spacing().button_padding;
    let text_height = ui
        .painter()
        .layout(
            tr(label).into(),
            theme::font(14., true),
            theme::TEXT,
            (width - 2. * padding.x).max(1.),
        )
        .size()
        .y;
    let height = (text_height.ceil() + 2. * padding.y + 2.).max(min_height);
    theme::button(ui, label, egui::vec2(width, height), kind, enabled)
}

fn settings_section(ui: &mut Ui, title: &str, body: impl FnOnce(&mut Ui)) {
    egui::CollapsingHeader::new(theme::text(title, 14.0, true, theme::TEXT))
        .show_background(true)
        .show(ui, body);
}

fn devices(ui: &mut Ui, id: &str, names: &[String], value: &mut String, scanning: bool) -> bool {
    fn label(s: &str) -> &str {
        if s == "default" {
            tr("По умолчанию в системе")
        } else {
            s
        }
    }
    let mut changed = false;
    let combo = egui::ComboBox::from_id_salt(id)
        .width(ui.available_width())
        .truncate()
        .selected_text(label(value))
        .show_ui(ui, |ui| {
            for name in names {
                changed |= ui
                    .selectable_value(value, name.clone(), label(name))
                    .changed();
            }
        });
    combo.response.on_hover_text(label(value));
    // Keep an unplugged preference intact; never silently switch the user's input.
    if !scanning && value != "default" && !names.contains(value) {
        let missing = i18n::insert("устройство «{name}» недоступно", "{name}", value);
        ui.add(egui::Label::new(theme::text(&missing, 13., false, theme::WARNING)).wrap());
    }
    changed
}

const ADDRESS_HINT: &str = "Проверьте внешний адрес и порт в настройках сети";

fn valid_invite_address(text: &str) -> bool {
    // Match the existing host form: an empty override, a bare IP (uses the
    // configured port), or an IP socket address. No DNS or connectivity probe.
    let text = text.trim();
    text.is_empty()
        || text.parse::<std::net::SocketAddr>().is_ok()
        || text.parse::<std::net::IpAddr>().is_ok()
}

/// Destructive actions use a separate modal and default keyboard focus to Cancel.
/// Confirmation is transient, independent for each window and never serialized.
fn confirm_reset(ui: &mut Ui, enabled: bool, language: i18n::Language) -> bool {
    let label = "Вернуть настройки по умолчанию";
    let width = preferred_button_width(ui, label).min(visible_settings_width(ui));
    let trigger = settings_button(ui, label, width, theme::CONTROL, ButtonKind::Quiet, enabled);
    let id = egui::Id::new("confirm-profile-reset");
    let opened = trigger.clicked();
    let pass = ui.ctx().cumulative_pass_nr();
    let from_last_pass = ui
        .data(|d| d.get_temp::<u64>(id))
        .is_some_and(|last| pass.saturating_sub(last) <= 1);
    // If Settings closed from outside this view, never resurrect an old prompt.
    if !enabled || !(opened || from_last_pass) {
        return false;
    }
    let screen = ui.ctx().screen_rect();
    let compact = screen.width() < 400.;
    let padding = if compact { 16 } else { 20 };
    let outside = if compact { 16. } else { 24. };
    // Account for both sides of the actual frame, including its 1-point stroke.
    let width = ((screen.width() - 2. * outside).min(400.) - 2. * (padding as f32 + 1.)).max(1.);
    let rtl = matches!(language, i18n::Language::Arabic | i18n::Language::Urdu);
    let frame = egui::Frame::window(ui.style())
        .inner_margin(padding)
        .fill(theme::SURFACE)
        .stroke(egui::Stroke::new(1., theme::EDGE))
        .corner_radius(12);
    let modal = egui::Modal::new(id)
        .frame(frame)
        .backdrop_color(egui::Color32::from_black_alpha(156))
        .show(ui.ctx(), |ui| {
            ui.set_width(width);
            let align = if rtl {
                egui::Align::Max
            } else {
                egui::Align::Min
            };
            ui.with_layout(egui::Layout::top_down(align), |ui| {
                // These are two independent translated messages, with different roles.
                ui.spacing_mut().item_spacing.y = 0.;
                ui.add(
                    egui::Label::new(theme::text("Сбросить настройки?", 20., true, theme::TEXT))
                        .wrap(),
                );
                ui.add_space(8.);
                ui.add(
                    egui::Label::new(theme::text(
                        "Имя и настройки звука и сети будут сброшены. Язык интерфейса сохранится.",
                        14.,
                        false,
                        theme::SECONDARY,
                    ))
                    .wrap(),
                );
                ui.add_space(18.);
                let cancel_width = preferred_button_width(ui, "Отмена").max(100.);
                let reset_width = preferred_button_width(ui, "Сбросить").max(100.);
                let gap = 8.;
                let actions = |ui: &mut Ui, cancel_width, reset_width, stacked| {
                    let cancel = settings_button(
                        ui,
                        "Отмена",
                        cancel_width,
                        theme::CONTROL,
                        ButtonKind::Secondary,
                        true,
                    );
                    if opened {
                        cancel.request_focus();
                    }
                    if stacked {
                        ui.add_space(gap);
                    }
                    let reset = settings_button(
                        ui,
                        "Сбросить",
                        reset_width,
                        theme::CONTROL,
                        ButtonKind::Quiet,
                        true,
                    );
                    if cancel.clicked() {
                        Some(false)
                    } else if reset.clicked() {
                        Some(true)
                    } else {
                        None
                    }
                };
                if cancel_width + reset_width + gap <= width {
                    let direction = if rtl {
                        egui::Layout::right_to_left(egui::Align::Center)
                    } else {
                        egui::Layout::left_to_right(egui::Align::Center)
                    };
                    ui.with_layout(direction, |ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        // `add_space` in a horizontal layout does not add item spacing.
                        ui.add_space((width - cancel_width - reset_width - gap).max(0.));
                        actions(ui, cancel_width, reset_width, false)
                    })
                    .inner
                } else {
                    actions(ui, width, width, true)
                }
            })
            .inner
        });
    if modal.inner.is_some() || modal.should_close() {
        ui.data_mut(|d| d.remove::<u64>(id));
        trigger.request_focus();
        return modal.inner == Some(true);
    }
    ui.data_mut(|d| d.insert_temp(id, pass));
    false
}

#[cfg(test)]
mod tests {
    use super::valid_invite_address;

    #[test]
    fn profile_controls_fit_the_visible_width_with_all_translations() {
        use super::{
            egui, i18n, preferred_button_width, settings_button, theme, visible_settings_width,
        };
        let ctx = egui::Context::default();
        theme::configure_style(&ctx);
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(352., 416.));
        for &language in i18n::Language::ALL {
            i18n::use_language(language);
            let _output = ctx.run(
                egui::RawInput {
                    screen_rect: Some(rect),
                    ..Default::default()
                },
                |ctx| {
                    egui::CentralPanel::default().show(ctx, |ui| {
                        ui.set_width(480.); // A widened sibling must not resize the clipped viewport.
                        let clip = ui.clip_rect().intersect(rect);
                        ui.set_clip_rect(clip);
                        let label = "Вернуть настройки по умолчанию";
                        let width =
                            preferred_button_width(ui, label).min(visible_settings_width(ui));
                        let r = settings_button(
                            ui,
                            label,
                            width,
                            theme::CONTROL,
                            theme::ButtonKind::Quiet,
                            true,
                        );
                        assert!(
                            clip.contains_rect(r.rect),
                            "{language:?} {:?} not inside {clip:?}",
                            r.rect
                        );
                        assert!(r.rect.height() >= theme::CONTROL);
                    });
                },
            );
        }
        i18n::use_language(i18n::Language::English);
    }

    #[test]
    fn address_field_accepts_the_host_forms_without_connecting() {
        for ok in [
            "",
            "  ",
            "127.0.0.1",
            " 127.0.0.1:47000 ",
            "::1",
            "[::1]:47000",
        ] {
            assert!(valid_invite_address(ok), "{ok:?}");
        }
        for bad in [
            "127.0.0",
            "127.0.0.1:",
            "room-name",
            "127.0.0.1:70000",
            "[::1]:invalid",
        ] {
            assert!(!valid_invite_address(bad), "{bad:?}");
        }
    }
}
