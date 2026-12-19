use super::theme::ButtonKind;
use super::*;
use crate::audio::VoiceMode;

impl App {
    pub(super) fn automatic_button(&mut self, ui: &mut Ui) {
        let busy = self.auto_rx.is_some();
        let button = ui
            .add_enabled_ui(!busy, |ui| {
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

    fn toggle_monitor(&mut self, ctx: &egui::Context) {
        if self.checking {
            self.checking = false;
            self.level = 0.;
            if self.page == Page::Home {
                self.stop_session();
            } else {
                self.send(Command::Monitor(false));
            }
        } else if self.page == Page::Home {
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
    pub(super) fn close_settings(&mut self) {
        if self.checking {
            self.checking = false;
            self.level = 0.;
            if self.page == Page::Home {
                self.stop_session();
            } else {
                self.send(Command::Monitor(false));
            }
        }
        self.save();
        self.settings = false;
        self.licenses = None;
    }
    pub(super) fn settings_navigation(&mut self, ui: &mut Ui) {
        title(ui, "Настройки");
        ui.horizontal_wrapped(|ui| {
            for (tab, label) in ["Аудио", "Сеть", "Профиль"].into_iter().enumerate()
            {
                if theme::tab(ui, label, self.settings_tab == tab).clicked() {
                    self.settings_tab = tab;
                }
            }
        });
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
                        field(
                            ui,
                            &mut self.external,
                            "Автоматически · или укажите IP и порт",
                            false,
                            96,
                        );
                    });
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
                #[cfg(windows)]
                if self.tray.is_some() {
                    note(ui, "Крестик скрывает окно рядом с часами. Нажмите значок noCensorSpeak, чтобы вернуться. Для полного выхода нажмите значок правой кнопкой и выберите «Выйти».");
                }
                note(
                    ui,
                    concat!("noCensorSpeak ", env!("CARGO_PKG_VERSION")),
                );
                #[cfg(windows)]
                self.updates.profile(ui);
                if theme::control(ui, "Лицензии", ButtonKind::Quiet).clicked() {
                    self.licenses = Some(licenses::Reader::default());
                }
                if ui
                    .add_enabled_ui(self.page == Page::Home, |ui| {
                        theme::control(ui, "Вернуть настройки по умолчанию", ButtonKind::Quiet)
                    })
                    .inner
                    .clicked()
                {
                    self.cfg = Config { language: self.cfg.language, ..Config::default() };
                    self.external.clear();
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
                changed |= devices(ui, "input", &self.inputs, &mut a.input_device);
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
                ui.add_space(3.);
                caption(ui, "Наушники или динамики");
                changed |= devices(ui, "output", &self.outputs, &mut a.output_device);
                changed |= ui
                    .add(
                        egui::Slider::new(&mut a.output_volume, 0..=200)
                            .suffix(" %")
                            .text(tr("Громкость")),
                    )
                    .changed();
                if theme::control(ui, "Обновить устройства", ButtonKind::Quiet).clicked() {
                    self.refresh_devices(ui.ctx());
                }
            });
            card(ui, |ui| {
                caption(ui, "Проверка микрофона");
                note(ui, "Во время проверки вы слышите себя в выбранном устройстве вывода. Передача в комнату приостановлена.");
                let label = if self.checking {
                    "Завершить проверку"
                } else {
                    "Проверить микрофон"
                };
                if theme::control(ui, label, ButtonKind::Secondary).clicked() {
                    self.toggle_monitor(ui.ctx());
                }
                if self.checking {
                    ui.add(
                        egui::ProgressBar::new(self.level.clamp(0., 1.))
                            .fill(GREEN)
                            .text(tr("Уровень микрофона")),
                    );
                }
            });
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
                    note(ui, "Горячая клавиша работает в активном окне noCensorSpeak.");
                }
                changed |= ui
                    .checkbox(&mut a.noise_suppression, tr("Подавление фонового шума"))
                    .changed();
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

fn settings_section(ui: &mut Ui, title: &str, body: impl FnOnce(&mut Ui)) {
    egui::CollapsingHeader::new(theme::text(title, 14.0, true, theme::TEXT))
        .show_background(true)
        .show(ui, body);
}

fn devices(ui: &mut Ui, id: &str, names: &[String], value: &mut String) -> bool {
    fn label(s: &str) -> &str {
        if s == "default" {
            tr("По умолчанию в системе")
        } else {
            s
        }
    }
    let mut changed = false;
    egui::ComboBox::from_id_salt(id)
        .width(ui.available_width())
        .selected_text(label(value))
        .show_ui(ui, |ui| {
            for name in names {
                changed |= ui
                    .selectable_value(value, name.clone(), label(name))
                    .changed();
            }
        });
    changed
}
