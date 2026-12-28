use super::*;
use crate::i18n::Language;
use egui::{Event as Input, Modifiers, Pos2, RawInput};
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::thread;

struct Registry(PathBuf);

impl Registry {
    fn new() -> Self {
        let mut bytes = [0; 16];
        getrandom::getrandom(&mut bytes).unwrap();
        let nonce = u128::from_le_bytes(bytes);
        Self(std::env::temp_dir().join(format!("nocensorspeak-smoke-{nonce:032x}")))
    }

    fn launch(&self) -> Instance {
        Instance::acquire_in(&self.0).unwrap()
    }
}

impl Drop for Registry {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct Window {
    app: App,
    ctx: egui::Context,
    frame: eframe::Frame,
    output: egui::FullOutput,
    size: egui::Vec2,
    scale: f32,
}

impl Window {
    fn new(instance: Instance) -> Self {
        Self::with_config(
            instance,
            Config {
                language: Language::Russian,
                ..Config::default()
            },
        )
    }

    fn with_config(instance: Instance, cfg: Config) -> Self {
        assert!(!instance.uses_primary_profile());
        let ctx = egui::Context::default();
        configure_style(&ctx);
        let logo = ctx.load_texture(
            "smoke",
            egui::ColorImage::new([1, 1], BG),
            Default::default(),
        );
        let mut window = Self {
            app: App {
                #[cfg(windows)]
                updates: Default::default(),
                #[cfg(windows)]
                tray: None,
                cfg,
                dirty: None,
                save_failed: false,
                session: None,
                instance: Some(instance),
                replacing: None,
                logo,
                page: Page::Home,
                settings: false,
                settings_tab: 0,
                licenses: None,
                devices: None,
                auto_rx: None,
                auto_message: String::new(),
                inputs: vec!["default".into()],
                outputs: vec!["default".into()],
                external: String::new(),
                key: String::new(),
                invite: None,
                show_invite: false,
                copied: None,
                route: None,
                game: Default::default(),
                members: Vec::new(),
                own: 0,
                rtt: None,
                host: false,
                confirm_close: Default::default(),
                muted: false,
                deaf: false,
                checking: false,
                level: 0.0,
                ptt_down: false,
                activity: HashMap::new(),
                chat: Default::default(),
                gains: HashMap::new(),
                selected: None,
                reconnecting: false,
                connection_stage: None,
                guest_route: None,
                input_warning: None,
                output_warning: None,
                warning: String::new(),
                fatal: false,
            },
            ctx,
            frame: eframe::Frame::_new_kittest(),
            output: Default::default(),
            size: egui::vec2(440.0, 552.0),
            scale: 1.0,
        };
        window.run(Vec::new());
        assert!(window.ctx.style().visuals.dark_mode);
        window
    }

    fn run(&mut self, events: Vec<Input>) {
        self.render(events, false);
    }

    fn render(&mut self, events: Vec<Input>, inspect_layout: bool) {
        let mut input = RawInput {
            screen_rect: Some(egui::Rect::from_min_size(Pos2::ZERO, self.size)),
            system_theme: Some(egui::Theme::Light),
            focused: true,
            events,
            ..Default::default()
        };
        input
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .native_pixels_per_point = Some(self.scale);
        // The Windows end-of-pass shaper replaces Indic and RTL labels with textures.
        // Inspect their text and clipping bounds before that conversion.
        let mut layout = Vec::new();
        self.output = self.ctx.run(input, |ctx| {
            eframe::App::update(&mut self.app, ctx, &mut self.frame);
            if inspect_layout {
                layout.clear();
                let layers: Vec<_> = ctx.memory(|memory| memory.layer_ids().collect());
                ctx.graphics(|graphics| {
                    for layer in layers {
                        if let Some(paint) = graphics.get(layer) {
                            layout.extend(paint.all_entries().cloned());
                        }
                    }
                });
            }
        });
        if inspect_layout {
            self.output.shapes = layout;
        }
    }

    fn label_rect(&self, label: &str) -> Option<(egui::Rect, egui::Rect)> {
        fn find(shape: &egui::epaint::Shape, label: &str) -> Option<egui::Rect> {
            match shape {
                egui::epaint::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.visual_bounding_rect())
                }
                egui::epaint::Shape::Vec(shapes) => {
                    shapes.iter().find_map(|shape| find(shape, label))
                }
                _ => None,
            }
        }

        self.output.shapes.iter().find_map(|item| {
            let rect = find(&item.shape, label)?;
            item.clip_rect
                .contains(rect.center())
                .then_some((rect, item.clip_rect))
        })
    }

    fn label(&self, label: &str) -> Option<Pos2> {
        self.label_rect(label).map(|(rect, _)| rect.center())
    }

    fn fully_visible_label(&self, label: &str) -> Option<egui::Rect> {
        let (rect, clip) = self.label_rect(label)?;
        let screen = egui::Rect::from_min_size(Pos2::ZERO, self.size);
        clip.intersect(screen).contains_rect(rect).then_some(rect)
    }

    fn audio_status_icon(
        &self,
        member_id: u64,
        status: member_icons::AudioStatus,
    ) -> Option<egui::Rect> {
        self.ctx
            .read_response(status.id(member_id))
            .filter(|response| response.interact_rect.contains_rect(response.rect))
            .map(|response| response.rect)
    }

    fn click(&mut self, label: &str) {
        let pos = self
            .label(label)
            .unwrap_or_else(|| panic!("Control '{label}' is not visible"));
        let button = |pressed| Input::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Modifiers::NONE,
        };
        self.run(vec![Input::PointerMoved(pos), button(true)]);
        self.run(vec![button(false)]);
    }

    fn enter(&mut self, hint: &str, text: &str) {
        self.click(hint);
        self.run(vec![Input::Paste(text.to_owned())]);
    }

    fn scroll(&mut self, delta: f32) {
        self.run(vec![
            Input::PointerMoved(egui::pos2(self.size.x / 2.0 - 30.0, self.size.y - 52.0)),
            Input::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, delta),
                modifiers: Modifiers::NONE,
            },
        ]);
    }

    fn show_label(&mut self, label: &str, scroll: f32) {
        if self.label(label).is_none() {
            self.scroll(scroll);
            self.wait_for(|window| window.label(label).is_some());
        }
    }

    fn choose_push_to_talk(&mut self) {
        self.show_label("Дополнительно", -320.0);
        self.click("Дополнительно");
        self.run(Vec::new());
        self.show_label("По клавише", -320.0);
        self.click("По клавише");
    }

    fn closes(&self) -> bool {
        self.output.viewport_output.values().any(|viewport| {
            viewport
                .commands
                .iter()
                .any(|command| matches!(command, egui::ViewportCommand::Close))
        })
    }

    fn wait_for(&mut self, condition: impl Fn(&Self) -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !condition(self) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(15));
            self.run(Vec::new());
        }
        assert!(
            condition(self),
            "Timed out waiting for screen. Warning: {}",
            self.app.warning
        );
    }

    fn prevent_audio_io(&mut self) {
        // Native audio device names cannot contain NUL. An unmatched selection opens no stream.
        let unavailable = "noCensorSpeak smoke test\0";
        self.app.cfg.audio.input_device = unavailable.into();
        self.app.cfg.audio.output_device = unavailable.into();
    }
}

#[test]
fn default_profile_opens_english_home_and_can_switch_languages_from_settings() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let cfg = Config::default();
    assert_eq!(cfg.language, Language::English);
    let mut window = Window::with_config(registry.launch(), cfg);
    window.click("Open a separate window");
    window.run(Vec::new());

    assert!(window.fully_visible_label("Voice rooms").is_some());
    assert!(window.fully_visible_label("Create room").is_some());
    let username = "Создать комнату";
    window.enter("Room display name", username);
    assert!(window.fully_visible_label(username).is_some());

    window.click("Settings");
    window.run(Vec::new());
    window.click("Profile");
    window.run(Vec::new());
    assert!(window.fully_visible_label("Language").is_some());
    assert!(window.fully_visible_label("Username").is_some());

    window.click("English");
    window.run(Vec::new());
    window.wait_for(|window| window.fully_visible_label("Español").is_some());
    window.click("Español");
    window.run(Vec::new());
    assert_eq!(window.app.cfg.language, Language::Spanish);
    assert!(window.fully_visible_label("Idioma").is_some());
    assert!(window.fully_visible_label("Nombre de usuario").is_some());
    assert!(window.fully_visible_label(username).is_some());
    window.click("Listo");
    window.run(Vec::new());
    assert!(window.fully_visible_label("Salas de voz").is_some());
    assert!(window.fully_visible_label("Crear sala").is_some());
    assert!(window.fully_visible_label(username).is_some());

    window.click("Ajustes");
    window.run(Vec::new());
    window.click("Español");
    window.run(Vec::new());
    // Reopening centers the list on the selected language. Scroll inside the popup.
    if window.fully_visible_label("简体中文").is_none() {
        let pos = window.label("Français").expect("Language list is open");
        window.run(vec![
            Input::PointerMoved(pos),
            Input::MouseWheel {
                unit: egui::MouseWheelUnit::Point,
                delta: egui::vec2(0.0, 260.0),
                modifiers: Modifiers::NONE,
            },
        ]);
    }
    window.wait_for(|window| window.fully_visible_label("简体中文").is_some());
    window.click("简体中文");
    window.run(Vec::new());
    assert_eq!(window.app.cfg.language, Language::Chinese);
    assert!(window.fully_visible_label("语言").is_some());
    assert!(window.fully_visible_label("用户名").is_some());
    assert!(window.fully_visible_label(username).is_some());
    window.click("完成");
    window.run(Vec::new());
    assert!(window.fully_visible_label("语音房间").is_some());
    assert!(window.fully_visible_label("创建房间").is_some());
    assert!(window.fully_visible_label(username).is_some());
    assert_eq!(window.app.cfg.username, username);
}

#[test]
fn participant_named_after_a_ui_action_keeps_their_name() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::with_config(registry.launch(), Config::default());
    window.click("Open a separate window");
    window.app.own = 1;
    window.app.page = Page::Room;
    let username = "Создать комнату";
    window.app.apply_updates(
        &window.ctx,
        [Update::Room(Event::Members(vec![
            Member {
                id: 1,
                name: "Host".into(),
                muted: false,
                deaf: false,
            },
            Member {
                id: 2,
                name: username.into(),
                muted: false,
                deaf: false,
            },
        ]))],
    );
    window.run(Vec::new());
    assert!(window.fully_visible_label("Participants").is_some());
    assert!(window.fully_visible_label(username).is_some());
    assert!(window.label("Create room").is_none());
}

#[test]
fn chat_controls_fit_in_each_language_and_do_not_translate_messages() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.app.own = 1;
    window.app.page = Page::Room;
    window.app.chat.available = true;
    window.app.chat.open = true;
    let literal = "Создать комнату";
    window.app.chat.receive(
        crate::network::ChatLine {
            id: 2,
            name: "Friend".into(),
            text: literal.into(),
        },
        1,
    );
    for &language in Language::ALL {
        window.app.cfg.language = language;
        for (width, scale) in [(352., 1.), (440., 1.5), (540., 2.)] {
            window.size = egui::vec2(width, 552.);
            window.scale = scale;
            window.run(Vec::new());
            window.render(Vec::new(), true);
            // The pinned toolbar and composer share the same narrow viewport.
            // A translated toolbar overflowing horizontally must not expand the chat body.
            for label in [
                "К комнате",
                "Выкл. микрофон",
                "Выкл. звук",
                "Отправить",
                "Сообщение",
            ] {
                let translated = crate::i18n::tr(label);
                assert!(
                    window.fully_visible_label(translated).is_some(),
                    "{language:?} {width} {translated}"
                );
            }
            assert!(window.fully_visible_label(literal).is_some());
        }
    }
}

#[test]
fn home_fields_stay_visible_for_every_interface_language() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");

    for &language in Language::ALL {
        window.app.cfg.language = language;
        for size in [egui::vec2(352.0, 416.0), egui::vec2(440.0, 552.0)] {
            window.size = size;
            let screen = egui::Rect::from_min_size(Pos2::ZERO, size);
            for scale in [1.0, 1.5, 2.0] {
                window.scale = scale;
                window.run(Vec::new());
                // A response read after Context::run can still refer to the prior pass.
                window.run(Vec::new());
                assert_eq!(window.output.pixels_per_point, scale);
                for id in ["home-name", "home-invite"] {
                    let response = window
                        .ctx
                        .read_response(egui::Id::new(id))
                        .expect("Home field has a response");
                    assert!(
                        screen
                            .intersect(response.interact_rect)
                            .contains_rect(response.rect),
                        "{id} clipped for {language:?} at {size:?} with {scale}× DPI. Field {:?}, hit rect {:?}, screen {screen:?}",
                        response.rect, response.interact_rect,
                    );
                }
            }
        }
    }
}

#[test]
fn home_layout_keeps_controls_visible_across_window_sizes_and_scales() {
    let registry = Registry::new();
    let _primary = registry.launch();

    for (size, stacked) in [
        (egui::vec2(352.0, 416.0), true),
        (egui::vec2(440.0, 552.0), false),
        (egui::vec2(860.0, 620.0), false),
    ] {
        let mut window = Window::new(registry.launch());
        window.click("Открыть отдельное окно");
        window.size = size;

        for scale in [1.0, 1.25, 1.5, 2.0] {
            window.scale = scale;
            window.run(Vec::new());
            assert_eq!(window.output.pixels_per_point, scale);

            let visible = |label| {
                window.fully_visible_label(label).unwrap_or_else(|| {
                    panic!("Control '{label}' is clipped at {size:?} with {scale}× DPI")
                })
            };
            for label in [
                "noCensorSpeak",
                "Настройки",
                "Голосовые комнаты",
                "Имя в комнате",
                "Создать комнату",
                "Ключ приглашения",
            ] {
                visible(label);
            }

            let invite = visible("Вставьте ключ комнаты");
            let join = visible("Подключиться");
            if stacked {
                assert!(invite.bottom() < join.top());
            } else {
                assert!(invite.right() < join.left());
                assert!(join.y_range().contains(invite.center().y));
                visible("Настроить автоматически");
            }
        }
    }
}

#[test]
fn connection_stage_wraps_and_clears_on_admission_and_cancel() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.size = egui::vec2(352.0, 416.0);
    window.scale = 2.0;
    window.app.page = Page::Connecting;
    let stage = "Устанавливаем защищённое соединение по локальной сети…";
    window
        .app
        .apply_updates(&window.ctx, [Update::Room(Event::Connecting(stage))]);
    window.run(Vec::new());
    assert!(window.fully_visible_label(stage).is_some());
    assert!(window.fully_visible_label("Отменить").is_some());

    window.app.apply_updates(
        &window.ctx,
        [Update::Room(Event::Ready {
            own_id: 2,
            invite: None,
        })],
    );
    window.run(Vec::new());
    assert!(window.label(stage).is_none());
    assert!(window.app.connection_stage.is_none());
    window.app.apply_updates(
        &window.ctx,
        [
            Update::Room(Event::Reconnecting),
            Update::Room(Event::Connecting(stage)),
        ],
    );
    window.run(Vec::new());
    assert!(window.fully_visible_label(stage).is_some());
    window.app.page = Page::Connecting;
    window.run(Vec::new());
    window.click("Отменить");
    assert!(window.app.page == Page::Home);
    assert!(window.app.connection_stage.is_none());
}

#[test]
fn failed_profile_save_remains_pending_and_visible_until_retry() {
    let registry = Registry::new();
    let primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.app.instance = Some(primary);
    window.app.cfg.username = "Имя для сохранения".into();
    window.app.dirty = Some(Instant::now());
    window
        .app
        .save_with(|_| Err(std::io::ErrorKind::PermissionDenied.into()));
    assert!(window.app.dirty.is_some());

    window.app.page = Page::Connecting;
    window.app.warning = "Проверяем подключение".into();
    window.output = window.ctx.run(RawInput::default(), |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| window.app.screen_content(ui));
    });
    assert!(window.label(SAVE_WARNING).is_some());
    assert!(window.label("Проверяем подключение").is_some());

    window.app.save_with(|cfg| {
        assert_eq!(cfg.username, "Имя для сохранения");
        Ok(())
    });
    assert!(window.app.dirty.is_none());
    assert!(!window.app.save_failed);
}

#[test]
fn restored_output_clears_its_warning_while_other_issues_remain_visible() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.app.page = Page::Room;
    let input = "Микрофон недоступен";
    let output = "Подключение к устройству вывода прервано";
    let other = "Ретранслятор недоступен";
    window.app.apply_updates(
        &window.ctx,
        [
            Update::AudioDevice {
                input: true,
                warning: Some(input.into()),
            },
            Update::AudioDevice {
                input: false,
                warning: Some(output.into()),
            },
            Update::Warning(other.into()),
        ],
    );
    window.run(Vec::new());
    assert!(window.label(output).is_some());
    window.app.apply_updates(
        &window.ctx,
        [Update::AudioDevice {
            input: false,
            warning: None,
        }],
    );
    window.run(Vec::new());
    assert!(window.label(output).is_none());
    assert!(window.label(input).is_some());
    assert!(window.label(other).is_some());
    window.app.leave();
    assert!(window.app.input_warning.is_none());
}

#[test]
fn compact_home_scrolls_and_displays_localized_validation() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.size = egui::vec2(352.0, 416.0);
    window.scale = 2.0;
    window.run(Vec::new());

    let settings = window.fully_visible_label("Настройки").unwrap();
    let heading = window.fully_visible_label("Голосовые комнаты").unwrap();
    let privacy =
        "Голос зашифрован. При прямом соединении IP собеседников доступен хосту, а его IP — подключившимся гостям.";
    window.scroll(-640.0);
    window.wait_for(|window| window.fully_visible_label(privacy).is_some());
    assert!(window
        .fully_visible_label("Настроить автоматически")
        .is_some());
    assert_eq!(window.fully_visible_label("Настройки"), Some(settings));
    assert_ne!(
        window.fully_visible_label("Голосовые комнаты"),
        Some(heading)
    );

    window.scroll(640.0);
    window.wait_for(|window| window.fully_visible_label("Голосовые комнаты").is_some());
    window.click("Создать комнату");
    let missing_name = "Введите имя от 1 до 32 видимых символов";
    window.wait_for(|window| window.fully_visible_label(missing_name).is_some());
    assert_eq!(window.app.warning, missing_name);

    let invalid_key = "invalid-room-key";
    window.enter("Имя в комнате", "Участник smoke");
    window.enter("Вставьте ключ комнаты", invalid_key);
    assert_eq!(window.app.key, invalid_key);
    assert!(window.label(invalid_key).is_none());
    let mask = egui::epaint::text::PASSWORD_REPLACEMENT_CHAR
        .to_string()
        .repeat(invalid_key.chars().count());
    assert!(window.fully_visible_label(&mask).is_some());

    window.click("Подключиться");
    let invalid_format = "Неверный формат ключа";
    window.wait_for(|window| window.fully_visible_label(invalid_format).is_some());
    assert_eq!(window.app.warning, invalid_format);
    assert_eq!(window.app.key, invalid_key);
    assert!(window.app.page == Page::Home);
}

#[test]
fn launches_separately_cancels_or_replaces_previous_instances() {
    let registry = Registry::new();
    let primary = registry.launch();
    assert!(primary.uses_primary_profile());

    let mut canceled = Window::new(registry.launch());
    assert!(canceled.label("noCensorSpeak уже открыт").is_some());
    assert!(canceled.label("Открыть отдельное окно").is_some());
    assert!(canceled.label("Закрыть предыдущие и открыть").is_some());
    canceled.click("Не открывать");
    assert!(canceled.closes());
    drop(canceled);
    assert!(!primary.should_close());

    let mut isolated = Window::new(registry.launch());
    isolated.click("Открыть отдельное окно");
    isolated.run(Vec::new());
    assert!(isolated.label("Голосовые комнаты").is_some());
    assert!(!isolated
        .app
        .instance
        .as_ref()
        .unwrap()
        .uses_primary_profile());
    assert!(!primary.should_close());

    let mut replacement = Window::new(registry.launch());
    replacement.click("Закрыть предыдущие и открыть");
    isolated.wait_for(|window| window.closes() && primary.should_close());
    drop(isolated);
    drop(primary);

    // Receive the handoff before the real UI's persistent profile load runs.
    let (instance, result) = replacement
        .app
        .replacing
        .take()
        .unwrap()
        .recv_timeout(Duration::from_secs(3))
        .unwrap();
    result.unwrap();
    assert!(instance.uses_primary_profile());
}

#[test]
fn enters_a_name_hosts_joins_and_leaves_a_room() {
    let registry = Registry::new();
    let _primary = registry.launch();

    let mut host = Window::new(registry.launch());
    host.click("Открыть отдельное окно");
    host.run(Vec::new());
    host.click("Создать комнату");
    assert!(host.app.warning.contains("Введите имя"));
    host.enter("Имя в комнате", "Хост smoke");
    assert_eq!(host.app.cfg.username, "Хост smoke");
    host.prevent_audio_io();
    let socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    host.app.cfg.port = socket.local_addr().unwrap().port();
    host.app.cfg.auto_network = false;
    host.app.external = "127.0.0.1".into();
    drop(socket);
    host.click("Создать комнату");
    host.wait_for(|window| {
        window.label("Голосовая комната").is_some()
            && window
                .label("Хост smoke · вы · создатель комнаты")
                .is_some()
    });
    assert!(host.label("Вы — хост").is_some());

    host.click("Копировать ключ");
    let key = host
        .output
        .platform_output
        .commands
        .iter()
        .find_map(|command| match command {
            egui::OutputCommand::CopyText(text) => Some(text.clone()),
            _ => None,
        })
        .expect("Copy button emits an egui clipboard command");

    let mut guest = Window::new(registry.launch());
    guest.click("Открыть отдельное окно");
    guest.run(Vec::new());
    assert!(guest.app.cfg.username.is_empty());
    guest.enter("Имя в комнате", "Гость smoke");
    guest.prevent_audio_io();
    guest.enter("Вставьте ключ комнаты", &key);
    guest.click("Подключиться");
    guest.wait_for(|window| window.label("Гость smoke · вы").is_some());
    assert!(guest.app.key.is_empty());
    assert!(guest.label("Хост smoke · создатель комнаты").is_some());
    host.wait_for(|window| window.label("Гость smoke").is_some());

    guest.click("Чат");
    guest.run(Vec::new());
    guest.enter("Сообщение", "Привет из комнаты!");
    guest.click("Отправить");
    host.wait_for(|window| window.label("Чат · 1").is_some());
    host.click("Чат · 1");
    host.wait_for(|window| window.label("Привет из комнаты!").is_some());
    host.enter("Сообщение", "Вижу!");
    host.run(vec![Input::Key {
        key: egui::Key::Enter,
        physical_key: None,
        pressed: true,
        repeat: false,
        modifiers: Modifiers::NONE,
    }]);
    guest.wait_for(|window| window.label("Вижу!").is_some());
    guest.click("К комнате");
    host.click("К комнате");
    guest.run(Vec::new());
    host.run(Vec::new());

    assert!(guest.label("Копировать адрес").is_none());
    host.click("Поделиться игрой…");
    host.run(Vec::new());
    let game_socket = UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let game_port = game_socket.local_addr().unwrap().port();
    host.show_label("Номер порта из настроек игры", -240.0);
    host.enter("Номер порта из настроек игры", &game_port.to_string());
    host.show_label("Открыть доступ", -240.0);
    host.click("Открыть доступ");
    guest.wait_for(|window| window.label("Копировать адрес").is_some());
    guest.click("Копировать адрес");
    assert!(guest.output.platform_output.commands.iter().any(|command| {
        matches!(command, egui::OutputCommand::CopyText(value)
            if value.parse::<std::net::SocketAddrV4>().is_ok_and(|address| address.ip().is_loopback() && address.port() != 0))
    }));
    host.wait_for(|window| window.label("Закрыть доступ к игре").is_some());
    host.click("Закрыть доступ к игре");
    guest.wait_for(|window| window.label("Игровой сервер").is_none());
    host.scroll(400.0);
    host.wait_for(|window| window.label("Гость smoke").is_some());
    let guest_id = host
        .app
        .members
        .iter()
        .find(|m| m.name == "Гость smoke")
        .unwrap()
        .id;
    use member_icons::AudioStatus::{Deaf, Muted};
    assert!(host.audio_status_icon(guest_id, Muted).is_none());
    assert!(host.audio_status_icon(guest_id, Deaf).is_none());
    guest.click("Выкл. микрофон");
    host.wait_for(|window| window.audio_status_icon(guest_id, Muted).is_some());
    assert!(host.audio_status_icon(guest_id, Deaf).is_none());
    guest.click("Выкл. звук");
    host.wait_for(|window| window.audio_status_icon(guest_id, Deaf).is_some());
    let mic = host.audio_status_icon(guest_id, Muted).unwrap();
    let headphones = host.audio_status_icon(guest_id, Deaf).unwrap();
    assert!(!mic.intersects(headphones));
    guest.click("Включить микрофон");
    host.wait_for(|window| window.audio_status_icon(guest_id, Muted).is_none());
    assert!(host.audio_status_icon(guest_id, Deaf).is_some());
    host.click("Гость smoke");
    assert!(host.label("Отключить участника у меня").is_some());
    host.click("Отключить участника у меня");
    assert!(host.app.gains.values().any(|gain| *gain == 0.0));

    // Do not tick the guest UI until the session itself has wiped its transcript.
    let guest_chat = guest.app.chat.buffer.clone();
    let host_chat = host.app.chat.buffer.clone();
    {
        let mut buffer = guest_chat.lock().unwrap();
        assert_eq!(buffer.lines.len(), 2);
        buffer.draft = "unsent draft".to_owned();
    }
    host.show_label("Закрыть комнату", -280.0);
    host.click("Закрыть комнату");
    host.wait_for(|w| w.fully_visible_label("Отменить").is_some());
    host.click("Отменить");
    host.run(Vec::new());
    assert!(host.app.page == Page::Room);
    assert_eq!(host_chat.lock().unwrap().lines.len(), 2);
    host.show_label("Закрыть комнату", -500.0);
    host.click("Закрыть комнату");
    host.wait_for(|w| w.fully_visible_label("Отменить").is_some());
    host.click("Закрыть комнату");
    let until = Instant::now() + Duration::from_secs(5);
    while !guest_chat.lock().unwrap().closed && Instant::now() < until {
        thread::sleep(Duration::from_millis(10));
    }
    for shared in [&guest_chat, &host_chat] {
        let buffer = shared.lock().unwrap();
        assert!(buffer.closed && buffer.lines.is_empty() && buffer.draft.is_empty());
        assert_eq!(buffer.unread, 0);
        assert!(buffer.editor.is_none());
    }
    guest.wait_for(|window| window.label("Голосовые комнаты").is_some());
    let message =
        "Комната закрыта. Приглашение больше не действует.\nСоздатель комнаты — Хост smoke";
    assert_eq!(guest.app.warning, message);
    guest.show_label(message, -240.0);
    assert!(host.app.invite.is_none());
}

#[test]
fn license_reader_wraps_scrolls_and_reaches_the_last_line() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.run(vec![]);
    window.click("Настройки");
    window.run(vec![]);
    window.click("Профиль");
    window.click("Лицензии");
    let first = "noCensorSpeak · Source-Available";
    let last = "OTHER DEALINGS IN THE FONT SOFTWARE.";
    for (width, height, scale) in [(440., 552., 1.0), (352., 416., 1.5), (440., 552., 2.0)] {
        window.size = egui::vec2(width, height);
        window.scale = scale;
        window.run(vec![]);
        window.click("В начало");
        window.run(vec![]);
        let (heading, clip) = window.label_rect(first).unwrap();
        let viewport = clip.intersect(egui::Rect::from_min_size(Pos2::ZERO, window.size));
        assert!(viewport.contains_rect(heading));
        let toolbar = window.fully_visible_label("В конец").unwrap();
        let (tracked, start) = window
            .output
            .shapes
            .iter()
            .find_map(|item| {
                let egui::Shape::Text(text) = &item.shape else {
                    return None;
                };
                let rect = text.visual_bounding_rect();
                let line = text.galley.text();
                (item.clip_rect == clip
                    && viewport.contains_rect(rect)
                    && rect.top() >= heading.top() + 60.
                    && !line.trim().is_empty())
                .then(|| (line.to_owned(), rect.top()))
            })
            .expect("A document row must stay visible for the next 48 points of scrolling");
        let mut previous = start;
        for _ in 0..16 {
            window.scroll(-3.);
            let y = window.fully_visible_label(&tracked).unwrap().top();
            assert!(
                y <= previous + 1. && previous - y < 9.,
                "Unexpected scroll jump: {previous} -> {y}"
            );
            assert_eq!(window.fully_visible_label("В конец"), Some(toolbar));
            previous = y;
        }
        assert!(previous < start - 20.);
        window.scroll(-450.);
        window.wait_for(|w| w.label(first).is_none());
        window.click("В конец");
        window.wait_for(|w| w.fully_visible_label(last).is_some());
        for shape in &window.output.shapes {
            if let egui::Shape::Text(text) = &shape.shape {
                let rect = text.visual_bounding_rect();
                assert!(
                    rect.right() <= width && rect.left() >= 0.,
                    "Horizontal overflow at {scale}×: {rect:?}"
                );
            }
        }
    }
    window.click("В начало");
    window.run(vec![]);
    let origin = window.label(first).unwrap();
    let middle = |pressed| Input::PointerButton {
        pos: origin,
        button: egui::PointerButton::Middle,
        pressed,
        modifiers: Modifiers::NONE,
    };
    window.run(vec![Input::PointerMoved(origin), middle(true)]);
    window.run(vec![middle(false)]);
    window.run(vec![Input::PointerMoved(origin + egui::vec2(0., 110.))]);
    window.wait_for(|w| w.label(first).is_none());
    window.click("К профилю");
    window.run(vec![]);
    assert!(window.fully_visible_label("Имя пользователя").is_some());
}

#[test]
fn settings_keep_audio_network_and_profile_changes_in_the_isolated_window() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.run(Vec::new());
    window.click("Настройки");
    window.run(Vec::new());
    assert!(window.label("Микрофон").is_some());
    assert!(window.label("Наушники или динамики").is_some());
    window.show_label("Проверить микрофон", -320.0);
    window.choose_push_to_talk();
    assert_eq!(window.app.cfg.audio.mode, audio::VoiceMode::PushToTalk);
    window.show_label("Сеть", 560.0);
    window.click("Сеть");
    assert!(window.label("Локальный UDP-порт").is_some());
    window.enter("Автоматически · или укажите IP и порт", "127.0.0.1:47001");
    assert_eq!(window.app.external, "127.0.0.1:47001");
    window.show_label("Пока недоступен. Планируется по подписке.", -240.0);
    let previous = toml::to_string(&window.app.cfg).unwrap();
    window.click("Приватный режим");
    assert_eq!(toml::to_string(&window.app.cfg).unwrap(), previous);
    assert!(window.app.settings && window.app.session.is_none());
    window.click("Профиль");
    assert!(window
        .label("Имя и настройки этого окна действуют до выхода из приложения.")
        .is_some());
    window.enter("Введите имя", "Временный");
    window.click("Готово");
    window.run(Vec::new());
    assert_eq!(window.app.cfg.username, "Временный");
    assert!(window.label("Голосовые комнаты").is_some());

    window.click("Настройки");
    window.run(Vec::new());
    window.show_label("Вернуть настройки по умолчанию", -240.0);
    window.click("Вернуть настройки по умолчанию");
    window.wait_for(|w| w.fully_visible_label("Сбросить").is_some());
    assert_eq!(window.app.cfg.username, "Временный");
    window.click("Отмена");
    window.run(Vec::new());
    assert_eq!(window.app.cfg.username, "Временный");
    window.click("Вернуть настройки по умолчанию");
    window.wait_for(|w| w.fully_visible_label("Сбросить").is_some());
    window.click("Сбросить");
    window.run(Vec::new());
    assert!(window.app.cfg.username.is_empty());
    assert_eq!(window.app.cfg.language, Language::Russian);
    assert!(window.label("Язык").is_some());
}

#[test]
fn automatic_setup_reports_devices_and_keeps_the_profile_editable() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.run(Vec::new());
    window.enter("Имя в комнате", "Пробный профиль");
    window.app.cfg.port = 48000;
    window.app.cfg.auto_network = false;
    window.app.external = "127.0.0.1:48000".into();
    window.app.cfg.audio.microphone_volume = 130;
    window.app.cfg.audio.mode = audio::VoiceMode::PushToTalk;
    window.app.cfg.audio.push_to_talk_key = "F8".into();
    window.app.cfg.audio.automatic_gain = false;

    let mut other = Window::new(registry.launch());
    other.click("Открыть отдельное окно");
    other.app.cfg.username = "Другой профиль".into();
    other.app.cfg.audio.microphone_volume = 75;
    other.app.cfg.port = 48001;

    let defaults = Config::default();
    let apply_auto = |window: &mut Window, has_mic, has_output| {
        window.click("Настроить автоматически");
        assert!(window.app.auto_rx.is_some());
        let (tx, rx) = mpsc::channel();
        window.app.auto_rx = Some(rx);
        tx.send((defaults.audio.clone(), has_mic, has_output))
            .unwrap();
        window.run(Vec::new());
        assert!(window.app.auto_rx.is_none());
    };

    apply_auto(&mut window, false, true);
    assert_eq!(window.app.cfg.username, "Пробный профиль");
    assert_eq!(window.app.cfg.port, defaults.port);
    let expected_audio = audio::AudioSettings {
        mode: audio::VoiceMode::PushToTalk,
        push_to_talk_key: "F8".into(),
        ..defaults.audio.clone()
    };
    assert_eq!(window.app.cfg.audio, expected_audio);
    assert!(window.app.cfg.auto_network);
    assert!(window.app.cfg.audio.automatic_gain);
    assert!(window.app.external.is_empty());
    assert!(window
        .label("Микрофон не найден. Можно слушать комнату и подключить микрофон позже.")
        .is_some());
    assert!(!window.app.instance.as_ref().unwrap().uses_primary_profile());
    assert_eq!(other.app.cfg.username, "Другой профиль");
    assert_eq!(other.app.cfg.audio.microphone_volume, 75);
    assert_eq!(other.app.cfg.port, 48001);

    window.click("Настройки");
    window.run(Vec::new());
    apply_auto(&mut window, true, true);
    assert!(window
        .label("Готово. Микрофон и наушники подобраны, громкость регулируется автоматически.")
        .is_some());
    assert_eq!(window.app.cfg.audio, expected_audio);
    assert_eq!(window.app.cfg.username, "Пробный профиль");
}

// These workflows exercise the shipping App::update with an isolated secondary
// profile. No room is opened and nothing is sent to a peer or a real device.
fn offline_window(registry: &Registry) -> Window {
    let mut window = Window::new(registry.launch());
    window.click("Открыть отдельное окно");
    window.run(Vec::new());
    window
}

fn offline_room(window: &mut Window, count: u64) {
    window.app.own = 1;
    window.app.host = true;
    window.app.page = Page::Room;
    window.app.chat.available = true;
    window.app.apply_updates(
        &window.ctx,
        [Update::Room(Event::Members(
            (1..=count)
                .map(|id| Member {
                    id,
                    name: format!("Игрок {id:02}"),
                    muted: false,
                    deaf: false,
                })
                .collect(),
        ))],
    );
    window.run(Vec::new());
}

fn press(window: &mut Window, key: egui::Key) {
    for pressed in [true, false] {
        window.run(vec![Input::Key {
            key,
            physical_key: None,
            pressed,
            repeat: false,
            modifiers: Modifiers::NONE,
        }]);
    }
}

fn settle(window: &mut Window) {
    for _ in 0..50 {
        window.run(Vec::new());
    }
}

#[test]
fn home_enter_moves_to_masked_invitation_and_blank_join_is_inert() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut w = offline_window(&registry);
    w.click("Создать комнату");
    assert_eq!(w.app.warning, NAME_WARNING);
    w.enter("Имя в комнате", "Тестовый");
    assert!(w.app.warning.is_empty());
    press(&mut w, egui::Key::Enter);
    assert!(w.ctx.memory(|m| m.has_focus(egui::Id::new("home-invite"))));
    assert!(w.app.session.is_none() && w.app.page == Page::Home);
    w.run(vec![Input::Paste("   ".into())]);
    press(&mut w, egui::Key::Enter);
    w.click("Подключиться");
    assert!(w.app.warning.is_empty() && w.app.session.is_none() && w.app.page == Page::Home);
}

#[test]
fn room_audio_and_chat_stay_pinned_while_long_content_scrolls() {
    let registry = Registry::new();
    let _primary = registry.launch();
    for size in [egui::vec2(352., 416.), egui::vec2(440., 552.)] {
        let mut w = offline_window(&registry);
        w.size = size;
        w.scale = 1.5;
        offline_room(&mut w, 8);
        w.app.invite = Some("TestInvite-".repeat(26));
        w.app.show_invite = true;
        w.run(vec![]);
        let labels = ["Выкл. микрофон", "Выкл. звук", "Чат"];
        let anchors = labels.map(|s| w.fully_visible_label(s).unwrap().center());
        w.scroll(-1200.);
        settle(&mut w);
        assert!(w.fully_visible_label("Закрыть комнату").is_some());
        for (label, position) in labels.into_iter().zip(anchors) {
            assert!(
                w.fully_visible_label(label)
                    .unwrap()
                    .center()
                    .distance(position)
                    < 1.
            );
        }
        w.click("Выкл. микрофон");
        assert!(w.app.muted);
        w.click("Выкл. звук");
        assert!(w.app.deaf);
        w.click("Чат");
        w.run(vec![]);
        assert!(w.app.chat.open);
        w.click("К комнате");
        w.run(vec![]);
        assert!(!w.app.chat.open);
    }
}

#[test]
fn close_with_guest_requires_confirmation_but_solo_close_and_guest_leave_do_not() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut w = offline_window(&registry);
    w.size = egui::vec2(352., 416.);
    offline_room(&mut w, 2);
    w.app.chat.receive(
        crate::network::ChatLine {
            id: 2,
            name: "Гость".into(),
            text: "Тест".into(),
        },
        1,
    );
    let transcript = w.app.chat.buffer.clone();
    w.show_label("Закрыть комнату", -1500.);
    settle(&mut w);
    w.click("Закрыть комнату");
    settle(&mut w);
    assert!(w.fully_visible_label("Отменить").is_some());
    assert!(w.fully_visible_label("Закрыть комнату для всех?").is_some());
    assert!(w.fully_visible_label("История чата очистится.").is_some());
    press(&mut w, egui::Key::Escape);
    settle(&mut w);
    assert!(w.label("Отменить").is_none() && w.app.page == Page::Room);
    assert_eq!(transcript.lock().unwrap().lines.len(), 1);
    w.show_label("Закрыть комнату", -1500.);
    settle(&mut w);
    w.click("Закрыть комнату");
    settle(&mut w);
    w.click("Закрыть комнату");
    assert!(w.app.page == Page::Home);
    for (count, host, label) in [(1, true, "Закрыть комнату"), (2, false, "Выйти из комнаты")]
    {
        let mut w = offline_window(&registry);
        offline_room(&mut w, count);
        w.app.host = host;
        w.run(vec![]);
        w.show_label(label, -1500.);
        settle(&mut w);
        w.click(label);
        w.run(vec![]);
        assert!(w.app.page == Page::Home);
    }
}

#[test]
fn offline_chat_preserves_over_limit_unicode_draft_and_jumps_to_new_message() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut w = offline_window(&registry);
    offline_room(&mut w, 2);
    w.click("Чат");
    settle(&mut w);
    assert!(w.label("Сообщений пока нет.").is_some());
    let over_limit = "я".repeat(257);
    w.enter("Сообщение", &over_limit);
    w.run(vec![]);
    assert!(w.label("257 / 256").is_some());
    w.click("Отправить");
    assert_eq!(w.app.chat.buffer.lock().unwrap().draft, over_limit);
    w.app.chat.buffer.lock().unwrap().draft.clear();
    for id in 0..30 {
        w.app.chat.receive(
            crate::network::ChatLine {
                id: 2,
                name: "Друг".into(),
                text: format!("Строка {id:02}"),
            },
            1,
        );
    }
    settle(&mut w);
    let bottom = w.label("Строка 29").expect("latest initially visible");
    w.run(vec![
        Input::PointerMoved(bottom),
        Input::MouseWheel {
            unit: egui::MouseWheelUnit::Point,
            delta: egui::vec2(0., 900.),
            modifiers: Modifiers::NONE,
        },
    ]);
    settle(&mut w);
    assert!(w.label("Строка 29").is_none());
    w.app.chat.receive(
        crate::network::ChatLine {
            id: 2,
            name: "Друг".into(),
            text: "Последнее".into(),
        },
        1,
    );
    settle(&mut w);
    assert_eq!(w.app.chat.buffer.lock().unwrap().unread, 1);
    w.click("К последним сообщениям · 1");
    settle(&mut w);
    assert!(w.label("Последнее").is_some());
    assert_eq!(w.app.chat.buffer.lock().unwrap().unread, 0);
}

#[test]
fn compact_game_address_copies_exact_synthetic_endpoint() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut w = offline_window(&registry);
    w.size = egui::vec2(352., 416.);
    w.scale = 1.5;
    offline_room(&mut w, 2);
    w.app.host = false;
    let addr = "127.0.0.1:41234";
    w.app
        .game
        .update(crate::network::GameStatus::Available(addr.parse().unwrap()));
    w.run(vec![]);
    w.show_label("Копировать адрес", -1200.);
    settle(&mut w);
    assert!(w.fully_visible_label(addr).is_some());
    w.click("Копировать адрес");
    assert!(w
        .output
        .platform_output
        .commands
        .iter()
        .any(|c| matches!(c,egui::OutputCommand::CopyText(s) if s == addr)));
    w.run(vec![]);
    assert!(w.fully_visible_label("Адрес скопирован").is_some());
}

#[test]
fn monitor_remains_stoppable_on_profile_and_invalid_address_shows_on_blur() {
    let registry = Registry::new();
    let _primary = registry.launch();
    let mut w = offline_window(&registry);
    w.click("Настройки");
    w.run(vec![]);
    w.app.checking = true;
    w.app.level = 0.42;
    w.show_label("Сеть", 1500.);
    w.click("Сеть");
    w.run(vec![]);
    w.show_label("Завершить проверку", -700.);
    assert!(w.app.checking);
    w.show_label("Профиль", 1500.);
    w.click("Профиль");
    w.run(vec![]);
    w.show_label("Завершить проверку", -700.);
    w.click("Завершить проверку");
    assert!(!w.app.checking);
    w.show_label("Сеть", 1500.);
    w.click("Сеть");
    w.run(vec![]);
    w.enter("Автоматически · или укажите IP и порт", "wrong address");
    w.click("Локальный UDP-порт");
    w.run(vec![]);
    w.show_label("Проверьте внешний адрес и порт в настройках сети", -400.);
    assert!(w.app.session.is_none());
}
