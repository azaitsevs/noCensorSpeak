mod chat;
#[cfg(windows)]
mod updates;
mod game;
mod home;
mod licenses;
mod member_icons;
#[cfg(windows)]
mod native_text;
mod preferences;
#[cfg(test)]
mod smoke;
mod theme;
use crate::{
    audio,
    config::Config,
    instance::Instance,
    network::{valid_name, DirectRoute, Event, Member},
    session::{Command, Session, Start, Update},
};
use eframe::egui::{self, Color32, RichText, Ui};
use std::{
    collections::HashMap,
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};
use zeroize::Zeroize;

const NAME_WARNING: &str = "Введите имя от 1 до 32 видимых символов";
const SAVE_WARNING: &str = "Не удалось сохранить настройки на диске";
use theme::{configure_style, ButtonKind, CANVAS as BG};
use crate::i18n::{self, insert, tr};
const GREEN: Color32 = Color32::from_rgb(92, 219, 162);

#[derive(PartialEq, Eq, Hash)]
enum Page {
    Home,
    Connecting,
    Room,
}
#[derive(Default, PartialEq, Eq)]
enum ClosePrompt {
    #[default]
    Hidden,
    Opening,
    Visible,
}
type Replacement = Receiver<(Instance, Result<(), String>)>;

pub struct App {
    #[cfg(windows)]
    updates: updates::Updates,
    #[cfg(windows)]
    tray: Option<crate::tray::Tray>,
    cfg: Config,
    dirty: Option<Instant>,
    save_failed: bool,
    session: Option<Session>,
    instance: Option<Instance>,
    replacing: Option<Replacement>,
    logo: egui::TextureHandle,
    page: Page,
    settings: bool,
    settings_tab: usize,
    licenses: Option<licenses::Reader>,
    devices: Option<Receiver<(Vec<String>, Vec<String>)>>,
    auto_rx: Option<Receiver<(audio::AudioSettings, bool, bool)>>,
    auto_message: String,
    route: Option<DirectRoute>,
    game: game::GamePanel,
    inputs: Vec<String>,
    outputs: Vec<String>,
    external: String,
    key: String,
    invite: Option<String>,
    show_invite: bool,
    copied: Option<Instant>,
    members: Vec<Member>,
    own: u64,
    rtt: Option<u32>,
    host: bool,
    confirm_close: ClosePrompt,
    muted: bool,
    deaf: bool,
    checking: bool,
    level: f32,
    ptt_down: bool,
    activity: HashMap<u64, Instant>,
    chat: chat::Chat,
    gains: HashMap<u64, f32>,
    selected: Option<u64>,
    reconnecting: bool,
    connection_stage: Option<&'static str>,
    guest_route: Option<&'static str>,
    input_warning: Option<String>,
    output_warning: Option<String>,
    warning: String,
    fatal: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        let ctx = &cc.egui_ctx;
        configure_style(ctx);
        let icon = eframe::icon_data::from_png_bytes(crate::edition::logo(crate::LOGO_UI)).unwrap();
        let image = egui::ColorImage::from_rgba_unmultiplied(
            [icon.width as usize, icon.height as usize],
            &icon.rgba,
        );
        let logo = ctx.load_texture("noCensorSpeak", image, egui::TextureOptions::LINEAR);
        #[cfg(windows)]
        let tray = {
            use raw_window_handle::{HasWindowHandle, RawWindowHandle};
            cc.window_handle()
                .ok()
                .and_then(|handle| match handle.as_raw() {
                    RawWindowHandle::Win32(handle) => {
                        let hwnd = handle.hwnd.get() as _;
                        home::install_window_caption(hwnd);
                        let _ = crate::tray::install_window_icon(hwnd);
                        crate::tray::Tray::install(hwnd, ctx.clone()).ok()
                    }
                    _ => None,
                })
        };
        let (instance, mut warning) = match Instance::acquire() {
            Ok(i) => {
                let wake = ctx.clone();
                #[cfg(windows)]
                let quit = tray.as_ref().map(crate::tray::Tray::close_waker);
                i.set_close_waker(move || {
                    #[cfg(windows)]
                    if let Some(quit) = &quit {
                        quit();
                    }
                    wake.request_repaint();
                });
                (Some(i), String::new())
            }
            Err(e) => (None, e),
        };
        let fatal = instance.is_none();
        let cfg = if instance
            .as_ref()
            .is_some_and(Instance::uses_primary_profile)
        {
            Config::load().unwrap_or_else(|e| {
                warning = e;
                Config::default()
            })
        } else {
            Config {
                language: Config::load().unwrap_or_default().language,
                ..Config::default()
            }
        };
        i18n::use_language(cfg.language);
        Self {
            #[cfg(windows)]
            updates: updates::Updates::start(ctx),
            #[cfg(windows)]
            tray,
            cfg,
            dirty: None,
            save_failed: false,
            session: None,
            instance,
            replacing: None,
            logo,
            page: Page::Home,
            settings: false,
            settings_tab: 0,
            licenses: None,
            devices: None,
            auto_rx: None,
            auto_message: String::new(),
            route: None,
            game: Default::default(),
            inputs: vec!["default".into()],
            outputs: vec!["default".into()],
            external: String::new(),
            key: String::new(),
            invite: None,
            show_invite: false,
            copied: None,
            members: vec![],
            own: 0,
            rtt: None,
            host: false,
            confirm_close: ClosePrompt::Hidden,
            muted: false,
            deaf: false,
            checking: false,
            level: 0.,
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
            warning,
            fatal,
        }
    }

    fn send(&self, cmd: Command) {
        if let Some(s) = &self.session {
            s.send(cmd)
        }
    }
    fn save(&mut self) {
        self.save_with(Config::save);
    }

    fn save_with(&mut self, write: impl FnOnce(&Config) -> std::io::Result<()>) {
        if self.dirty.is_none() {
            return;
        }
        self.save_failed = self
            .instance
            .as_ref()
            .is_some_and(Instance::uses_primary_profile)
            && write(&self.cfg).is_err();
        self.dirty = self.save_failed.then(Instant::now);
    }
    fn stop_session(&mut self) {
        self.session.take();
        self.input_warning = None;
        self.output_warning = None;
        self.connection_stage = None;
        self.guest_route = None;
    }
    fn leave(&mut self) {
        self.stop_session();
        self.page = Page::Home;
        self.settings = false;
        self.licenses = None;
        self.checking = false;
        self.confirm_close = ClosePrompt::Hidden;
        self.level = 0.;
        self.members.clear();
        self.chat = Default::default();
        self.gains.clear();
        self.activity.clear();
        self.selected = None;
        if let Some(mut key) = self.invite.take() {
            key.zeroize()
        }
        self.show_invite = false;
        self.copied = None;
        self.reconnecting = false;
        self.rtt = None;
        self.own = 0;
        self.muted = false;
        self.deaf = false;
        self.ptt_down = false;
        self.route = None;
        self.game = Default::default();
    }
    fn launch(&mut self, ctx: &egui::Context, host: bool) {
        let name = self.cfg.username.trim().to_owned();
        if !valid_name(&name) {
            self.warning = NAME_WARNING.into();
            ctx.memory_mut(|memory| memory.request_focus(egui::Id::new("home-name")));
            return;
        }
        self.cfg.username = name.clone();
        let start = if host {
            let addr = self.external.trim();
            let external = if addr.is_empty() {
                None
            } else {
                match addr.parse().or_else(|_| {
                    addr.parse::<std::net::IpAddr>()
                        .map(|ip| (ip, self.cfg.port).into())
                }) {
                    Ok(x) => Some(x),
                    Err(_) => {
                        self.warning = "Проверьте внешний адрес и порт в настройках сети".into();
                        return;
                    }
                }
            };
            Start::Host {
                name,
                port: self.cfg.port,
                external,
                auto_network: self.cfg.auto_network,
            }
        } else {
            Start::Join {
                name,
                key: self.key.trim().to_owned(),
            }
        };
        self.save();
        self.stop_session();
        self.warning.clear();
        self.host = host;
        match Session::start(start, self.cfg.audio.clone(), ctx.clone()) {
            Ok(s) => {
                self.chat.buffer = s.chat.clone();
                self.session = Some(s);
                self.page = Page::Connecting
            }
            Err(e) => self.warning = e,
        }
    }

    fn poll(&mut self, ctx: &egui::Context) {
        if self.instance.as_ref().is_some_and(Instance::should_close) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        if let Some(Ok((i, result))) = self.replacing.as_ref().map(Receiver::try_recv) {
            self.instance = Some(i);
            self.replacing = None;
            match result {
                Ok(()) => {
                    self.warning.clear();
                    self.cfg = Config::load().unwrap_or_else(|e| {
                        self.warning = e;
                        Config::default()
                    })
                }
                Err(e) => self.warning = e,
            }
        }
        if let Some(Ok((inputs, outputs))) = self.devices.as_ref().map(Receiver::try_recv) {
            self.inputs = inputs;
            self.outputs = outputs;
            self.devices = None;
        }
        self.poll_automatic();
        let events = self
            .session
            .as_ref()
            .map(Session::take_updates)
            .unwrap_or_default();
        self.apply_updates(ctx, events);
        if let Some(changed) = self.dirty {
            let delay = Duration::from_millis(if self.save_failed { 3_000 } else { 500 });
            let elapsed = changed.elapsed();
            if elapsed >= delay {
                self.save();
            }
            if let Some(pending) = self.dirty {
                ctx.request_repaint_after(delay.saturating_sub(pending.elapsed()));
            }
        }
    }

    fn apply_updates(&mut self, ctx: &egui::Context, events: impl IntoIterator<Item = Update>) {
        for event in events {
            match event {
                Update::Room(Event::Connecting(stage)) => {
                    self.connection_stage = Some(stage);
                }
                Update::Room(Event::Ready { own_id, invite }) => {
                    self.key.zeroize();
                    self.own = own_id;
                    self.invite = invite;
                    self.page = Page::Room;
                    self.reconnecting = false;
                    self.connection_stage = None;
                    for (&id, &gain) in &self.gains {
                        self.send(Command::Gain(id, gain));
                    }
                }
                Update::Room(Event::ChatAvailable(enabled)) => self.chat.available = enabled,
                Update::Room(Event::ChatHistory(lines)) => {
                    let mut chat = self.chat.buffer.lock().unwrap();
                    if !chat.closed {
                        chat.lines = lines;
                        chat.unread = 0;
                    }
                }
                Update::Room(Event::Chat(line)) => self.chat.receive(line, self.own),
                Update::Room(Event::Members(list)) => {
                    self.activity
                        .retain(|id, _| list.iter().any(|m| m.id == *id));
                    self.gains.retain(|id, _| list.iter().any(|m| m.id == *id));
                    self.members = list;
                }
                Update::Room(Event::Quality { rtt_ms }) => self.rtt = Some(rtt_ms),
                Update::Room(Event::Route(route)) => self.route = Some(route),
                #[cfg(windows)]
                Update::Room(Event::RelayUnavailable) => {
                    self.warning = "Ретранслятор из сетевого профиля недоступен. Для этой комнаты используется обычный ключ.".into();
                }
                Update::Room(Event::GuestRoute(status, channel)) => {
                    use nocensorspeak_route::{RouteStatus::*, TransportChannelKind};
                    let label = match status {
                        DirectConnecting => "Проверяем прямой маршрут…",
                        RelayConnecting => "Подключаемся к ретранслятору…",
                        ConnectedDirect => "Прямое соединение",
                        ConnectedRelayExternal
                            if channel == Some(TransportChannelKind::TcpTls443) =>
                        {
                            "Через ретранслятор · TCP/TLS"
                        }
                        ConnectedRelayExternal => "Канал HyperDHT · UDP",
                        ConnectedRelayPeer => "Через ретранслятор участника",
                        Upgrading => "Проверяем возможность прямого соединения…",
                        ErrNoRoute => "Доступный маршрут не найден",
                        ErrRelayAuth => "Ретранслятор отклонил доступ",
                        ErrRelayLimit => "Достигнут лимит ретранслятора",
                    };
                    self.guest_route = Some(label);
                    if !status.is_transport_ready() {
                        self.connection_stage = Some(label);
                    }
                }
                Update::Room(Event::Game(status)) => self.game.update(status),
                Update::Room(Event::InviteChanged { invite }) => {
                    if let Some(mut old) = self.invite.replace(invite) {
                        old.zeroize();
                        self.warning =
                            "Сетевой маршрут изменился. Для новых подключений скопируйте ключ ещё раз."
                                .into();
                    }
                    self.copied = None;
                }
                Update::Room(Event::Reconnecting) => {
                    self.reconnecting = true;
                    self.connection_stage = None;
                    self.rtt = None;
                    self.game = Default::default();
                }
                Update::Room(Event::RoomClosed) => {
                    let mut message =
                        "Комната закрыта. Приглашение больше не действует.".to_owned();
                    if let Some(creator) = self.members.first() {
                        message.push_str("\nСоздатель комнаты — ");
                        message.push_str(&creator.name);
                    }
                    self.leave();
                    self.warning = message;
                    break;
                }
                Update::Room(Event::Closed(e)) => {
                    self.leave();
                    self.warning = e;
                    break;
                }
                Update::Room(Event::Voice { .. }) => {}
                Update::Speaking(id) => {
                    self.activity.insert(id, Instant::now());
                    ctx.request_repaint_after(Duration::from_millis(395));
                }
                Update::Level(n) => self.level = n,
                Update::AudioDevice { input, warning } => {
                    if input {
                        self.input_warning = warning;
                    } else {
                        self.output_warning = warning;
                    }
                }
                Update::Warning(e) => self.warning = e,
            }
        }
    }

    fn top(&mut self, ctx: &egui::Context) {
        egui::TopBottomPanel::top("app-header")
            .frame(
                egui::Frame::NONE
                    .fill(theme::SURFACE)
                    .inner_margin(egui::Margin::symmetric(theme::GUTTER, 9)),
            )
            .show(ctx, |ui| {
                home::column(ui, |ui| {
                    let can_open = self.replacing.is_none()
                        && !self.fatal
                        && self.instance.as_ref().is_some_and(|i| !i.has_previous())
                        && self.page != Page::Connecting;
                    if can_open && self.page == Page::Room && !self.settings {
                        self.room_appbar(ui);
                    } else {
                        ui.horizontal(|ui| {
                            self.appbar_brand(ui, true);
                            ui.with_layout(
                                egui::Layout::right_to_left(egui::Align::Center),
                                |ui| {
                                    if self.settings || can_open {
                                        self.header_settings_button(ui, 96.);
                                    }
                                },
                            );
                        });
                    }
                    #[cfg(windows)]
                    self.updates.banner(ui);
                })
            });
    }

    fn appbar_brand(&self, ui: &mut Ui, show_name: bool) {
        ui.add(egui::Image::new((self.logo.id(), egui::vec2(34., 34.))).corner_radius(8))
            .on_hover_text("noCensorSpeak");
        if show_name {
            ui.label(theme::text("noCensorSpeak", 20., true, theme::TEXT));
        }
    }

    fn header_settings_button(&mut self, ui: &mut Ui, width: f32) {
        let label = if self.settings {
            "Готово"
        } else {
            "Настройки"
        };
        let button = theme::button(ui, label, egui::vec2(width, 32.), ButtonKind::Quiet, true);
        // The layout can change between the room and settings screens. Keep
        // the ability to activate the same action again from the keyboard.
        let focus = egui::Id::new("header-settings-focus");
        if ui
            .ctx()
            .data_mut(|data| data.remove_temp::<bool>(focus))
            .unwrap_or(false)
        {
            button.request_focus();
        }
        if button.clicked() {
            if self.settings {
                self.close_settings();
            } else {
                self.confirm_close = ClosePrompt::Hidden;
                self.settings = true;
                self.refresh_devices(ui.ctx());
            }
            ui.ctx().data_mut(|data| data.insert_temp(focus, true));
        }
    }

    fn room_appbar(&mut self, ui: &mut Ui) {
        let width = ui.available_width();
        let gap = ui.spacing().item_spacing.x;
        let label = self.chat.navigation_label();
        // Reserve both navigation destinations (and the current unread count),
        // so moving between room/chat does not unexpectedly hide/show the brand.
        let measure = |s: &str| theme::label_width(ui, s) + 4.;
        let nav_width = measure(&label)
            .max(measure("К комнате"))
            .max(measure("Чат"));
        let settings_width = measure("Настройки").max(96.);
        let group_width = nav_width + gap + settings_width;
        let brand_width = ui
            .painter()
            .layout_no_wrap("noCensorSpeak".into(), theme::font(20., true), theme::TEXT)
            .size()
            .x
            .ceil();
        let show_name = 34. + gap + brand_width + gap + group_width <= width;
        let single_row = 34. + gap + group_width <= width;

        let actions = |app: &mut Self, ui: &mut Ui| {
            // Fixed group alignment; tab order is room/chat followed by Settings.
            let available = ui.available_width();
            // In an unusually narrow translation, allow both controls to wrap;
            // keep their full accessible text rather than clipping or shortening it.
            let usable = (available - gap).max(0.);
            let nav_size =
                nav_width.min((usable - settings_width.min(usable / 2.)).max(usable / 2.));
            let settings_size = settings_width.min((usable - nav_size).max(0.));
            let actual = nav_size + gap + settings_size;
            ui.add_space((available - actual).max(0.));
            let room_chat = ui
                .push_id("room-chat-appbar", |ui| {
                    theme::button(
                        ui,
                        &label,
                        egui::vec2(nav_size, 32.),
                        app.chat.navigation_kind(),
                        true,
                    )
                })
                .inner;
            if room_chat.clicked() {
                app.chat.navigate();
                app.confirm_close = ClosePrompt::Hidden;
            }
            ui.push_id("settings-appbar", |ui| {
                app.header_settings_button(ui, settings_size)
            });
        };
        if single_row {
            ui.horizontal(|ui| {
                self.appbar_brand(ui, show_name);
                actions(self, ui);
            });
        } else {
            // Extremely long translations cannot displace the active call toolbar.
            // Keep the two actions together on a compact second appbar row.
            ui.horizontal(|ui| self.appbar_brand(ui, true));
            ui.horizontal(|ui| actions(self, ui));
        }
    }

    fn room_toolbar(&mut self, ui: &mut Ui) {
        let heading = if self.chat.open {
            "Чат комнаты"
        } else {
            "Голосовая комната"
        };
        ui.add(egui::Label::new(theme::text(heading, 26., true, theme::TEXT)).wrap());
        self.room_audio_controls(ui);
        ui.separator();
    }

    fn room(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            dot(
                ui,
                if self.reconnecting {
                    theme::WARNING
                } else {
                    GREEN
                },
            );
            let label = if self.reconnecting {
                "Переподключение…".into()
            } else if self.host {
                "Вы — хост".into()
            } else if let Some(rtt) = self.rtt {
                insert("Подключено · {rtt} мс", "{rtt}", &rtt.to_string())
            } else {
                "Подключено".into()
            };
            note(ui, &label);
        });
        if self.reconnecting {
            if let Some(stage) = self.connection_stage {
                note(ui, stage);
            }
        } else if let Some(route) = self.guest_route {
            note(ui, route);
        }
        if self.chat.open {
            self.conversation(ui);
        } else {
            self.room_details(ui);
        }
        self.room_actions(ui);
    }

    fn room_details(&mut self, ui: &mut Ui) {
        if self.host && self.invite.is_none() {
            card(ui, |ui| {
                caption(ui, "Ключ приглашения");
                ui.horizontal_wrapped(|ui| {
                    ui.spinner();
                    note(ui, "Готовим ключ приглашения…");
                });
            });
            ui.add_space(2.);
        }
        if let Some(invite) = &self.invite {
            card(ui, |ui| {
                caption(ui, "Ключ приглашения");
                if let Some(route) = self.route {
                    note(
                        ui,
                        match route {
                            DirectRoute::RouterMapping => "Отправьте ключ другу. Роутер открыл порт для прямого звонка через интернет.",
                            DirectRoute::PublicAddress => "Отправьте ключ другу. noCensorSpeak попробует подключиться напрямую по адресу из ключа.",
                            DirectRoute::LocalOnly => "Этот ключ подходит для общей локальной сети. Для звонка из другой сети комнату может создать друг.",
                            DirectRoute::Manual => "Друг подключится по адресу, который вы указали в настройках. Передайте ему ключ.",
                            DirectRoute::RelayAvailable => "Отправьте ключ другу с noCensorSpeak. В ключ включён маршрут через ретранслятор.",
                            DirectRoute::DiscoveryStarting => "noCensorSpeak готовит поиск комнаты через интернет. Ключ уже можно скопировать.",
                            DirectRoute::DiscoveryReady => "Комнату можно найти по ключу. Отправьте его другу — noCensorSpeak попробует соединить вас напрямую.",
                            DirectRoute::DiscoveryUnavailable => "Комната пока не видна в поиске через интернет. В одной локальной сети уже можно подключиться по ключу.",
                            DirectRoute::DiscoveryOffline => "Поиск через интернет недоступен. Ключ работает в общей локальной сети. Если вы в разных сетях, попросите друга создать комнату.",
                        },
                    );
                }
                ui.horizontal_wrapped(|ui| {
                    let label = if self
                        .copied
                        .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
                    {
                        "Скопировано"
                    } else {
                        "Копировать ключ"
                    };
                    if theme::button(
                        ui,
                        label,
                        egui::vec2(146.0_f32.min(ui.available_width()), theme::CONTROL),
                        ButtonKind::Primary,
                        true,
                    )
                    .clicked()
                    {
                        ui.ctx().copy_text(invite.clone());
                        self.copied = Some(Instant::now());
                        ui.ctx().request_repaint_after(Duration::from_secs(2));
                    }
                    if theme::toggle(ui, "Показать ключ", self.show_invite).clicked() {
                        self.show_invite = !self.show_invite;
                    }
                });
                if self.show_invite {
                    egui::Frame::NONE
                        .fill(theme::INSET)
                        .corner_radius(theme::RADIUS)
                        .inner_margin(8)
                        .show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.add(
                                egui::Label::new(
                                    RichText::new(invite)
                                        .size(13.0)
                                        .monospace()
                                        .color(theme::TEXT),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        });
                }
            });
            ui.add_space(2.);
        }
        card(ui, |ui| {
            ui.horizontal_top(|ui| {
                caption(ui, "Участники");
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                    note(ui, &format!("{} / 8", self.members.len()));
                });
            });
            for (index, m) in self.members.iter().enumerate() {
                ui.push_id(m.id, |ui| {
                    let speaking = self
                        .activity
                        .get(&m.id)
                        .is_some_and(|t| t.elapsed() < Duration::from_millis(380))
                        && !m.muted;
                    ui.horizontal(|ui| {
                        dot(ui, if speaking { GREEN } else { theme::SECONDARY });
                        let own = m.id == self.own;
                        let mut label = if own {
                            insert("{name} · вы", "{name}", &m.name)
                        } else {
                            m.name.clone()
                        };
                        if index == 0 {
                            label = insert("{label} · создатель комнаты", "{label}", &label);
                        }
                        let selected = self.selected == Some(m.id);
                        let name = member_icons::name_button(ui, &label, m, own, selected);
                        if name.clicked() && !own {
                            self.selected = (!selected).then_some(m.id);
                        }
                    });
                    if self.selected == Some(m.id) {
                        let gain = self.gains.entry(m.id).or_insert(1.);
                        let mut pct = (*gain * 100.).round() as i32;
                        if ui
                            .add(
                                egui::Slider::new(&mut pct, 0..=audio::MAX_PEER_PERCENT)
                                    .suffix(" %")
                                    .text(tr("У меня")),
                            )
                            .changed()
                        {
                            *gain = pct as f32 / 100.;
                            if let Some(s) = &self.session {
                                s.send(Command::Gain(m.id, *gain))
                            }
                        }
                        if theme::control(ui, "Отключить участника у меня", ButtonKind::Quiet)
                            .clicked()
                        {
                            *gain = 0.;
                            if let Some(s) = &self.session {
                                s.send(Command::Gain(m.id, 0.))
                            }
                        }
                    }
                });
            }
        });
        ui.add_space(2.);
    }

    fn room_audio_controls(&mut self, ui: &mut Ui) {
        // The themed toggle creates its own child Ui. The outer horizontal_wrap
        // cannot reliably wrap that child before it widens the pinned toolbar.
        // Measure both labels in each toggle state so toggling never changes
        // whether this compact toolbar occupies one or two rows.
        let mic_width = theme::label_width(ui, "Включить микрофон")
            .max(theme::label_width(ui, "Выкл. микрофон"));
        let audio_width =
            theme::label_width(ui, "Включить звук").max(theme::label_width(ui, "Выкл. звук"));
        let fits_row =
            mic_width + audio_width + ui.spacing().item_spacing.x <= ui.available_width();
        let controls = |ui: &mut Ui| {
            if theme::toggle(
                ui,
                if self.muted {
                    "Включить микрофон"
                } else {
                    "Выкл. микрофон"
                },
                self.muted,
            )
            .clicked()
            {
                self.muted = !self.muted;
                self.send(Command::State {
                    muted: self.muted,
                    deaf: self.deaf,
                });
            }
            if theme::toggle(
                ui,
                if self.deaf {
                    "Включить звук"
                } else {
                    "Выкл. звук"
                },
                self.deaf,
            )
            .clicked()
            {
                self.deaf = !self.deaf;
                self.send(Command::State {
                    muted: self.muted,
                    deaf: self.deaf,
                });
            }
        };
        if fits_row {
            ui.horizontal(controls);
        } else {
            ui.vertical(controls);
        }
        if matches!(self.cfg.audio.mode, audio::VoiceMode::PushToTalk) {
            note(
                ui,
                &insert(
                    "Для разговора удерживайте {}",
                    "{}",
                    &self.cfg.audio.push_to_talk_key
                ),
            );
        }
    }

    fn room_actions(&mut self, ui: &mut Ui) {
        if !self.chat.open {
            if let Some(command) = self.game.show(ui, self.host) {
                self.send(command);
            }
        }
        ui.add_space(2.);
        if self.confirm_close == ClosePrompt::Hidden {
            let label = if self.host {
                "Закрыть комнату"
            } else {
                "Выйти из комнаты"
            };
            if action(ui, label, false).clicked() {
                if self.host && self.members.iter().any(|member| member.id != self.own) {
                    self.confirm_close = ClosePrompt::Opening;
                    ui.ctx().request_repaint();
                } else {
                    self.leave();
                    self.warning.clear();
                }
            }
            return;
        }
        if ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape)) {
            self.confirm_close = ClosePrompt::Hidden;
            return;
        }
        let opening = self.confirm_close == ClosePrompt::Opening;
        self.confirm_close = ClosePrompt::Visible;
        ui.push_id("confirm-host-close", |ui| {
            let width = ui
                .available_width()
                .min((ui.clip_rect().right() - ui.cursor().left()).max(0.));
            let frame = egui::Frame::new()
                .fill(theme::SURFACE)
                .stroke(egui::Stroke::new(1., theme::EDGE))
                .corner_radius(theme::RADIUS)
                .inner_margin(14)
                .show(ui, |ui| {
                    ui.set_width((width - 30.).max(0.));
                    ui.add(
                        egui::Label::new(theme::text(
                            "Закрыть комнату для всех?",
                            17.,
                            true,
                            theme::TEXT,
                        ))
                        .wrap(),
                    );
                    ui.add(
                        egui::Label::new(theme::text(
                            "История чата очистится.",
                            14.,
                            false,
                            theme::SECONDARY,
                        ))
                        .wrap(),
                    );
                    ui.add_space(8.);
                    let cancel_width = theme::label_width(ui, "Отменить");
                    let close_width = theme::label_width(ui, "Закрыть комнату");
                    let width = ui.available_width();
                    let row = cancel_width + close_width + ui.spacing().item_spacing.x <= width;
                    let controls = |ui: &mut Ui| {
                        let cancel = theme::button(
                            ui,
                            "Отменить",
                            egui::vec2(if row { cancel_width } else { width }, theme::CONTROL),
                            ButtonKind::Primary,
                            true,
                        );
                        let close = theme::button(
                            ui,
                            "Закрыть комнату",
                            egui::vec2(if row { close_width } else { width }, theme::CONTROL),
                            ButtonKind::Quiet,
                            true,
                        );
                        if opening {
                            // Keyboard activation defaults to the reversible action; don't steal Tab later.
                            cancel.request_focus();
                        }
                        if cancel.clicked() {
                            self.confirm_close = ClosePrompt::Hidden;
                        } else if close.clicked() {
                            self.leave();
                            self.warning.clear();
                        }
                    };
                    if row {
                        ui.horizontal(controls);
                    } else {
                        ui.vertical(controls);
                    }
                });
            if opening {
                ui.scroll_to_rect(frame.response.rect, Some(egui::Align::Center));
            }
        });
    }

    fn duplicate(&mut self, ui: &mut Ui) {
        title(ui, "noCensorSpeak уже открыт");
        note(
            ui,
            "Можно открыть ещё одно окно с другим именем, микрофоном и устройством вывода.",
        );
        ui.add_space(7.);
        if action(ui, "Открыть отдельное окно", true).clicked() {
            self.instance.as_mut().unwrap().continue_isolated();
            self.cfg = Config { language: self.cfg.language, ..Config::default() };
            self.warning.clear();
        }
        if action(ui, "Закрыть предыдущие и открыть", false).clicked() {
            let mut i = self.instance.take().unwrap();
            let ctx = ui.ctx().clone();
            let (tx, rx) = mpsc::channel();
            self.replacing = Some(rx);
            std::thread::spawn(move || {
                let result = i.replace_previous();
                let _ = tx.send((i, result));
                ctx.request_repaint();
            });
        }
        if action(ui, "Не открывать", false).clicked() {
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll(ctx);
        i18n::use_language(self.cfg.language);
        #[cfg(windows)]
        if let Some(tray) = &mut self.tray {
            tray.set_enabled(
                !self.fatal
                    && !crate::update::restarting()
                    && self.replacing.is_none()
                    && self
                        .instance
                        .as_ref()
                        .is_some_and(|i| !i.has_previous() && !i.should_close()),
            );
        }
        #[cfg(not(windows))]
        if self.page == Page::Room {
            let key = egui::Key::from_name(&self.cfg.audio.push_to_talk_key);
            let held =
                !self.settings && key.is_some_and(|k| ctx.input(|i| i.focused && i.key_down(k)));
            if held != self.ptt_down {
                self.ptt_down = held;
                self.send(Command::Ptt(held));
            }
        }
        #[cfg(windows)]
        self.update_release(ctx);
        self.top(ctx);
        if self.page == Page::Home
            && !self.settings
            && !self.fatal
            && self.replacing.is_none()
            && self.instance.as_ref().is_some_and(|i| !i.has_previous())
        {
            self.home_screen(ctx);
            return;
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(BG).inner_margin(theme::GUTTER))
            .show(ctx, |ui| {
                let area = ui.available_rect_before_wrap();
                let size = egui::vec2(area.width().min(theme::MAX_WIDTH), area.height());
                let column = egui::Rect::from_center_size(area.center(), size);
                ui.scope_builder(egui::UiBuilder::new().max_rect(column), |ui| {
                    self.screen_content(ui)
                });
            });
        // Keep global push-to-talk available in games, but not while editing text here.
        if let Some(session) = self.session.as_mut() {
            session.set_typing(ctx.input(|i| i.focused) && ctx.wants_keyboard_input());
        }
    }
    fn on_exit(&mut self, _: Option<&eframe::glow::Context>) {
        self.key.zeroize();
        self.leave();
        self.save();
    }
}
impl App {
    fn screen_content(&mut self, ui: &mut Ui) {
        if self.settings {
            self.settings_navigation(ui);
            if self.settings_tab != 2 {
                self.licenses = None;
            }
            if let Some(mut reader) = self.licenses.take() {
                self.show_warnings(ui);
                if !reader.show(ui) {
                    self.licenses = Some(reader);
                }
                return;
            }
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
        } else if self.page == Page::Room
            && !self.fatal
            && self.replacing.is_none()
            && self
                .instance
                .as_ref()
                .is_some_and(|instance| !instance.has_previous())
        {
            // Reserve real layout space; the call controls never overlay the scrolling body.
            self.room_toolbar(ui);
        }
        egui::ScrollArea::vertical()
            .id_salt((&self.page, self.settings, self.settings_tab, self.chat.open))
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if self.fatal {
                    title(ui, "Не удалось открыть приложение");
                } else if self.replacing.is_some() {
                    ui.spinner();
                    caption(ui, "Закрываем предыдущие окна…");
                } else if self.instance.as_ref().is_some_and(Instance::has_previous) {
                    self.duplicate(ui)
                } else if self.settings {
                    self.preferences(ui)
                } else {
                    match self.page {
                        Page::Home => ui.ctx().request_repaint(),
                        Page::Room => self.room(ui),
                        Page::Connecting => {
                            title(
                                ui,
                                if self.host {
                                    "Создаём комнату…"
                                } else {
                                    "Подключение к комнате"
                                },
                            );
                            ui.horizontal_top(|ui| {
                                ui.spinner();
                                let stage = self.connection_stage.unwrap_or(if self.host {
                                    "Готовим комнату…"
                                } else {
                                    "Проверяем приглашение…"
                                });
                                ui.add(egui::Label::new(RichText::new(tr(stage)).size(15.)).wrap());
                            });
                            if theme::control(ui, "Отменить", ButtonKind::Quiet).clicked() {
                                self.leave();
                            }
                        }
                    }
                }
                self.show_warnings(ui);
            });
    }
    fn show_warnings(&self, ui: &mut Ui) {
        for message in [
            Some(self.warning.as_str()),
            self.input_warning.as_deref(),
            self.output_warning.as_deref(),
        ]
        .into_iter()
        .flatten()
        .filter(|text| !text.is_empty())
        {
            ui.add_space(4.);
            ui.colored_label(theme::WARNING, i18n::message(message));
        }
        self.show_save_warning(ui);
    }

    fn show_save_warning(&self, ui: &mut Ui) {
        if self.save_failed {
            ui.add_space(4.);
            ui.colored_label(theme::WARNING, tr(SAVE_WARNING));
        }
    }
}
fn title(ui: &mut Ui, s: &str) {
    ui.label(theme::text(s, 26., true, theme::TEXT));
}
fn note(ui: &mut Ui, s: &str) {
    theme::note(ui, s);
}
fn caption(ui: &mut Ui, s: &str) {
    ui.label(theme::text(s, 14., true, theme::TEXT));
}
fn dot(ui: &mut Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(egui::vec2(10., 15.), egui::Sense::hover());
    ui.painter().circle_filled(r.center(), 3.5, c);
}
fn card(ui: &mut Ui, body: impl FnOnce(&mut Ui)) {
    egui::Frame::new()
        .fill(theme::SURFACE)
        .stroke(egui::Stroke::new(1., theme::EDGE))
        .corner_radius(theme::RADIUS)
        .inner_margin(12)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            body(ui);
        });
}
fn action(ui: &mut Ui, s: &str, primary: bool) -> egui::Response {
    let kind = if primary {
        ButtonKind::Primary
    } else {
        ButtonKind::Quiet
    };
    theme::button(
        ui,
        s,
        egui::vec2(ui.available_width(), theme::CONTROL),
        kind,
        true,
    )
}
fn field(
    ui: &mut Ui,
    value: &mut String,
    hint: &str,
    password: bool,
    max: usize,
) -> egui::Response {
    theme::input(ui, value, hint, password, max, ui.available_width(), None)
}
