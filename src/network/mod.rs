mod client;
mod host;
mod invite;
mod nat;
#[cfg(windows)]
mod overlay;
#[cfg(not(windows))]
#[path = "overlay_unsupported.rs"]
mod overlay;
#[cfg(windows)]
mod overlay_v2;
mod protocol;
#[cfg(windows)]
mod relay_profile;
mod transport;

use std::collections::VecDeque;
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::{mpsc as async_mpsc, watch};
use zeroize::Zeroizing;

use invite::Invite;
#[cfg(windows)]
pub(crate) use overlay::wait_for_shutdown;
use protocol::{encode_voice, Voice, MAX_AUDIO};
pub(crate) use protocol::{valid_chat, valid_name};
#[cfg(windows)]
pub(crate) use relay_profile::open_in_editor as open_relay_profile;

const MAX_MEMBERS: usize = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(7);
const GRACEFUL_CLOSE: Duration = Duration::from_millis(500);
const UI_RETRY: Duration = Duration::from_millis(40);
const ROOM_GONE: &str = "Комната закрыта";
const NETWORK_GONE: &str = "Соединение с комнатой потеряно";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub id: u64,
    pub name: String,
    pub muted: bool,
    pub deaf: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectRoute {
    RouterMapping,
    PublicAddress,
    LocalOnly,
    Manual,
    DiscoveryStarting,
    DiscoveryReady,
    DiscoveryUnavailable,
    DiscoveryOffline,
    RelayAvailable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GameStatus {
    Off,
    Sharing(u16),
    Available(SocketAddrV4),
    Error(String),
}

pub const CHAT_HISTORY: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChatLine {
    pub id: u64,
    pub name: String,
    pub text: String,
}

impl Drop for ChatLine {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.text.zeroize();
    }
}

pub enum Event {
    Chat(ChatLine),
    ChatHistory(VecDeque<ChatLine>),
    ChatAvailable(bool),
    Connecting(&'static str),
    Ready {
        own_id: u64,
        invite: Option<String>,
    },
    /// Authenticated room roster in wire order, with the creator first.
    Members(Vec<Member>),
    Voice {
        id: u64,
        seq: u32,
        data: Vec<u8>,
    },
    Quality {
        rtt_ms: u32,
    },
    Route(DirectRoute),
    #[cfg(windows)]
    RelayUnavailable,
    GuestRoute(
        nocensorspeak_route::RouteStatus,
        Option<nocensorspeak_route::TransportChannelKind>,
    ),
    InviteChanged {
        invite: String,
    },
    Game(GameStatus),
    Reconnecting,
    RoomClosed,
    Closed(String),
}

pub struct Network {
    pub events: Receiver<Event>,
    voice: async_mpsc::Sender<QueuedVoice>,
    chat: async_mpsc::Sender<String>,
    chat_rate: protocol::Rate,
    state: watch::Sender<State>,
    game_request: watch::Sender<Option<u16>>,
    lifetime: Option<watch::Sender<()>>,
    worker: Option<JoinHandle<()>>,
}

impl Network {
    pub fn host(name: String, port: u16, external: Option<SocketAddr>) -> Result<Self, String> {
        check_name(&name)?;
        let external = external
            .map(|address| {
                invite::checked_address(address).ok_or("Некорректный внешний адрес комнаты")
            })
            .transpose()?;
        let routing = external.map_or(HostRouting::Local, HostRouting::Manual);
        Self::start(Session::Host {
            name,
            port,
            routing,
        })
    }

    pub fn host_auto(name: String, port: u16) -> Result<Self, String> {
        check_name(&name)?;
        Self::start(Session::Host {
            name,
            port,
            routing: HostRouting::Auto(nat::Gateway::Default),
        })
    }

    pub fn host_without_mapping(name: String, port: u16) -> Result<Self, String> {
        check_name(&name)?;
        Self::start(Session::Host {
            name,
            port,
            routing: HostRouting::Discover,
        })
    }

    pub fn join(name: String, key: String) -> Result<Self, String> {
        check_name(&name)?;
        let key = Zeroizing::new(key);
        let invite = Invite::parse(&key)?;
        Self::start(Session::Client { name, invite })
    }

    pub fn send_voice(&self, seq: u32, data: Vec<u8>) {
        if !data.is_empty() && data.len() <= MAX_AUDIO && !self.state.borrow().muted {
            let _ = self.voice.try_send(QueuedVoice {
                seq,
                data,
                time: Instant::now(),
            });
        }
    }

    pub fn set_state(&self, muted: bool, deaf: bool) {
        let state = State { muted, deaf };
        self.state.send_if_modified(|current| {
            if *current == state {
                return false;
            }
            *current = state;
            true
        });
    }

    pub fn send_chat(&mut self, text: String) -> bool {
        valid_chat(&text) && self.chat_rate.allow() && self.chat.try_send(text).is_ok()
    }

    pub fn share_game(&self, port: Option<u16>) {
        self.game_request.send_if_modified(|current| {
            if *current == port {
                return false;
            }
            *current = port;
            true
        });
    }

    fn start(session: Session) -> Result<Self, String> {
        let (sender, events) = mpsc::sync_channel(48);
        let (voice, outgoing) = async_mpsc::channel(8);
        let (chat, outgoing_chat) = async_mpsc::channel(8);
        let (state, local_state) = watch::channel(State::default());
        let (game_request, requested_game) = watch::channel(None);
        // Closing the sender signals shutdown even when the voice queue is full.
        let (lifetime, ended) = watch::channel(());
        #[cfg(all(test, windows))]
        let profile = relay_profile::TEST_PROFILE
            .with_borrow(Clone::clone)
            .unwrap_or_default();
        let worker = std::thread::Builder::new()
            .name("voice-network".into())
            .spawn(move || {
                #[cfg(all(test, windows))]
                relay_profile::TEST_PROFILE.set(Some(profile));
                let ui = UiEvents::new(sender);
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build();
                let Ok(runtime) = runtime else {
                    ui.send(Event::Closed("Не удалось запустить сеть".into()));
                    return;
                };
                runtime.block_on(async move {
                    let mut channels = Channels {
                        ui,
                        outgoing,
                        outgoing_chat,
                        local_state,
                        requested_game,
                        ended,
                    };
                    let result = match session {
                        Session::Host {
                            name,
                            port,
                            routing,
                        } => host::run(name, port, routing, &mut channels).await,
                        Session::Client { name, invite } => {
                            client::run(name, invite, &mut channels).await
                        }
                    };
                    if let Err(error) = result {
                        channels.notify(Event::Closed(error)).await;
                    }
                });
            })
            .map_err(|_| "Не удалось запустить сеть".to_owned())?;
        Ok(Self {
            events,
            voice,
            chat,
            chat_rate: protocol::Rate::new(4.0, 2.0),
            state,
            game_request,
            lifetime: Some(lifetime),
            worker: Some(worker),
        })
    }
}

impl Drop for Network {
    fn drop(&mut self) {
        self.lifetime.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn check_name(name: &str) -> Result<(), String> {
    if valid_name(name) {
        Ok(())
    } else {
        Err("Введите имя из 1–32 допустимых символов".into())
    }
}

enum Session {
    Host {
        name: String,
        port: u16,
        routing: HostRouting,
    },
    Client {
        name: String,
        invite: Invite,
    },
}

enum HostRouting {
    Local,
    Discover,
    Manual(SocketAddr),
    Auto(nat::Gateway),
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct State {
    muted: bool,
    deaf: bool,
}

impl State {
    fn apply(self, member: &mut Member) -> bool {
        if (member.muted, member.deaf) == (self.muted, self.deaf) {
            return false;
        }
        member.muted = self.muted;
        member.deaf = self.deaf;
        true
    }
}

struct QueuedVoice {
    seq: u32,
    data: Vec<u8>,
    time: Instant,
}

impl QueuedVoice {
    fn encode(self, id: u64, started: Instant) -> Option<Bytes> {
        if self.time.elapsed() > Duration::from_millis(120) {
            return None;
        }
        let millis = self.time.saturating_duration_since(started).as_millis() as u32;
        Some(encode_voice(id, self.seq, millis, &self.data))
    }
}

struct Channels {
    ui: UiEvents,
    outgoing: async_mpsc::Receiver<QueuedVoice>,
    outgoing_chat: async_mpsc::Receiver<String>,
    local_state: watch::Receiver<State>,
    requested_game: watch::Receiver<Option<u16>>,
    ended: watch::Receiver<()>,
}

impl Channels {
    async fn notify(&mut self, mut event: Event) {
        loop {
            match self.ui.sender.try_send(event) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(pending)) => event = pending,
            }
            tokio::select! {
                _ = self.ended.changed() => return,
                _ = tokio::time::sleep(UI_RETRY) => {}
            }
        }
    }
}

struct UiEvents {
    sender: SyncSender<Event>,
    roster: Option<Vec<Member>>,
    route: VecDeque<Event>,
    chat: VecDeque<ChatLine>,
    history: Option<VecDeque<ChatLine>>,
    game: Option<GameStatus>,
    last_rtt_ms: Option<u32>,
}

impl UiEvents {
    fn new(sender: SyncSender<Event>) -> Self {
        Self {
            sender,
            roster: None,
            route: VecDeque::new(),
            chat: VecDeque::new(),
            history: None,
            game: None,
            last_rtt_ms: None,
        }
    }

    fn send(&self, event: Event) -> bool {
        self.sender.try_send(event).is_ok()
    }

    fn voice(&self, voice: Voice<'_>) {
        if !self.pending() {
            self.send(Event::Voice {
                id: voice.id,
                seq: voice.seq,
                data: voice.audio.to_vec(),
            });
        }
    }

    fn chat(&mut self, line: ChatLine) {
        if self.chat.len() == CHAT_HISTORY {
            self.chat.pop_front();
        }
        self.chat.push_back(line);
        self.flush();
    }

    fn pending(&self) -> bool {
        self.roster.is_some()
            || !self.route.is_empty()
            || self.game.is_some()
            || !self.chat.is_empty()
            || self.history.is_some()
    }

    fn route_changed(&mut self, invite: String, route: DirectRoute) {
        self.route.clear();
        self.route.push_back(Event::InviteChanged { invite });
        self.route.push_back(Event::Route(route));
        self.flush();
    }

    fn guest_route(&mut self, update: client::GuestRouteUpdate) {
        self.route.clear();
        self.route
            .push_back(Event::GuestRoute(update.status, update.channel));
        self.flush();
    }

    fn publish(&mut self, members: Vec<Member>) {
        self.roster = Some(members);
        self.flush();
    }

    fn game_status(&mut self, status: GameStatus) {
        self.game = Some(status);
        self.flush();
    }

    fn flush(&mut self) {
        while let Some(event) = self.route.pop_front() {
            if let Err(TrySendError::Full(event)) = self.sender.try_send(event) {
                self.route.push_front(event);
                return;
            }
        }
        if let Some(members) = self.roster.take() {
            if let Err(TrySendError::Full(Event::Members(members))) =
                self.sender.try_send(Event::Members(members))
            {
                self.roster = Some(members);
            }
        }
        if let Some(status) = self.game.take() {
            if let Err(TrySendError::Full(Event::Game(status))) =
                self.sender.try_send(Event::Game(status))
            {
                self.game = Some(status);
            }
        }
        if let Some(lines) = self.history.take() {
            if let Err(TrySendError::Full(Event::ChatHistory(lines))) =
                self.sender.try_send(Event::ChatHistory(lines))
            {
                self.history = Some(lines);
                return;
            }
        }
        while let Some(line) = self.chat.pop_front() {
            if let Err(TrySendError::Full(Event::Chat(line))) =
                self.sender.try_send(Event::Chat(line))
            {
                self.chat.push_front(line);
                break;
            }
        }
    }

    fn quality(&mut self, rtt: Duration) {
        let rtt_ms = rtt.as_millis().min(u128::from(u32::MAX)) as u32;
        if self
            .last_rtt_ms
            .is_none_or(|last| last.abs_diff(rtt_ms) >= 5)
            && self.send(Event::Quality { rtt_ms })
        {
            self.last_rtt_ms = Some(rtt_ms);
        }
    }
}

async fn send_final_control(stream: &mut quinn::SendStream, control: protocol::Control) {
    let _ = tokio::time::timeout(GRACEFUL_CLOSE, async {
        if protocol::write(stream, &control).await.is_ok() && stream.finish().is_ok() {
            let _ = stream.stopped().await;
        }
    })
    .await;
}

#[cfg(test)]
mod tests;
