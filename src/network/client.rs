use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::{Duration, Instant};

#[cfg(windows)]
use nocensorspeak_route::TransportPolicy;
use nocensorspeak_route::{RouteStatus, TransportChannelKind};
use quinn::{Connection, ConnectionError, Endpoint, RecvStream, SendStream};
use tokio::sync::watch;

use crate::game_proxy;

use super::invite::Invite;
use super::protocol::{self, Control, FrameError, SequenceWindow};
use super::{
    overlay, send_final_control, transport, Channels, Event, GameStatus, Member, State, UiEvents,
    GRACEFUL_CLOSE, HANDSHAKE_TIMEOUT, NETWORK_GONE, ROOM_GONE, UI_RETRY,
};

#[cfg(windows)]
mod relay;

const UNREACHABLE: &str =
    "Не удалось связаться с комнатой по доступным адресам. Уточните у создателя, открыта ли комната, и попробуйте снова.";
const CERTIFICATE_ERROR: &str = "Не удалось подтвердить подлинность комнаты";
const SECURE_ERROR: &str =
    "Не удалось установить защищённое соединение с комнатой. Попробуйте подключиться снова.";
const ADMISSION_TIMEOUT: &str =
    "Комната не подтвердила вход вовремя. Попробуйте подключиться снова.";
const ADMISSION_INTERRUPTED: &str =
    "Соединение прервалось при входе в комнату. Попробуйте подключиться снова.";
const CONNECT_LOCAL: &str = "Устанавливаем защищённое соединение по локальной сети…";
const CONNECT_ADDRESS: &str = "Устанавливаем защищённое соединение по адресу комнаты…";
const START_DISCOVERY: &str = "Запускаем поиск комнаты через интернет…";
const SEARCH_DISCOVERY: &str = "Ищем комнату через интернет…";
const CONNECT_DISCOVERY: &str = "Устанавливаем прямое соединение с комнатой…";
const CONNECT_SECURE: &str = "Проверяем подлинность комнаты…";
const REQUEST_ADMISSION: &str = "Запрашиваем вход в комнату…";
const ROUTE_TIMEOUT: Duration = Duration::from_millis(1250);
const RETRY_DELAYS: [Duration; 2] = [Duration::from_millis(250), Duration::from_millis(1250)];

pub(super) async fn run(
    name: String,
    invite: Invite,
    channels: &mut Channels,
) -> Result<(), String> {
    #[cfg(not(windows))]
    if invite.is_pv5() {
        return Err("Подключение по ключу PV5 доступно в noCensorSpeak для Windows".into());
    }
    #[cfg(windows)]
    let relay = {
        let mut profile = super::relay_profile::load()?;
        match invite.pv5() {
            Some(mut pv5) => {
                // Room credentials stay in Invite for the authenticated Quinn join.
                zeroize::Zeroize::zeroize(&mut pv5.join_secret);
                // The host marks rooms requiring TCP/TLS with this PV5 address.
                if profile.transport_policy == TransportPolicy::Auto
                    && invite.address.ip() == std::net::IpAddr::V4(transport::TCP_ONLY_ADDRESS)
                {
                    profile.transport_policy = TransportPolicy::TcpOnly;
                }
                Some(relay::Invitation { pv5, profile })
            }
            None if profile.transport_policy != TransportPolicy::Auto => {
                return Err(
                    "В сетевом профиле выбран ретранслятор. Для входа нужен ключ PV5.".into(),
                );
            }
            None => None,
        }
    };
    let mut routes = Vec::new();
    let mut bind_error = None;
    for address in invite.candidates() {
        let on_lan = on_local_network(address.ip());
        #[cfg(windows)]
        let use_discovery_only = relay
            .as_ref()
            .map_or(invite.discovery_key.is_some() && !on_lan, |relay| {
                use_relay_only(address, on_lan, relay.profile.transport_policy)
            });
        #[cfg(not(windows))]
        let use_discovery_only = invite.discovery_key.is_some() && !on_lan;
        if use_discovery_only {
            continue;
        }
        let mut endpoint = match transport::client_endpoint(address) {
            Ok(endpoint) => endpoint,
            Err(error) => {
                bind_error.get_or_insert(error);
                continue;
            }
        };
        let authentication_failed = Arc::new(AtomicBool::new(false));
        let config = transport::client_config(invite.fingerprint, authentication_failed.clone())?;
        endpoint.set_default_client_config(config);
        routes.push(Route {
            address,
            endpoint,
            authentication_failed,
            progress: if address.ip().is_loopback() || on_lan {
                CONNECT_LOCAL
            } else {
                CONNECT_ADDRESS
            },
        });
    }
    if routes.is_empty() && invite.discovery_key.is_none() {
        return Err(bind_error.unwrap_or_else(|| UNREACHABLE.to_owned()));
    }

    let result = run_sessions(
        &name,
        &invite,
        &mut routes,
        channels,
        #[cfg(windows)]
        relay.as_ref(),
    )
    .await;
    for route in &routes {
        route.endpoint.close(protocol::LEFT, b"");
    }
    let _ = tokio::time::timeout(GRACEFUL_CLOSE, async {
        for route in &routes {
            route.endpoint.wait_idle().await;
        }
    })
    .await;
    result
}

#[cfg(windows)]
fn use_relay_only(address: SocketAddr, on_lan: bool, policy: TransportPolicy) -> bool {
    policy != TransportPolicy::Auto || !(on_lan || transport::public_ip(address.ip()))
}

struct Route {
    address: SocketAddr,
    endpoint: Endpoint,
    authentication_failed: Arc<AtomicBool>,
    progress: &'static str,
}

// Two friends can have overlapping private address space. Only attempt the local
// candidate on a matching active subnet; TLS still pins the invited host.
fn on_local_network(ip: std::net::IpAddr) -> bool {
    if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .any(|iface| {
            if !iface.is_oper_up() || iface.is_loopback() {
                return false;
            }
            match (iface.addr, ip) {
                (if_addrs::IfAddr::V4(a), std::net::IpAddr::V4(b)) => {
                    a.prefixlen > 0
                        && a.broadcast != Some(b)
                        && (a.ip.to_bits() & a.netmask.to_bits())
                            == (b.to_bits() & a.netmask.to_bits())
                }
                (if_addrs::IfAddr::V6(a), std::net::IpAddr::V6(b)) => {
                    a.prefixlen > 0
                        && (a.ip.to_bits() & a.netmask.to_bits())
                            == (b.to_bits() & a.netmask.to_bits())
                }
                _ => false,
            }
        })
}

struct DiscoveryConnection {
    _bridge: overlay::Bridge,
    _endpoint: Endpoint,
}

#[derive(Default)]
struct SessionResources {
    _discovery: Option<DiscoveryConnection>,
    #[cfg(windows)]
    relay: Option<relay::Session>,
    updates: Option<GuestRouteUpdates>,
}

impl SessionResources {
    async fn finish(self) {
        #[cfg(windows)]
        if let Some(relay) = self.relay {
            relay.finish().await;
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct GuestRouteUpdate {
    pub(super) status: RouteStatus,
    pub(super) channel: Option<TransportChannelKind>,
}

impl GuestRouteUpdate {
    fn error(self) -> Option<&'static str> {
        match self.status {
            RouteStatus::ErrNoRoute => Some(UNREACHABLE),
            RouteStatus::ErrRelayAuth => Some("Ретранслятор отклонил вход. Попросите создателя проверить доступ и прислать действующий ключ."),
            RouteStatus::ErrRelayLimit => Some("Достигнут лимит ретранслятора или ключа. Попробуйте позже или попросите создателя создать новую комнату."),
            _ => None,
        }
    }
}

type GuestRouteUpdates = watch::Receiver<Option<Result<GuestRouteUpdate, String>>>;

async fn next_route_update(
    updates: &mut Option<GuestRouteUpdates>,
) -> Result<GuestRouteUpdate, String> {
    let Some(updates) = updates.as_mut() else {
        return std::future::pending().await;
    };
    updates
        .changed()
        .await
        .map_err(|_| NETWORK_GONE.to_owned())?;
    updates
        .borrow_and_update()
        .clone()
        .unwrap_or_else(|| Err(NETWORK_GONE.to_owned()))
}

async fn connect_session(
    routes: &mut [Route],
    name: &str,
    invite: &Invite,
    state: State,
    ui: &mut UiEvents,
    #[cfg(windows)] relay: Option<&relay::Invitation>,
) -> Result<(Joined, SessionResources), Failure> {
    #[cfg(windows)]
    if let Some(relay) = relay {
        return relay::connect_invite(routes, name, invite, state, ui, relay).await;
    }
    let (joined, discovery) = connect_invite(routes, name, invite, state, &mut |stage| {
        ui.send(Event::Connecting(stage));
    })
    .await?;
    Ok((
        joined,
        SessionResources {
            _discovery: discovery,
            ..SessionResources::default()
        },
    ))
}

async fn connect_invite(
    routes: &mut [Route],
    name: &str,
    invite: &Invite,
    state: State,
    progress: &mut impl FnMut(&'static str),
) -> Result<(Joined, Option<DiscoveryConnection>), Failure> {
    let Some(key) = invite.discovery_key else {
        let (index, joined) = connect_routes(routes, name, invite, state, progress).await?;
        routes[..=index].rotate_right(1);
        return Ok((joined, None));
    };
    if let Some(local) = routes.first() {
        match connect(local, name, invite, state, ROUTE_TIMEOUT, progress).await {
            Ok(joined) => return Ok((joined, None)),
            Err(Failure::RoomClosed) => return Err(Failure::RoomClosed),
            // A different LAN can contain another noCensorSpeak host at the same
            // private address. No credentials are sent on a mismatched pin.
            Err(Failure::Terminal(message)) if message != CERTIFICATE_ERROR => {
                return Err(Failure::Terminal(message))
            }
            Err(_) => {}
        }
    }
    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut endpoint = Endpoint::client(loopback).map_err(|_| Failure::Transient)?;
    let authentication_failed = Arc::new(AtomicBool::new(false));
    endpoint.set_default_client_config(
        transport::client_config(invite.fingerprint, authentication_failed.clone())
            .map_err(Failure::Discovery)?,
    );
    progress(START_DISCOVERY);
    let (bridge, address) = overlay::guest(
        key,
        endpoint.local_addr().map_err(|_| Failure::Transient)?,
        |stage| {
            progress(match stage {
                overlay::GuestProgress::Searching => SEARCH_DISCOVERY,
                overlay::GuestProgress::Connecting => CONNECT_DISCOVERY,
            })
        },
    )
    .await
    .map_err(Failure::Discovery)?;
    let route = Route {
        address,
        endpoint,
        authentication_failed,
        progress: CONNECT_SECURE,
    };
    let joined = connect(&route, name, invite, state, HANDSHAKE_TIMEOUT, progress)
        .await
        .map_err(|error| match error {
            Failure::HandshakeTimedOut | Failure::Transient => {
                Failure::Discovery(SECURE_ERROR.into())
            }
            other => other,
        })?;
    Ok((
        joined,
        Some(DiscoveryConnection {
            _bridge: bridge,
            _endpoint: route.endpoint,
        }),
    ))
}

async fn run_sessions(
    name: &str,
    invite: &Invite,
    routes: &mut [Route],
    channels: &mut Channels,
    #[cfg(windows)] relay: Option<&relay::Invitation>,
) -> Result<(), String> {
    let mut retry: Option<usize> = None;
    loop {
        if let Some(next) = retry {
            let Some(delay) = RETRY_DELAYS.get(next) else {
                return Err(NETWORK_GONE.into());
            };
            tokio::select! {
                _ = channels.ended.changed() => return Ok(()),
                _ = tokio::time::sleep(*delay) => {}
            }
        }
        let state = *channels.local_state.borrow_and_update();
        let joined = tokio::select! {
            biased;
            _ = channels.ended.changed() => return Ok(()),
            result = connect_session(
                routes, name, invite, state, &mut channels.ui,
                #[cfg(windows)]
                relay,
            ) => result,
        };
        let (joined, mut resources) = match joined {
            Ok(joined) => joined,
            Err(Failure::RoomClosed) if retry.is_some() => break,
            Err(Failure::RoomClosed) => return Err(ROOM_GONE.into()),
            Err(Failure::Terminal(error)) => return Err(error.to_owned()),
            Err(Failure::Discovery(error)) if retry.is_none() => return Err(error),
            Err(Failure::Admission(error)) if retry.is_none() => return Err(error.to_owned()),
            Err(
                Failure::Transient
                | Failure::HandshakeTimedOut
                | Failure::Discovery(_)
                | Failure::Admission(_),
            ) => {
                let Some(attempt) = retry else {
                    return Err(UNREACHABLE.into());
                };
                retry = Some(attempt + 1);
                continue;
            }
        };

        while channels.outgoing.try_recv().is_ok() {}
        while channels.outgoing_chat.try_recv().is_ok() {}
        channels.ui.last_rtt_ms = None;
        channels
            .notify(Event::Ready {
                own_id: joined.id,
                invite: None,
            })
            .await;
        let change = run_room(joined, channels, &mut resources.updates).await;
        resources.finish().await;
        if channels.ended.has_changed().is_err() {
            return Ok(());
        }
        match change {
            Exit::Left => return Ok(()),
            Exit::RoomClosed => break,
            Exit::Closed(error) => return Err(error.to_owned()),
            Exit::Reconnect => {
                channels.ui.roster = None;
                channels.notify(Event::Reconnecting).await;
                retry = Some(0);
            }
        }
    }
    if channels.ended.has_changed().is_ok() {
        channels.notify(Event::RoomClosed).await;
    }
    Ok(())
}

enum Failure {
    RoomClosed,
    Discovery(String),
    Admission(&'static str),
    Terminal(&'static str),
    Transient,
    HandshakeTimedOut,
}

impl From<FrameError> for Failure {
    fn from(value: FrameError) -> Self {
        match value {
            FrameError::Io => Self::Transient,
            other => Self::Terminal(other.message()),
        }
    }
}

struct Joined {
    connection: Connection,
    id: u64,
    members: Vec<Member>,
    send: SendStream,
    recv: RecvStream,
    sent_state: State,
}

async fn connect_routes(
    routes: &[Route],
    name: &str,
    invite: &Invite,
    state: State,
    progress: &mut impl FnMut(&'static str),
) -> Result<(usize, Joined), Failure> {
    let mut timed_out = Vec::new();
    let mut admission_failure = None;
    for (index, route) in routes.iter().enumerate() {
        let short_probe = index + 1 < routes.len();
        let timeout = if short_probe {
            ROUTE_TIMEOUT
        } else {
            HANDSHAKE_TIMEOUT
        };
        match connect(route, name, invite, state, timeout, progress).await {
            Ok(joined) => return Ok((index, joined)),
            Err(error @ (Failure::RoomClosed | Failure::Terminal(_) | Failure::Discovery(_))) => {
                return Err(error)
            }
            Err(Failure::HandshakeTimedOut) if short_probe => timed_out.push(index),
            Err(Failure::Admission(error)) => admission_failure = Some(error),
            Err(Failure::Transient | Failure::HandshakeTimedOut) => {}
        }
    }
    for index in timed_out {
        match connect(
            &routes[index],
            name,
            invite,
            state,
            HANDSHAKE_TIMEOUT,
            progress,
        )
        .await
        {
            Ok(joined) => return Ok((index, joined)),
            Err(error @ (Failure::RoomClosed | Failure::Terminal(_) | Failure::Discovery(_))) => {
                return Err(error)
            }
            Err(Failure::Transient | Failure::HandshakeTimedOut) => {}
            Err(Failure::Admission(error)) => admission_failure = Some(error),
        }
    }
    Err(admission_failure.map_or(Failure::Transient, Failure::Admission))
}

async fn connect(
    route: &Route,
    name: &str,
    invite: &Invite,
    state: State,
    handshake_timeout: Duration,
    progress: &mut impl FnMut(&'static str),
) -> Result<Joined, Failure> {
    let authentication_failed = &route.authentication_failed;
    authentication_failed.store(false, Ordering::Relaxed);
    let started = tokio::time::Instant::now();
    let connecting = route
        .endpoint
        .connect(route.address, transport::SERVER_NAME)
        .map_err(|_| Failure::Transient)?;
    progress(route.progress);
    let connection = match tokio::time::timeout_at(started + handshake_timeout, connecting).await {
        Ok(Ok(connection)) => connection,
        _ if authentication_failed.load(Ordering::Relaxed) => {
            return Err(Failure::Terminal(CERTIFICATE_ERROR));
        }
        Ok(Err(error)) => return Err(connection_failure(&error)),
        Err(_) => return Err(Failure::HandshakeTimedOut),
    };

    // Once TLS succeeds, admission gets the remainder of the full deadline.
    // A short probe never abandons a room after sending Join.
    progress(REQUEST_ADMISSION);
    let admission = tokio::time::timeout_at(
        started + HANDSHAKE_TIMEOUT,
        join_room(&connection, name, invite, state),
    )
    .await;
    let (id, members, send, recv) = match admission {
        Ok(Ok(joined)) => joined,
        Ok(Err(error @ (Failure::RoomClosed | Failure::Terminal(_)))) => return Err(error),
        result => {
            let message = if result.is_err() {
                ADMISSION_TIMEOUT
            } else {
                ADMISSION_INTERRUPTED
            };
            let failure = connection.close_reason().as_ref().map(connection_failure);
            let failure = match failure {
                None | Some(Failure::Transient) => Failure::Admission(message),
                Some(failure) => failure,
            };
            return Err(failure);
        }
    };
    transport::enable_game_streams(&connection, false);
    Ok(Joined {
        connection,
        id,
        members,
        send,
        recv,
        sent_state: state,
    })
}

fn connection_failure(error: &ConnectionError) -> Failure {
    match error {
        ConnectionError::ApplicationClosed(close) if close.error_code == protocol::ROOM_CLOSED => {
            Failure::RoomClosed
        }
        ConnectionError::ApplicationClosed(close)
            if close.error_code == protocol::PROTOCOL_ERROR =>
        {
            Failure::Terminal(FrameError::Invalid.message())
        }
        _ => Failure::Transient,
    }
}

async fn join_room(
    connection: &Connection,
    name: &str,
    invite: &Invite,
    state: State,
) -> Result<(u64, Vec<Member>, SendStream, RecvStream), Failure> {
    if connection.max_datagram_size().is_none() {
        return Err(Failure::Terminal(FrameError::Invalid.message()));
    }
    let (mut send, mut recv) = connection
        .open_bi()
        .await
        .map_err(|e| connection_failure(&e))?;
    // Awaiting Connecting above completes the TLS handshake before sending credentials.
    let join = Control::Join {
        room: invite.room,
        secret: invite.secret.clone(),
        name: name.to_owned(),
        state,
    };
    protocol::write(&mut send, &join).await?;
    drop(join);
    let id = match protocol::read(&mut recv).await? {
        Control::Accepted(id) => id,
        Control::Rejected(reason) => return Err(Failure::Terminal(reason.message())),
        Control::RoomClosed => return Err(Failure::RoomClosed),
        _ => return Err(Failure::Terminal(FrameError::Invalid.message())),
    };
    let members = match protocol::read(&mut recv).await? {
        Control::Members(members) if members.iter().any(|member| member.id == id) => members,
        Control::RoomClosed => return Err(Failure::RoomClosed),
        _ => return Err(Failure::Terminal(FrameError::Invalid.message())),
    };
    Ok((id, members, send, recv))
}

enum Exit {
    Left,
    RoomClosed,
    Closed(&'static str),
    Reconnect,
}

impl From<Failure> for Exit {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::RoomClosed => Self::RoomClosed,
            Failure::Terminal(error) => Self::Closed(error),
            Failure::Transient
            | Failure::HandshakeTimedOut
            | Failure::Discovery(_)
            | Failure::Admission(_) => Self::Reconnect,
        }
    }
}

async fn run_room(
    joined: Joined,
    channels: &mut Channels,
    updates: &mut Option<GuestRouteUpdates>,
) -> Exit {
    let Joined {
        connection,
        id,
        members,
        send,
        recv,
        sent_state,
    } = joined;
    let mut sources = HashMap::with_capacity(members.len());
    sync_sources(&mut sources, &members, id);
    channels.ui.publish(members);
    let (roster, mut updated) = watch::channel(Vec::new());
    let available = transport::supports_chat(&connection);
    channels.notify(Event::ChatAvailable(available)).await;
    let (messages, mut incoming) = tokio::sync::mpsc::channel(64);
    let reader = read_room_control(id, recv, roster, &connection, available.then_some(messages));
    let writer = write_local_control(
        send,
        channels.local_state.clone(),
        channels.ended.clone(),
        sent_state,
        &connection,
        &mut channels.outgoing_chat,
        available,
    );
    tokio::pin!(reader, writer);
    let mut quality = tokio::time::interval(Duration::from_secs(1));
    quality.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let started = Instant::now();
    let (offers, mut game_updates) = watch::channel(None);
    let game_watch = game_proxy::watch_share(connection.clone(), offers);
    tokio::pin!(game_watch);
    let mut watching_game = true;
    let mut game: Option<game_proxy::GameGuest> = None;
    let mut showing_game = false;

    let exit = loop {
        channels.ui.flush();
        tokio::select! {
            Some(update) = incoming.recv(), if available => match update {
                ChatUpdate::Live(line) => channels.ui.chat(line),
                ChatUpdate::History(lines) => {
                    channels.ui.chat.clear();
                    channels.ui.history = Some(lines);
                    channels.ui.flush();
                }
            },
            exit = &mut reader => break exit,
            exit = &mut writer => break exit,
            error = connection.closed() => break connection_failure(&error).into(),
            result = next_route_update(updates) => {
                let Ok(update) = result else {
                    break Exit::Reconnect;
                };
                channels.ui.guest_route(update);
                if update.error().is_some() {
                    break Exit::Reconnect;
                }
            }
            _ = &mut game_watch, if watching_game => {
                watching_game = false;
                drop(game.take());
                if showing_game {
                    channels.ui.game_status(GameStatus::Off);
                    showing_game = false;
                }
            }
            _ = async { game.as_mut().unwrap().closed().await }, if game.is_some() => {
                drop(game.take());
                if connection.close_reason().is_none() {
                    channels.ui.game_status(GameStatus::Error("Локальный игровой порт закрыт".into()));
                }
            }
            Ok(()) = game_updates.changed(), if watching_game => {
                let offer = *game_updates.borrow_and_update();
                if offer.is_none() && !showing_game {
                    continue;
                }
                drop(game.take());
                showing_game = offer.is_some();
                let status = match offer {
                    Some(offer) => match game_proxy::bind_guest(connection.clone(), offer) {
                        Ok(proxy) => {
                            let address = proxy.local_addr();
                            game = Some(proxy);
                            GameStatus::Available(address)
                        }
                        Err(error) => GameStatus::Error(error),
                    },
                    None => GameStatus::Off,
                };
                channels.ui.game_status(status);
            }
            Ok(()) = updated.changed() => {
                let members = updated.borrow_and_update().clone();
                sync_sources(&mut sources, &members, id);
                channels.ui.publish(members);
            }
            Ok(bytes) = connection.read_datagram() => {
                if channels.local_state.borrow().deaf {
                    continue;
                }
                if let Some(voice) = protocol::decode_voice(&bytes) {
                    if let Some((muted, sequences)) = sources.get_mut(&voice.id) {
                        if !*muted && sequences.accept(voice.seq) {
                            channels.ui.voice(voice);
                        }
                    }
                }
            }
            Some(queued) = channels.outgoing.recv() => {
                if !channels.local_state.borrow().muted {
                    if let Some(bytes) = queued.encode(id, started) {
                        let _ = connection.send_datagram(bytes);
                    }
                }
            }
            _ = quality.tick() => channels.ui.quality(connection.rtt()),
            _ = tokio::time::sleep(UI_RETRY), if channels.ui.pending() => channels.ui.flush(),
        }
    };
    drop(game);
    if showing_game {
        channels.ui.game_status(GameStatus::Off);
    }
    exit
}

fn sync_sources(
    sources: &mut HashMap<u64, (bool, SequenceWindow)>,
    members: &[Member],
    own_id: u64,
) {
    sources.retain(|id, _| members.iter().any(|member| member.id == *id));
    for member in members.iter().filter(|member| member.id != own_id) {
        sources.entry(member.id).or_default().0 = member.muted;
    }
}

enum ChatUpdate {
    Live(super::ChatLine),
    History(std::collections::VecDeque<super::ChatLine>),
}

async fn read_room_control(
    id: u64,
    mut recv: RecvStream,
    roster: watch::Sender<Vec<Member>>,
    connection: &Connection,
    chat: Option<tokio::sync::mpsc::Sender<ChatUpdate>>,
) -> Exit {
    let mut rate = protocol::Rate::new(128.0, 100.0);
    // Only the first frame after admission can announce a bounded history.
    // These records are distinct from live messages and never consume their rate limit.
    if transport::supports_history(connection) {
        let count = match protocol::read(&mut recv).await {
            Ok(Control::ChatHistoryStart(count)) => count,
            Ok(Control::RoomClosed) => return Exit::RoomClosed,
            Err(FrameError::Io) => return close_or_reconnect(connection).await,
            _ => return Exit::Closed(FrameError::Invalid.message()),
        };
        let mut lines = std::collections::VecDeque::with_capacity(usize::from(count));
        for _ in 0..count {
            match protocol::read(&mut recv).await {
                Ok(Control::ChatDelivery(line)) => lines.push_back(line),
                Ok(Control::RoomClosed) => return Exit::RoomClosed,
                Err(FrameError::Io) => return close_or_reconnect(connection).await,
                _ => return Exit::Closed(FrameError::Invalid.message()),
            }
        }
        let Some(tx) = &chat else {
            return Exit::Closed(FrameError::Invalid.message());
        };
        if tx.send(ChatUpdate::History(lines)).await.is_err() {
            return Exit::Left;
        }
    }
    let mut chat_rate = protocol::Rate::new(80.0, 32.0);
    loop {
        match protocol::read(&mut recv).await {
            Ok(Control::Members(members)) if rate.allow() && members.iter().any(|m| m.id == id) => {
                roster.send_replace(members);
            }
            Ok(Control::ChatDelivery(line)) if chat_rate.allow() => {
                let Some(tx) = &chat else {
                    return Exit::Closed(FrameError::Invalid.message());
                };
                if tx.send(ChatUpdate::Live(line)).await.is_err() {
                    return Exit::Left;
                }
            }
            Ok(Control::RoomClosed) => return Exit::RoomClosed,
            Err(FrameError::Io) => return close_or_reconnect(connection).await,
            Err(error) => return Exit::Closed(error.message()),
            _ => return Exit::Closed(FrameError::Invalid.message()),
        }
    }
}

async fn write_local_control(
    mut send: SendStream,
    mut state: watch::Receiver<State>,
    mut ended: watch::Receiver<()>,
    mut sent: State,
    connection: &Connection,
    chat: &mut tokio::sync::mpsc::Receiver<String>,
    available: bool,
) -> Exit {
    loop {
        if ended.has_changed().is_err() {
            send_final_control(&mut send, Control::Leave).await;
            return Exit::Left;
        }
        let current = *state.borrow_and_update();
        let message = if current != sent {
            sent = current;
            Control::UserState(current)
        } else {
            tokio::select! {
                _ = ended.changed() => continue,
                _ = state.changed() => continue,
                Some(text) = chat.recv(), if available => Control::ChatSend(text),
            }
        };
        let write = tokio::select! {
            _ = ended.changed() => return Exit::Left,
            result = tokio::time::timeout(HANDSHAKE_TIMEOUT, protocol::write(&mut send, &message)) => result,
        };
        if !matches!(write, Ok(Ok(()))) {
            return close_or_reconnect(connection).await;
        }
    }
}

async fn close_or_reconnect(connection: &Connection) -> Exit {
    match tokio::time::timeout(GRACEFUL_CLOSE, connection.closed()).await {
        Ok(error) => connection_failure(&error).into(),
        Err(_) => Exit::Reconnect,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_TIMEOUT: Duration = Duration::from_secs(10);

    #[cfg(windows)]
    #[test]
    fn restricted_profiles_reject_legacy_invites() {
        use super::super::{relay_profile::TEST_PROFILE, Network};
        use nocensorspeak_route::NetworkProfile;

        let invite = Invite::new("127.0.0.1:47000".parse().unwrap(), [1; 32]).unwrap();
        for transport_policy in [TransportPolicy::ForceRelay, TransportPolicy::TcpOnly] {
            TEST_PROFILE.set(Some(NetworkProfile {
                transport_policy,
                ..NetworkProfile::default()
            }));
            for key in [invite.encode(), invite.encode_discovery([2; 32])] {
                let guest = Network::join("Гость".into(), key).unwrap();
                let event = guest.events.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(event, Event::Closed(message) if message.contains("PV5")));
            }
        }
        TEST_PROFILE.set(None);
    }

    #[cfg(windows)]
    #[test]
    fn tcp_only_host_without_a_tcp_candidate_fails_before_discovery() {
        use super::super::Network;
        use std::net::{IpAddr, SocketAddr};

        let address = SocketAddr::new(IpAddr::V4(transport::TCP_ONLY_ADDRESS), 47000);
        let invite = Invite::new(address, [1; 32]).unwrap();
        let key = invite
            .encode_pv5(address, [2; 32], Vec::new(), None, Default::default())
            .unwrap();
        let guest = Network::join("Гость".into(), key).unwrap();
        let event = guest.events.recv_timeout(Duration::from_secs(2)).unwrap();
        assert!(matches!(event, Event::Closed(message) if message.contains("TCP/TLS")));
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn packaged_bridge_carries_authenticated_quic_voice_and_game() {
        use super::overlay::TestNetwork;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        let dht = TestNetwork::start().await.unwrap();
        let (server, direct, _) = loopback_routes();
        let game_server = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let game_port = game_server.local_addr().unwrap().port();
        let (host_bridge, discovery) = dht.host(server.local_addr().unwrap()).await.unwrap();
        let key = direct.encode_discovery(discovery);
        assert!(key.starts_with("PV4-"));
        let invited = Invite::parse(&key).unwrap();
        assert_eq!(invited.room, direct.room);
        assert_eq!(*invited.secret, *direct.secret);
        let serve = async {
            let incoming = server.accept().await.unwrap();
            let connection = acknowledge(incoming, Duration::ZERO).await;
            transport::enable_game_streams(&connection, true);
            let (_share, shared) = watch::channel(Some(game_port));
            let data = connection.read_datagram().await.unwrap();
            let voice = protocol::decode_voice(&data).unwrap();
            assert_eq!(
                (voice.id, voice.seq, voice.audio),
                (10, 12, &[0xf8, 0xff, 0xfe][..])
            );
            connection
                .send_datagram(protocol::encode_voice(14, 18, 0, &[0xf8, 0xff, 0xfe]))
                .unwrap();
            let echo = async {
                let (mut stream, _) = game_server.accept().await.unwrap();
                let mut request = [0; 4];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(&request, b"ping");
                stream.write_all(b"pong").await.unwrap();
                connection.closed().await;
            };
            tokio::select! {
                _ = game_proxy::serve_peer(connection.clone(), shared) => {},
                () = echo => {},
            }
        };
        let call = async {
            let mut stages = Vec::new();
            let Ok((joined, Some(_discovery))) = dht
                .scope(connect_invite(
                    &mut [],
                    "Гость",
                    &invited,
                    State::default(),
                    &mut |stage| {
                        stages.push(stage);
                    },
                ))
                .await
            else {
                panic!("failed authenticated QUIC admission over the embedded bridge")
            };
            assert_eq!(
                stages,
                [
                    START_DISCOVERY,
                    SEARCH_DISCOVERY,
                    CONNECT_DISCOVERY,
                    CONNECT_SECURE,
                    REQUEST_ADMISSION
                ]
            );
            joined
                .connection
                .send_datagram(protocol::encode_voice(
                    joined.id,
                    12,
                    0,
                    &[0xf8, 0xff, 0xfe],
                ))
                .unwrap();
            let data = joined.connection.read_datagram().await.unwrap();
            let voice = protocol::decode_voice(&data).unwrap();
            assert_eq!(
                (voice.id, voice.seq, voice.audio),
                (14, 18, &[0xf8, 0xff, 0xfe][..])
            );
            let (game, mut offer) = watch::channel(None);
            let echo = async {
                offer.changed().await.unwrap();
                let proxy = game_proxy::bind_guest(
                    joined.connection.clone(),
                    (*offer.borrow()).expect("host should offer the shared game"),
                )
                .unwrap();
                let mut stream = TcpStream::connect(proxy.local_addr()).await.unwrap();
                stream.write_all(b"ping").await.unwrap();
                let mut response = [0; 4];
                stream.read_exact(&mut response).await.unwrap();
                assert_eq!(&response, b"pong");
            };
            tokio::select! {
                _ = game_proxy::watch_share(joined.connection.clone(), game) => {
                    panic!("game watch closed before the test finished");
                }
                () = echo => {},
            }
            joined.connection.close(protocol::LEFT, b"");
        };
        tokio::time::timeout(Duration::from_secs(45), async {
            tokio::join!(serve, call);
        })
        .await
        .unwrap();
        drop(host_bridge);
        drop(dht);
        super::overlay::wait_for_shutdown();
    }

    #[tokio::test]
    async fn retries_a_slow_preferred_route_when_the_alternative_fails() {
        let (server, invite, routes) = loopback_routes();

        let serve = async {
            // Leaving the first connection pending forces its short TLS probe to expire.
            let first_probe = server.accept().await.unwrap();
            let full_attempt = server.accept().await.unwrap();
            first_probe.ignore();
            acknowledge(full_attempt, Duration::ZERO).await
        };
        let (joined, _server_connection) = tokio::time::timeout(TEST_TIMEOUT, async {
            let mut progress = |_| {};
            tokio::join!(
                connect_routes(&routes, "Гость", &invite, State::default(), &mut progress),
                serve
            )
        })
        .await
        .expect("expected a full attempt on the preferred route");

        assert!(matches!(joined, Ok((0, Joined { id: 10, .. }))));
    }

    #[tokio::test]
    async fn allows_slow_admission_on_the_preferred_route_without_restarting() {
        let (server, invite, routes) = loopback_routes();

        let serve = async {
            let incoming = server.accept().await.unwrap();
            acknowledge(incoming, ROUTE_TIMEOUT * 2).await
        };
        let (joined, _server_connection) = tokio::time::timeout(TEST_TIMEOUT, async {
            let mut progress = |_| {};
            tokio::join!(
                connect_routes(&routes, "Гость", &invite, State::default(), &mut progress),
                serve
            )
        })
        .await
        .expect("expected admission on the first connection");

        assert!(matches!(joined, Ok((0, Joined { id: 10, .. }))));
    }

    fn loopback_routes() -> (Endpoint, Invite, [Route; 2]) {
        let (config, fingerprint) = transport::server_config().unwrap();
        let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let invite = Invite::new(address, fingerprint).unwrap();
        let routes = std::array::from_fn(|_| {
            let mut endpoint = transport::client_endpoint(address).unwrap();
            let authentication_failed = Arc::new(AtomicBool::new(false));
            let config = transport::client_config(fingerprint, authentication_failed.clone());
            endpoint.set_default_client_config(config.unwrap());
            Route {
                address,
                endpoint,
                authentication_failed,
                progress: CONNECT_LOCAL,
            }
        });
        routes[1].endpoint.close(protocol::LEFT, b"");
        (server, invite, routes)
    }

    async fn acknowledge(incoming: quinn::Incoming, delay: Duration) -> Connection {
        let connection = incoming.await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let Ok(Control::Join { name, state, .. }) = protocol::read(&mut recv).await else {
            panic!("expected a Join frame");
        };
        tokio::time::sleep(delay).await;
        protocol::write(&mut send, &Control::Accepted(10))
            .await
            .unwrap();
        let members = vec![Member {
            id: 10,
            name,
            muted: state.muted,
            deaf: state.deaf,
        }];
        protocol::write(&mut send, &Control::Members(members))
            .await
            .unwrap();
        if transport::supports_history(&connection) {
            protocol::write(&mut send, &Control::ChatHistoryStart(0))
                .await
                .unwrap();
        }
        connection
    }
}
