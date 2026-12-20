use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use quinn::{Connection, Incoming, RecvStream, SendStream};
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot, watch, OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::game_proxy;

use super::invite::{random, Invite};
use super::nat::{Gateway, Lease};
use super::overlay;
use super::protocol::{self, Control, FrameError, Rate, Reject, SequenceWindow};
use super::{
    send_final_control, transport, Channels, DirectRoute, Event, GameStatus, HostRouting, Member,
    State, GRACEFUL_CLOSE, HANDSHAKE_TIMEOUT, MAX_MEMBERS, NETWORK_GONE, UI_RETRY,
};

#[cfg(windows)]
mod relay;

pub(super) async fn run(
    name: String,
    port: u16,
    routing: HostRouting,
    channels: &mut Channels,
) -> Result<(), String> {
    let allow_discovery = cfg!(windows)
        && matches!(
            &routing,
            HostRouting::Discover | HostRouting::Auto(Gateway::Default)
        );
    #[cfg(windows)]
    let relay_profile = {
        let profile = super::relay_profile::load()?;
        if allow_discovery {
            relay::prepare_profile(profile)?
        } else {
            if relay::requires_relay(&profile) {
                let error = match &routing {
                    HostRouting::Manual(_) => {
                        "Отключите внешний адрес комнаты для выбранного режима релея"
                    }
                    _ => "Локальная комната несовместима с выбранным режимом релея",
                };
                return Err(error.into());
            }
            None
        }
    };
    #[cfg(windows)]
    let relay_required = relay_profile.as_ref().is_some_and(relay::requires_relay);
    #[cfg(not(windows))]
    let relay_required = false;
    #[cfg(windows)]
    let (config, fingerprint) = if relay_profile.is_some() {
        transport::relay_server_config()?
    } else {
        transport::server_config()?
    };
    #[cfg(not(windows))]
    let (config, fingerprint) = transport::server_config()?;
    let (external, gateway) = match routing {
        HostRouting::Local | HostRouting::Discover => (None, None),
        HostRouting::Manual(address) => (Some(address), None),
        HostRouting::Auto(gateway) => (None, (!relay_required).then_some(gateway)),
    };
    let transport::HostEndpoint {
        endpoint,
        advertised,
        public_addresses,
        supports_ipv4,
    } = transport::host_endpoint(
        config,
        port,
        external,
        !relay_required && (allow_discovery || gateway.is_some()),
        relay_required,
    )?;
    let invite = Arc::new(Invite::new(advertised, fingerprint)?);
    let own_id = new_id(|_| false)?;
    let local_state = *channels.local_state.borrow_and_update();
    let host = Member {
        id: own_id,
        name,
        muted: local_state.muted,
        deaf: local_state.deaf,
    };
    let mut room = Room {
        history: VecDeque::new(),
        host,
        guests: Vec::with_capacity(MAX_MEMBERS - 1),
    };
    let (roster, roster_rx) = watch::channel(vec![room.host.clone()]);
    let (closing, closing_rx) = watch::channel(false);
    let (routes, mut route_updates) = watch::channel(None);
    let mut initial_routes = route_updates.clone();
    let lease_worker = gateway.filter(|_| supports_ipv4).map(|gateway| {
        let mut ended = channels.ended.clone();
        let closed = closing.subscribe();
        tokio::spawn(async move {
            let lease = Lease::setup(gateway, advertised.port(), &mut ended).await;
            // Publish even a negative result to unblock the initial route choice.
            routes.send_replace(lease.as_ref().map(Lease::address));
            if let Some(lease) = lease {
                lease.maintain(routes, closed).await;
            }
        })
    });
    let (control, mut requests) = mpsc::channel(32);
    let (voice, mut received_voice) = mpsc::channel(48);
    let (game, game_rx) = watch::channel(None);
    let peer_channels = PeerChannels {
        invite: invite.clone(),
        roster: roster_rx,
        closing: closing_rx,
        control,
        voice,
        game: game_rx,
    };
    let pending = Arc::new(Semaphore::new(16));
    let mut attempts = Rate::new(40.0, 24.0);
    let mut peers = JoinSet::new();
    let started = Instant::now();
    let mut quality = tokio::time::interval(Duration::from_secs(1));
    quality.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let invitation =
        |mapped| direct_invitation(&invite, mapped, &public_addresses, external.is_some());
    // Start the live room once the QUIC endpoint exists. Router discovery and
    // relay registration can take seconds, and must not block chat or controls.
    let discover = allow_discovery && supports_ipv4;
    let loopback = std::net::SocketAddr::from(([127, 0, 0, 1], advertised.port()));
    let mut starting = JoinSet::new();
    let mut announcement: Option<Announcement> = None;
    let early = !relay_required && (discover || lease_worker.is_some());
    if early {
        channels.notify(Event::Ready { own_id, invite: None }).await;
        channels.notify(Event::ChatAvailable(true)).await;
        channels.ui.publish(vec![room.host.clone()]);
    }
    #[cfg(windows)]
    if relay_required {
        channels.ui.send(Event::Connecting("Регистрируем комнату на ретрансляторе…"));
    }

    let mapping_requested = lease_worker.is_some();
    let mut initializing = true;
    let initial = async {
        let mapping = async {
            if mapping_requested {
                let _ = initial_routes.changed().await;
            }
        };
        #[cfg(windows)]
        let register = async {
            match relay_profile {
                Some(profile) if discover => relay::Announcement::start(loopback, &invite, profile)
                    .await
                    .map(|relay| Some(Announcement::Relay(relay))),
                Some(_) => Err(relay::START_ERROR.to_owned()),
                None => Ok(None),
            }
        };
        #[cfg(not(windows))]
        let register = async { Ok::<Option<Announcement>, String>(None) };
        let ((), registered) = tokio::join!(mapping, register);
        registered
    };
    tokio::pin!(initial);

    let result = loop {
        channels.ui.flush();
        tokio::select! {
            _ = channels.ended.changed() => break Ok(()),
            registration = &mut initial, if initializing => {
                initializing = false;
                let mapped = *route_updates.borrow_and_update();
                let (mut key, mut route) = invitation(mapped);
                #[cfg(windows)]
                match registration {
                    Ok(Some(Announcement::Relay(relay))) => {
                        let address = relay_address(advertised, mapped, &public_addresses, relay_required);
                        match relay.invitation(&invite, address) {
                            Ok(relay_key) => {
                                key = relay_key;
                                route = DirectRoute::RelayAvailable;
                                announcement = Some(Announcement::Relay(relay));
                            }
                            Err(error) if relay_required => break Err(error),
                            Err(_) => channels.notify(Event::RelayUnavailable).await,
                        }
                    }
                    Err(error) if relay_required => break Err(error),
                    Err(_) => channels.notify(Event::RelayUnavailable).await,
                    _ => {}
                }
                #[cfg(not(windows))]
                let _ = registration;
                if announcement.is_none() && discover && route == DirectRoute::LocalOnly {
                    // Withhold the provisional LAN-only key until the P2P key is ready.
                    starting.spawn(Announcement::start(loopback));
                } else if early {
                    channels.ui.route_changed(key, route);
                } else {
                    channels.notify(Event::Ready { own_id, invite: Some(key) }).await;
                    channels.notify(Event::Route(route)).await;
                    channels.notify(Event::ChatAvailable(true)).await;
                    channels.ui.publish(vec![room.host.clone()]);
                }
            }
            incoming = endpoint.accept(), if !initializing || early => {
                let Some(incoming) = incoming else {
                    break Err(NETWORK_GONE.into());
                };
                if !attempts.allow() {
                    incoming.ignore();
                } else if !incoming.remote_address_validated() {
                    let _ = incoming.retry();
                } else if let Ok(permit) = pending.clone().try_acquire_owned() {
                    peers.spawn(run_peer(incoming, peer_channels.clone(), permit));
                } else {
                    incoming.refuse();
                }
            }
            finished = peers.join_next(), if !peers.is_empty() => {
                if let Some(Ok(Some(stable_id))) = finished {
                    if room.remove(stable_id) {
                        room.publish(&roster, channels);
                    }
                }
            }
            Some(request) = requests.recv() => {
                if room.handle(request, &mut channels.ui) {
                    room.publish(&roster, channels);
                }
            }
            Some(packet) = received_voice.recv() => {
                if packet.received.elapsed() <= Duration::from_millis(120) {
                    room.relay(packet.id, packet.bytes, channels);
                }
            }
            Some(text) = channels.outgoing_chat.recv() => {
                room.chat(own_id, text, &mut channels.ui);
            }
            Some(packet) = channels.outgoing.recv() => {
                if !channels.local_state.borrow().muted {
                    if let Some(bytes) = packet.encode(own_id, started) {
                        room.relay(own_id, bytes, channels);
                    }
                }
            }
            Ok(()) = channels.local_state.changed() => {
                let state = *channels.local_state.borrow_and_update();
                if state.apply(&mut room.host) {
                    room.publish(&roster, channels);
                }
            }
            Ok(()) = channels.requested_game.changed() => {
                let requested = *channels.requested_game.borrow_and_update();
                let (port, status) = match requested {
                    Some(port) if port != 0 && port != advertised.port() => {
                        (Some(port), GameStatus::Sharing(port))
                    }
                    Some(_) => (None, GameStatus::Error("Укажите порт игры, отличный от порта голосовой комнаты".into())),
                    None => (None, GameStatus::Off),
                };
                game.send_replace(port);
                channels.ui.game_status(status);
            }
            Ok(()) = route_updates.changed(), if !initializing && lease_worker.is_some() => {
                let mapped = *route_updates.borrow_and_update();
                #[cfg(windows)]
                if let Some(Announcement::Relay(relay)) = &announcement {
                    let address = relay_address(advertised, mapped, &public_addresses, relay_required);
                    if let Ok(key) = relay.invitation(&invite, address) {
                        channels.ui.route_changed(key, DirectRoute::RelayAvailable);
                    }
                    continue;
                }
                let (key, route) = invitation(mapped);
                if discover && route == DirectRoute::LocalOnly {
                    starting.spawn(Announcement::start(loopback));
                }
                channels.ui.route_changed(key, route);
            }
            Some(result) = starting.join_next(), if !starting.is_empty() => {
                announcement = result.ok().and_then(Result::ok);
                let (key, route) = discovery_invitation(&invite, announcement.as_ref());
                channels.ui.route_changed(key, route);
            }
            next = async { announcement.as_mut().unwrap().next_route().await }, if announcement.is_some() => {
                if let Some(route) = next {
                    channels.notify(Event::Route(route)).await;
                } else if relay_required {
                    break Err("Соединение с релеем комнаты потеряно".into());
                } else {
                    #[cfg(windows)]
                    let was_relay = matches!(&announcement, Some(Announcement::Relay(_)));
                    announcement = None;
                    let (key, route) = invitation(*route_updates.borrow());
                    let route = if route == DirectRoute::LocalOnly { DirectRoute::DiscoveryOffline } else { route };
                    channels.ui.route_changed(key, route);
                    #[cfg(windows)]
                    if was_relay {
                        channels.notify(Event::RelayUnavailable).await;
                        if discover && route == DirectRoute::DiscoveryOffline {
                            starting.spawn(Announcement::start(loopback));
                        }
                    }
                }
            }
            _ = quality.tick() => {
                let rtt = room.guests.iter().map(|peer| peer.connection.rtt()).max();
                channels.ui.quality(rtt.unwrap_or_default());
            }
            _ = tokio::time::sleep(UI_RETRY), if channels.ui.pending() => channels.ui.flush(),
        }
    };

    if result.is_err() {
        endpoint.close(protocol::LEFT, b"");
        peers.abort_all();
    }
    closing.send_replace(true);
    game.send_replace(None);
    drop(peer_channels);
    let _ = tokio::time::timeout(GRACEFUL_CLOSE, async {
        while peers.join_next().await.is_some() {}
    })
    .await;
    if result.is_ok() {
        endpoint.close(protocol::ROOM_CLOSED, b"");
    }
    let _ = tokio::time::timeout(GRACEFUL_CLOSE, endpoint.wait_idle()).await;
    if let Some(worker) = lease_worker {
        let _ = worker.await;
    }
    result
}

enum Announcement {
    Discovery {
        _bridge: overlay::Bridge,
        key: [u8; 32],
        status: watch::Receiver<overlay::Status>,
    },
    #[cfg(windows)]
    Relay(relay::Announcement),
}

impl Announcement {
    async fn start(loopback: std::net::SocketAddr) -> Result<Self, String> {
        let (bridge, key) = overlay::host(loopback).await?;
        let status = bridge.status();
        Ok(Self::Discovery {
            _bridge: bridge,
            key,
            status,
        })
    }

    async fn next_route(&mut self) -> Option<DirectRoute> {
        match self {
            Self::Discovery { status, .. } => {
                status.changed().await.ok()?;
                let status = status.borrow_and_update();
                (!matches!(*status, overlay::Status::Stopped(_))).then(|| discovery_route(&status))
            }
            #[cfg(windows)]
            Self::Relay(relay) => {
                relay.wait_for_stop().await;
                None
            }
        }
    }
}

fn discovery_route(status: &overlay::Status) -> DirectRoute {
    match status {
        overlay::Status::Starting => DirectRoute::DiscoveryStarting,
        overlay::Status::Ready => DirectRoute::DiscoveryReady,
        overlay::Status::Unavailable | overlay::Status::Stopped(_) => {
            DirectRoute::DiscoveryUnavailable
        }
    }
}

fn discovery_invitation(
    invite: &Invite,
    announcement: Option<&Announcement>,
) -> (String, DirectRoute) {
    match announcement {
        Some(Announcement::Discovery { key, status, .. }) => (
            invite.encode_discovery(*key),
            discovery_route(&status.borrow()),
        ),
        _ => (invite.encode(), DirectRoute::DiscoveryOffline),
    }
}

#[cfg(windows)]
fn relay_address(
    advertised: std::net::SocketAddr,
    mapped: Option<std::net::SocketAddr>,
    public_addresses: &[std::net::SocketAddr],
    relay_required: bool,
) -> std::net::SocketAddr {
    if relay_required {
        return (transport::TCP_ONLY_ADDRESS, advertised.port()).into();
    }
    public_addresses
        .iter()
        .copied()
        .find(std::net::SocketAddr::is_ipv6)
        .or(mapped)
        .unwrap_or(advertised)
}

fn direct_invitation(
    invite: &Invite,
    mapped: Option<std::net::SocketAddr>,
    public_addresses: &[std::net::SocketAddr],
    manual: bool,
) -> (String, DirectRoute) {
    if manual {
        return (invite.encode(), DirectRoute::Manual);
    }
    let route = if mapped.is_some() {
        DirectRoute::RouterMapping
    } else if !public_addresses.is_empty() || transport::public_ip(invite.address.ip()) {
        DirectRoute::PublicAddress
    } else {
        DirectRoute::LocalOnly
    };
    let candidates: Vec<_> = mapped
        .into_iter()
        .chain(public_addresses.iter().copied())
        .collect();
    if candidates.is_empty() {
        (invite.encode(), route)
    } else {
        (invite.encode_candidates(&candidates), route)
    }
}

fn new_id(taken: impl Fn(u64) -> bool) -> Result<u64, String> {
    loop {
        let id = u64::from_be_bytes(random()?);
        if id != 0 && !taken(id) {
            return Ok(id);
        }
    }
}

struct Room {
    history: VecDeque<super::ChatLine>,
    host: Member,
    guests: Vec<Peer>,
}

struct Peer {
    history: bool,
    chat: Option<mpsc::Sender<super::ChatLine>>,
    member: Member,
    connection: Connection,
}

impl Room {
    fn publish(&self, roster: &watch::Sender<Vec<Member>>, channels: &mut Channels) {
        let members: Vec<_> = std::iter::once(self.host.clone())
            .chain(self.guests.iter().map(|peer| peer.member.clone()))
            .collect();
        roster.send_replace(members.clone());
        channels.ui.publish(members);
    }

    fn chat(&mut self, id: u64, text: String, ui: &mut super::UiEvents) {
        // Only the host assigns the sender identity. Echo back to the author as confirmation.
        let Some(author) = std::iter::once(&self.host)
            .chain(self.guests.iter().map(|p| &p.member))
            .find(|member| member.id == id)
        else {
            return;
        };
        let line = super::ChatLine {
            id,
            name: author.name.clone(),
            text,
        };
        // Older clients were promised live-only chat. Never replay their messages.
        if id == self.host.id || self.guests.iter().any(|p| p.member.id == id && p.history) {
            if self.history.len() == super::CHAT_HISTORY {
                self.history.pop_front();
            }
            self.history.push_back(line.clone());
        }
        for peer in &self.guests {
            if let Some(tx) = &peer.chat {
                // A slow reader must not stall voice or the rest of the room.
                let _ = tx.try_send(line.clone());
            }
        }
        ui.chat(line);
    }

    fn handle(&mut self, request: PeerControl, ui: &mut super::UiEvents) -> bool {
        match request {
            PeerControl::Admit {
                chat,
                history,
                name,
                state,
                connection,
                response,
            } => {
                if response.is_closed() {
                    return false;
                }
                if self.guests.len() >= MAX_MEMBERS - 1 {
                    let _ = response.send(Err(Reject::Full));
                    return false;
                }
                let id = new_id(|id| {
                    id == self.host.id || self.guests.iter().any(|peer| peer.member.id == id)
                });
                let Ok(id) = id else {
                    let _ = response.send(Err(Reject::Unavailable));
                    return false;
                };
                // Snapshot and subscribe in one host turn, before processing another post.
                let accepted = Admission {
                    id,
                    history: history.then(|| self.history.clone()),
                };
                if response.send(Ok(accepted)).is_err() {
                    return false;
                }
                self.guests.push(Peer {
                    history,
                    chat,
                    member: Member {
                        id,
                        name,
                        muted: state.muted,
                        deaf: state.deaf,
                    },
                    connection,
                });
                true
            }
            PeerControl::Chat { id, text } => {
                self.chat(id, text, ui);
                false
            }
            PeerControl::State { id, state } => self
                .guests
                .iter_mut()
                .find(|peer| peer.member.id == id)
                .is_some_and(|peer| state.apply(&mut peer.member)),
        }
    }

    fn remove(&mut self, stable_id: usize) -> bool {
        let Some(index) = self
            .guests
            .iter()
            .position(|peer| peer.connection.stable_id() == stable_id)
        else {
            return false;
        };
        self.guests.remove(index);
        true
    }

    fn relay(&self, origin: u64, bytes: Bytes, channels: &Channels) {
        if origin != self.host.id {
            let origin_allowed = self
                .guests
                .iter()
                .any(|peer| peer.member.id == origin && !peer.member.muted);
            if !origin_allowed {
                return;
            }
            if !channels.local_state.borrow().deaf {
                if let Some(voice) = protocol::decode_voice(&bytes) {
                    channels.ui.voice(voice);
                }
            }
        }
        for peer in &self.guests {
            if peer.member.id != origin && !peer.member.deaf {
                let _ = peer.connection.send_datagram(bytes.clone());
            }
        }
    }
}

struct Admission {
    id: u64,
    history: Option<VecDeque<super::ChatLine>>,
}

enum PeerControl {
    Admit {
        chat: Option<mpsc::Sender<super::ChatLine>>,
        name: String,
        state: State,
        connection: Connection,
        history: bool,
        response: oneshot::Sender<Result<Admission, Reject>>,
    },
    Chat {
        id: u64,
        text: String,
    },
    State {
        id: u64,
        state: State,
    },
}

struct Packet {
    id: u64,
    bytes: Bytes,
    received: Instant,
}

#[derive(Clone)]
struct PeerChannels {
    invite: Arc<Invite>,
    roster: watch::Receiver<Vec<Member>>,
    closing: watch::Receiver<bool>,
    control: mpsc::Sender<PeerControl>,
    voice: mpsc::Sender<Packet>,
    game: watch::Receiver<Option<u16>>,
}

async fn run_peer(
    incoming: Incoming,
    channels: PeerChannels,
    permit: OwnedSemaphorePermit,
) -> Option<usize> {
    let connection = tokio::time::timeout(HANDSHAKE_TIMEOUT, incoming)
        .await
        .ok()?
        .ok()?;
    let stable_id = connection.stable_id();
    let supports_chat = transport::supports_chat(&connection);
    let (tx, chat) = mpsc::channel(64);
    let admitted = tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        admit(&connection, &channels, supports_chat.then_some(tx)),
    )
    .await;
    drop(permit);
    if let Ok(Some((admission, send, recv))) = admitted {
        let id = admission.id;
        let PeerChannels {
            roster,
            closing,
            control,
            voice,
            game,
            ..
        } = channels;
        // Only admitted peers can allocate streams beyond the room control stream.
        transport::enable_game_streams(&connection, true);
        let code = tokio::select! {
            code = read_control(id, recv, control, supports_chat) => code,
            code = write_roster(admission, send, roster, closing, chat) => code,
            _ = receive_voice(id, &connection, voice) => protocol::LEFT,
            _ = async {
                game_proxy::serve_peer(connection.clone(), game).await;
                // Losing the optional game service does not end voice.
                std::future::pending::<()>().await;
            } => unreachable!(),
        };
        connection.close(code, b"");
    } else {
        connection.close(protocol::PROTOCOL_ERROR, b"");
    }
    Some(stable_id)
}

async fn admit(
    connection: &Connection,
    channels: &PeerChannels,
    chat: Option<mpsc::Sender<super::ChatLine>>,
) -> Option<(Admission, SendStream, RecvStream)> {
    let (mut send, mut recv) = connection.accept_bi().await.ok()?;
    let requested = protocol::read(&mut recv).await;
    let response = match requested {
        Ok(Control::Join {
            room,
            secret,
            name,
            state,
        }) => {
            let valid =
                room.ct_eq(&channels.invite.room) & secret.ct_eq(channels.invite.secret.as_ref());
            drop(secret);
            if !bool::from(valid) {
                Err(Reject::Access)
            } else if connection.max_datagram_size().is_none() {
                Err(Reject::Invalid)
            } else {
                let (response, accepted) = oneshot::channel();
                channels
                    .control
                    .send(PeerControl::Admit {
                        history: transport::supports_history(connection),
                        chat,
                        name,
                        state,
                        connection: connection.clone(),
                        response,
                    })
                    .await
                    .ok()?;
                accepted.await.ok()?
            }
        }
        Err(FrameError::Version) => Err(Reject::Version),
        Err(FrameError::Io) => return None,
        _ => Err(Reject::Invalid),
    };
    match response {
        Ok(admission) => Some((admission, send, recv)),
        Err(reason) => {
            send_final_control(&mut send, Control::Rejected(reason)).await;
            None
        }
    }
}

async fn read_control(
    id: u64,
    mut recv: RecvStream,
    control: mpsc::Sender<PeerControl>,
    supports_chat: bool,
) -> quinn::VarInt {
    let mut messages = Rate::new(8.0, 3.0);
    let mut updates = Rate::new(16.0, 10.0);
    loop {
        match protocol::read(&mut recv).await {
            Ok(Control::UserState(state)) if updates.allow() => {
                if control
                    .send(PeerControl::State { id, state })
                    .await
                    .is_err()
                {
                    return protocol::LEFT;
                }
            }
            Ok(Control::ChatSend(text)) if supports_chat && messages.allow() => {
                if control.send(PeerControl::Chat { id, text }).await.is_err() {
                    return protocol::LEFT;
                }
            }
            Ok(Control::Leave) | Err(FrameError::Io) => return protocol::LEFT,
            _ => return protocol::PROTOCOL_ERROR,
        }
    }
}

async fn write_roster(
    admission: Admission,
    mut send: SendStream,
    mut roster: watch::Receiver<Vec<Member>>,
    mut closing: watch::Receiver<bool>,
    mut chat: mpsc::Receiver<super::ChatLine>,
) -> quinn::VarInt {
    let Admission { id, history } = admission;
    if protocol::write(&mut send, &Control::Accepted(id))
        .await
        .is_err()
    {
        return protocol::LEFT;
    }
    // Admission and roster publication can run on different tasks.
    while !roster.borrow_and_update().iter().any(|m| m.id == id) {
        tokio::select! {
            _ = closing.changed() => return protocol::ROOM_CLOSED,
            result = roster.changed() => if result.is_err() { return protocol::LEFT; },
        }
    }
    let mut initial = true;
    let mut replay = history;
    loop {
        if *closing.borrow() {
            send_final_control(&mut send, Control::RoomClosed).await;
            return protocol::ROOM_CLOSED;
        }
        // Finish each complete frame before selecting again. Never cancel a partial write.
        let message = if initial {
            initial = false;
            Control::Members(roster.borrow_and_update().clone())
        } else {
            tokio::select! {
                biased;
                _ = closing.changed() => continue,
                Ok(()) = roster.changed() => Control::Members(roster.borrow_and_update().clone()),
                Some(line) = chat.recv(), if !chat.is_closed() => Control::ChatDelivery(line),
            }
        };
        if protocol::write(&mut send, &message).await.is_err() {
            return protocol::LEFT;
        }
        if let Some(lines) = replay.take() {
            if protocol::write(&mut send, &Control::ChatHistoryStart(lines.len() as u8))
                .await
                .is_err()
            {
                return protocol::LEFT;
            }
            for line in lines {
                if *closing.borrow() {
                    break;
                }
                if protocol::write(&mut send, &Control::ChatDelivery(line))
                    .await
                    .is_err()
                {
                    return protocol::LEFT;
                }
            }
        }
    }
}

async fn receive_voice(id: u64, connection: &Connection, voice: mpsc::Sender<Packet>) {
    let mut rate = Rate::new(16.0, 75.0);
    let mut sequences = SequenceWindow::default();
    while let Ok(bytes) = connection.read_datagram().await {
        if !rate.allow() {
            continue;
        }
        if let Some(packet) = protocol::decode_voice(&bytes) {
            if packet.id == id && sequences.accept(packet.seq) {
                let _ = voice.try_send(Packet {
                    id,
                    bytes,
                    received: Instant::now(),
                });
            }
        }
    }
}

#[cfg(test)]
mod route_tests {
    use super::*;

    #[test]
    fn automatic_invitations_keep_credentials_and_publish_only_public_alternatives() {
        // Addresses are serialized only. No sockets are opened by this test.
        let local = "192.168.1.7:47000".parse().unwrap();
        let mapped = "93.184.216.34:51000".parse().unwrap();
        let global = "[2606:4700:4700::1111]:47000".parse().unwrap();
        let invite = Invite::new(local, [7; 32]).unwrap();
        let (key, route) = direct_invitation(&invite, Some(mapped), &[global], false);
        assert_eq!(route, DirectRoute::RouterMapping);
        let parsed = Invite::parse(&key).unwrap();
        assert_eq!(parsed.candidates().collect::<Vec<_>>(), [mapped, global]);
        assert_eq!(parsed.room, invite.room);
        assert_eq!(parsed.fingerprint, invite.fingerprint);
        assert_eq!(*parsed.secret, *invite.secret);

        for (addresses, manual, expected, route) in [
            (&[global][..], false, global, DirectRoute::PublicAddress),
            (&[][..], false, local, DirectRoute::LocalOnly),
            (&[global][..], true, local, DirectRoute::Manual),
        ] {
            let (key, actual) = direct_invitation(&invite, None, addresses, manual);
            assert_eq!(actual, route);
            assert!(key.starts_with("PV1-"));
            assert_eq!(Invite::parse(&key).unwrap().address, expected);
        }
    }
}
