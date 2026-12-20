use std::collections::HashMap;
use std::fmt::Write as _;
use std::sync::{atomic::AtomicBool, Arc};
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nocensorspeak_route::{
    build_relay_candidates_from_invite, pv5::Pv5Invite, NetworkProfile, RouteCommand,
    RouteErrorCode, RouteEvent, RouteMachine, TransportChannelKind, TransportPolicy,
};
use serde_json::{json, Value};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio::time::{sleep_until, timeout, Instant};

use crate::network::overlay_v2::Bridge;

use super::{
    connect, next_route_update, protocol, transport, Endpoint, Event, Failure, GuestRouteUpdate,
    Invite, Joined, Route, SessionResources, SocketAddr, State, UiEvents, CERTIFICATE_ERROR,
    CONNECT_SECURE, GRACEFUL_CLOSE, HANDSHAKE_TIMEOUT, ROUTE_TIMEOUT, SECURE_ERROR,
    START_DISCOVERY,
};

const START_TIMEOUT: Duration = Duration::from_secs(12);
const COMMIT_REPORT_GRACE: Duration = Duration::from_millis(350);
const START_ERROR: &str = "Не удалось запустить сетевой модуль комнаты";
const IPC_ERROR: &str = "Сетевой модуль комнаты завершился с ошибкой";
const TCP_RELAY_MISSING: &str =
    "В ключе комнаты и сетевом профиле нет адреса TCP/TLS-ретранслятора";

pub(super) struct Invitation {
    pub(super) pv5: Pv5Invite,
    pub(super) profile: NetworkProfile,
}

pub(super) struct Session {
    endpoint: Endpoint,
    control: mpsc::Sender<Control>,
    task: JoinHandle<()>,
}

impl Session {
    pub(super) async fn finish(mut self) {
        self.endpoint.close(protocol::LEFT, b"");
        let _ = timeout(GRACEFUL_CLOSE, self.endpoint.wait_idle()).await;
        let _ = self.control.try_send(Control::Stop);
        let _ = timeout(GRACEFUL_CLOSE, &mut self.task).await;
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Control {
    Joined,
    Stop,
}

pub(super) async fn connect_invite(
    routes: &[Route],
    name: &str,
    invite: &Invite,
    state: State,
    ui: &mut UiEvents,
    relay: &Invitation,
) -> Result<(Joined, SessionResources), Failure> {
    let ui_sender = ui.sender.clone();
    let mut progress = |stage| {
        let _ = ui_sender.try_send(Event::Connecting(stage));
    };
    if let Some(route) = routes.first() {
        match connect(route, name, invite, state, ROUTE_TIMEOUT, &mut progress).await {
            Ok(joined) => {
                ui.guest_route(GuestRouteUpdate {
                    status: nocensorspeak_route::RouteStatus::ConnectedDirect,
                    channel: Some(TransportChannelKind::Direct),
                });
                return Ok((joined, SessionResources::default()));
            }
            Err(Failure::RoomClosed) => return Err(Failure::RoomClosed),
            Err(Failure::Terminal(message)) if message != CERTIFICATE_ERROR => {
                return Err(Failure::Terminal(message));
            }
            Err(_) => {}
        }
    }

    let candidates = build_relay_candidates_from_invite(&relay.pv5, &relay.profile, &[], false);
    if relay.profile.transport_policy != TransportPolicy::Auto
        && candidates
            .iter()
            .all(|candidate| candidate.tcp_endpoint.is_none())
    {
        return Err(Failure::Discovery(TCP_RELAY_MISSING.to_owned()));
    }

    let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
    let mut endpoint = Endpoint::client(loopback).map_err(|_| Failure::Transient)?;
    let authentication_failed = Arc::new(AtomicBool::new(false));
    endpoint.set_default_client_config(
        transport::relay_client_config(invite.fingerprint, authentication_failed.clone())
            .map_err(Failure::Discovery)?,
    );
    progress(START_DISCOVERY);
    let local = endpoint.local_addr().map_err(|_| Failure::Transient)?;
    let bridge = Bridge::guest(local, relay.pv5.host_dht_public_key)
        .await
        .map_err(Failure::Discovery)?;
    let (bridge, address) = timeout(START_TIMEOUT, open_bridge(bridge, relay))
        .await
        .map_err(|_| Failure::Discovery(START_ERROR.to_owned()))?
        .map_err(Failure::Discovery)?;

    let machine = RouteMachine::new(relay.profile.clone(), candidates);
    let (updates_tx, updates_rx) = watch::channel(None);
    let (control, controls) = mpsc::channel(2);
    let task = tokio::spawn(async move {
        if let Err(error) = drive(bridge, machine, controls, &updates_tx).await {
            updates_tx.send_replace(Some(Err(error)));
        }
    });
    let route = Route {
        address,
        endpoint: endpoint.clone(),
        authentication_failed,
        progress: CONNECT_SECURE,
    };
    let session = Session {
        endpoint,
        control,
        task,
    };
    let mut updates = Some(updates_rx);
    let result = async {
        loop {
            if observe_route(&mut updates, ui).await?.is_transport_ready() {
                break;
            }
        }
        let connection = connect(
            &route,
            name,
            invite,
            state,
            HANDSHAKE_TIMEOUT,
            &mut progress,
        );
        tokio::pin!(connection);
        loop {
            tokio::select! {
                result = &mut connection => break result,
                report = observe_route(&mut updates, ui) => {
                    report?;
                }
            }
        }
    }
    .await;

    let joined = match result {
        Ok(joined) => joined,
        Err(error) => {
            session.finish().await;
            return Err(match error {
                Failure::HandshakeTimedOut | Failure::Transient => {
                    Failure::Discovery(SECURE_ERROR.to_owned())
                }
                error => error,
            });
        }
    };
    let _ = session.control.try_send(Control::Joined);
    Ok((
        joined,
        SessionResources {
            relay: Some(session),
            updates,
            ..SessionResources::default()
        },
    ))
}

async fn observe_route(
    updates: &mut Option<super::GuestRouteUpdates>,
    ui: &mut UiEvents,
) -> Result<nocensorspeak_route::RouteStatus, Failure> {
    let update = next_route_update(updates)
        .await
        .map_err(Failure::Discovery)?;
    ui.guest_route(update);
    if let Some(message) = update.error() {
        return Err(Failure::Discovery(message.to_owned()));
    }
    Ok(update.status)
}

async fn open_bridge(
    mut bridge: Bridge,
    relay: &Invitation,
) -> Result<(Bridge, SocketAddr), String> {
    let invite = &relay.pv5;
    let invite_relays: Vec<Value> = invite
        .relays
        .iter()
        .map(|relay| {
            json!({
                "publicKey": relay.public_key.as_ref().map(hex),
                "tcpEndpoint": relay.tcp_endpoint,
                "tlsPinSha256": relay.tls_pin_sha256.as_ref().map(hex),
                "isHostRole": relay.is_host_role,
            })
        })
        .collect();
    bridge
        .send(&json!({
            "cmd": "init",
            "profile": relay.profile,
            "roomIdHex": hex(&invite.room_id),
            "certFingerprintHex": hex(&invite.cert_fingerprint),
            "inviteRelays": invite_relays,
            "inviteGuestTicket": invite.guest_ticket.as_deref().map(|ticket| URL_SAFE_NO_PAD.encode(ticket)),
            "inviteGuestTicketRelayIndex": invite.guest_ticket_relay_index,
        }))
        .await?;
    let mut port = None;
    loop {
        let line = bridge.next_line().await?;
        if let Some(value) = line.strip_prefix("PORT ") {
            port = value.parse::<u16>().ok().filter(|value| *value > 0);
            if port.is_none() {
                return Err(START_ERROR.to_owned());
            }
        } else if line == "READY" {
            let port = port.ok_or(START_ERROR)?;
            return Ok((bridge, SocketAddr::from(([127, 0, 0, 1], port))));
        } else if line.starts_with("ERROR ") || line.starts_with("V2 EVENT INIT_ERROR ") {
            return Err(START_ERROR.to_owned());
        }
    }
}

fn hex<const N: usize>(bytes: &[u8; N]) -> String {
    let mut output = String::with_capacity(2 * N);
    for byte in bytes {
        write!(&mut output, "{byte:02x}").expect("writing to String cannot fail");
    }
    output
}

#[derive(Clone, Copy)]
enum AttemptKind {
    Direct,
    Relay {
        candidate_index: usize,
        channel: TransportChannelKind,
    },
    Upgrade,
    Commit,
}

impl AttemptKind {
    fn ready(self, now_ms: u64, attempt_id: u32) -> Option<RouteEvent> {
        match self {
            Self::Direct | Self::Upgrade => {
                Some(RouteEvent::DirectSucceeded { now_ms, attempt_id })
            }
            Self::Relay {
                candidate_index,
                channel,
            } => Some(RouteEvent::RelaySucceeded {
                now_ms,
                attempt_id,
                candidate_index,
                channel,
            }),
            Self::Commit => None,
        }
    }

    fn fail(self, now_ms: u64, attempt_id: u32, error: RouteErrorCode) -> RouteEvent {
        match self {
            Self::Direct => RouteEvent::DirectFailed { now_ms, attempt_id },
            Self::Relay { .. } => RouteEvent::RelayFailed {
                now_ms,
                attempt_id,
                error,
            },
            Self::Upgrade => RouteEvent::UpgradeFailed { now_ms, attempt_id },
            Self::Commit => RouteEvent::CommitFailed { now_ms, attempt_id },
        }
    }
}

struct Attempt {
    kind: AttemptKind,
    deadline: Instant,
}

#[derive(Clone, Copy)]
enum Timer {
    RelayStart,
    Upgrade,
    Attempt(u32),
}

type RouteReports = watch::Sender<Option<Result<GuestRouteUpdate, String>>>;

struct Driver {
    machine: RouteMachine,
    started: Instant,
    attempts: HashMap<u32, Attempt>,
    relay_start: Option<Instant>,
    upgrade: Option<Instant>,
}

async fn drive(
    mut bridge: Bridge,
    machine: RouteMachine,
    mut controls: mpsc::Receiver<Control>,
    reports: &RouteReports,
) -> Result<(), String> {
    let mut driver = Driver {
        machine,
        started: Instant::now(),
        attempts: HashMap::new(),
        relay_start: None,
        upgrade: None,
    };
    let mut event = RouteEvent::Start { now_ms: 0 };
    loop {
        if driver.apply(event, &mut bridge, reports).await? {
            break;
        }
        event = loop {
            let deadline = driver.next_deadline();
            tokio::select! {
                biased;
                control = controls.recv() => match control {
                    Some(Control::Joined) => break RouteEvent::RoomJoined,
                    _ => break RouteEvent::LeaveRoom,
                },
                line = bridge.next_line() => {
                    if let Some(event) = driver.read_event(&line?)? {
                        break event;
                    }
                }
                timer = wait_for_timer(deadline) => break driver.expire(timer, &mut bridge).await?,
            }
        };
    }
    if bridge.send(&json!({ "cmd": "shutdown" })).await.is_ok() {
        let _ = timeout(GRACEFUL_CLOSE, async {
            while bridge.next_line().await.is_ok() {}
        })
        .await;
    }
    Ok(())
}

async fn wait_for_timer(deadline: Option<(Instant, Timer)>) -> Timer {
    match deadline {
        Some((at, timer)) => {
            sleep_until(at).await;
            timer
        }
        None => std::future::pending().await,
    }
}

impl Driver {
    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn next_deadline(&self) -> Option<(Instant, Timer)> {
        self.relay_start
            .map(|at| (at, Timer::RelayStart))
            .into_iter()
            .chain(self.upgrade.map(|at| (at, Timer::Upgrade)))
            .chain(
                self.attempts
                    .iter()
                    .map(|(&id, attempt)| (attempt.deadline, Timer::Attempt(id))),
            )
            .min_by_key(|(at, _)| *at)
    }

    async fn expire(&mut self, timer: Timer, bridge: &mut Bridge) -> Result<RouteEvent, String> {
        let now_ms = self.now_ms();
        let event = match timer {
            Timer::RelayStart => {
                self.relay_start = None;
                RouteEvent::RelayDelayElapsed { now_ms }
            }
            Timer::Upgrade => {
                self.upgrade = None;
                RouteEvent::UpgradeTimerElapsed { now_ms }
            }
            Timer::Attempt(attempt_id) => {
                let attempt = self
                    .attempts
                    .remove(&attempt_id)
                    .expect("scheduled live attempt");
                // Node has the commit deadline. Without its result, neither local
                // state nor the remote peer's active route can be inferred safely.
                if matches!(attempt.kind, AttemptKind::Commit) {
                    return Err(IPC_ERROR.to_owned());
                }
                bridge
                    .send(&json!({ "cmd": "cancel_attempt", "attemptId": attempt_id }))
                    .await?;
                attempt
                    .kind
                    .fail(now_ms, attempt_id, RouteErrorCode::ErrNoRoute)
            }
        };
        Ok(event)
    }

    async fn apply(
        &mut self,
        event: RouteEvent,
        bridge: &mut Bridge,
        reports: &RouteReports,
    ) -> Result<bool, String> {
        let mut finished = event == RouteEvent::LeaveRoom;
        for command in self.machine.handle(event) {
            let message = match command {
                RouteCommand::StartDirect {
                    attempt_id,
                    timeout_ms,
                } => {
                    self.track(attempt_id, AttemptKind::Direct, timeout_ms);
                    json!({ "cmd": "start_direct", "attemptId": attempt_id, "timeoutMs": timeout_ms })
                }
                RouteCommand::ProbeDirectUpgrade {
                    attempt_id,
                    timeout_ms,
                } => {
                    self.track(attempt_id, AttemptKind::Upgrade, timeout_ms);
                    json!({ "cmd": "probe_upgrade", "attemptId": attempt_id, "timeoutMs": timeout_ms })
                }
                RouteCommand::ProbeAndStartRelay {
                    attempt_id,
                    candidate_index,
                    channel,
                    probe_timeout_ms,
                    relay_timeout_ms,
                    phase_timeout_ms,
                } => {
                    let (transport, timeout_ms) = match channel {
                        TransportChannelKind::UdpBlindRelay => (
                            "udp_blind_relay",
                            phase_timeout_ms.min(probe_timeout_ms.saturating_add(relay_timeout_ms)),
                        ),
                        TransportChannelKind::TcpTls443 => {
                            ("tcp_443", phase_timeout_ms.min(relay_timeout_ms))
                        }
                        TransportChannelKind::Direct => return Err(IPC_ERROR.to_owned()),
                    };
                    self.track(
                        attempt_id,
                        AttemptKind::Relay {
                            candidate_index,
                            channel,
                        },
                        timeout_ms,
                    );
                    json!({
                        "cmd": "start_relay",
                        "attemptId": attempt_id,
                        "candidateIndex": candidate_index,
                        "transport": transport,
                        "probeTimeoutMs": probe_timeout_ms,
                        "relayTimeoutMs": relay_timeout_ms,
                        "phaseTimeoutMs": phase_timeout_ms,
                    })
                }
                RouteCommand::CommitRoute {
                    attempt_id,
                    timeout_ms,
                    ..
                } => {
                    self.track(attempt_id, AttemptKind::Commit, timeout_ms);
                    json!({ "cmd": "commit_attempt", "attemptId": attempt_id, "timeoutMs": timeout_ms })
                }
                RouteCommand::CancelAttempt { attempt_id } => {
                    self.attempts.remove(&attempt_id);
                    json!({ "cmd": "cancel_attempt", "attemptId": attempt_id })
                }
                RouteCommand::ScheduleTimer { timer_id, delay_ms } => {
                    let at = Some(Instant::now() + Duration::from_millis(delay_ms));
                    match timer_id {
                        "relay_start_delay" => self.relay_start = at,
                        "upgrade_interval" => self.upgrade = at,
                        _ => return Err(IPC_ERROR.to_owned()),
                    }
                    continue;
                }
                RouteCommand::EmitStatus(status) => {
                    let update = GuestRouteUpdate {
                        status,
                        channel: self.machine.active_channel(),
                    };
                    reports.send_replace(Some(Ok(update)));
                    finished |= update.error().is_some();
                    continue;
                }
            };
            bridge.send(&message).await?;
        }
        Ok(finished)
    }

    fn track(&mut self, id: u32, kind: AttemptKind, timeout_ms: u64) {
        let mut duration = Duration::from_millis(timeout_ms);
        if matches!(kind, AttemptKind::Commit) {
            duration += COMMIT_REPORT_GRACE;
        }
        self.attempts.insert(
            id,
            Attempt {
                kind,
                deadline: Instant::now() + duration,
            },
        );
    }

    fn read_event(&mut self, line: &str) -> Result<Option<RouteEvent>, String> {
        let Some(body) = line.strip_prefix("V2 EVENT ") else {
            return if line.starts_with("ERROR ") {
                Err(IPC_ERROR.to_owned())
            } else {
                Ok(None)
            };
        };
        let mut fields = body.split_ascii_whitespace();
        let kind = fields.next().ok_or(IPC_ERROR)?;
        if !matches!(
            kind,
            "TRANSPORT_READY" | "ATTEMPT_FAIL" | "COMMIT_OK" | "UPGRADE_OK" | "TRANSPORT_LOST"
        ) {
            return Ok(None);
        }
        let id = fields
            .next()
            .and_then(|field| field.strip_prefix("id="))
            .ok_or(IPC_ERROR)?;
        let now_ms = self.now_ms();
        if kind == "TRANSPORT_LOST" {
            let attempt_id = if id == "active" {
                None
            } else {
                Some(id.parse().map_err(|_| IPC_ERROR)?)
            };
            return Ok(Some(RouteEvent::ActiveTransportLost { now_ms, attempt_id }));
        }
        let attempt_id = id.parse().map_err(|_| IPC_ERROR)?;
        let Some(attempt) = self.attempts.get(&attempt_id) else {
            return Ok(None);
        };
        let event = match kind {
            "TRANSPORT_READY" => attempt.kind.ready(now_ms, attempt_id),
            "COMMIT_OK" | "UPGRADE_OK" if matches!(attempt.kind, AttemptKind::Commit) => {
                Some(RouteEvent::CommitConfirmed { now_ms, attempt_id })
            }
            "ATTEMPT_FAIL" => {
                let error = match fields.find_map(|field| field.strip_prefix("code=")) {
                    Some("ERR_RELAY_AUTH") => RouteErrorCode::ErrRelayAuth,
                    Some("ERR_RELAY_LIMIT") => RouteErrorCode::ErrRelayLimit,
                    _ => RouteErrorCode::ErrNoRoute,
                };
                Some(attempt.kind.fail(now_ms, attempt_id, error))
            }
            _ => None,
        };
        if event.is_some() {
            self.attempts.remove(&attempt_id);
        }
        Ok(event)
    }
}
