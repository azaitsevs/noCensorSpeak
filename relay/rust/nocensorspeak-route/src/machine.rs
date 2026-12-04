use crate::config::{NetworkProfile, TransportPolicy};
use crate::planner::{RelayCandidate, RelayCandidateKind};
use crate::status::{RouteErrorCode, RouteStatus, TransportChannelKind};
use std::collections::HashSet;

/// Commands emitted by the single-owner Rust timer/state machine to drive the Node IPC v2 bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteCommand {
    StartDirect {
        attempt_id: u32,
        timeout_ms: u64,
    },
    ScheduleTimer {
        timer_id: &'static str,
        delay_ms: u64,
    },
    ProbeAndStartRelay {
        attempt_id: u32,
        candidate_index: usize,
        channel: TransportChannelKind,
        probe_timeout_ms: u64,
        relay_timeout_ms: u64,
        /// Shared allowance for probing and connecting over this transport phase.
        phase_timeout_ms: u64,
    },
    /// Explicit single-owner commit command: bridge MUST NOT switch active transport or send
    /// SWITCH_COMMIT until it receives CommitRoute for this exact attempt_id.
    CommitRoute {
        attempt_id: u32,
        channel: TransportChannelKind,
        timeout_ms: u64,
    },
    CancelAttempt {
        attempt_id: u32,
    },
    ProbeDirectUpgrade {
        attempt_id: u32,
        timeout_ms: u64,
    },
    EmitStatus(RouteStatus),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteEvent {
    Start { now_ms: u64 },
    RelayDelayElapsed { now_ms: u64 },
    DirectSucceeded { now_ms: u64, attempt_id: u32 },
    DirectFailed { now_ms: u64, attempt_id: u32 },
    RelaySucceeded {
        now_ms: u64,
        attempt_id: u32,
        candidate_index: usize,
        channel: TransportChannelKind,
    },
    RelayFailed {
        now_ms: u64,
        attempt_id: u32,
        error: RouteErrorCode,
    },
    /// Emitted by bridge after CommitRoute (BIND -> BIND_ACK -> SWITCH_COMMIT) succeeds.
    CommitConfirmed { now_ms: u64, attempt_id: u32 },
    /// Emitted by bridge if CommitRoute fails.
    CommitFailed { now_ms: u64, attempt_id: u32 },
    UpgradeTimerElapsed { now_ms: u64 },
    /// Backward-compatible alias for CommitConfirmed during upgrade.
    UpgradeCommitted { now_ms: u64, attempt_id: u32 },
    UpgradeFailed { now_ms: u64, attempt_id: u32 },
    RoomJoined,
    /// Emitted by IPC v2 bridge when the currently active transport stream closes unexpectedly.
    ActiveTransportLost {
        now_ms: u64,
        attempt_id: Option<u32>,
    },
    /// User leaves room mid-connect or during session: cancels ALL pending and active attempts.
    LeaveRoom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PendingCommit {
    attempt_id: u32,
    channel: TransportChannelKind,
    target_status: RouteStatus,
    previous_status: Option<RouteStatus>,
}

pub struct RouteMachine {
    profile: NetworkProfile,
    candidates: Vec<RelayCandidate>,
    started_at_ms: u64,
    deadline_ms: u64,
    next_attempt_id: u32,
    direct_attempt_id: Option<u32>,
    relay_attempt_id: Option<u32>,
    upgrade_attempt_id: Option<u32>,
    live_attempts: HashSet<u32>,
    direct_done: bool,
    relay_done: bool,
    relay_started: bool,
    current_candidate_idx: usize,
    current_candidate_retries: u8,
    tcp_phase: bool,
    active_attempt_id: Option<u32>,
    active_channel: Option<TransportChannelKind>,
    active_status: Option<RouteStatus>,
    committing: Option<PendingCommit>,
    /// Serializes a Direct candidate that becomes ready while a Relay commit is still in flight!
    queued_direct_upgrade: Option<u32>,
    last_relay_error: RouteErrorCode,
    room_joined: bool,
    closed: bool,
}

impl RouteMachine {
    pub fn new(profile: NetworkProfile, candidates: Vec<RelayCandidate>) -> Self {
        Self {
            profile,
            candidates,
            started_at_ms: 0,
            deadline_ms: 0,
            next_attempt_id: 1,
            direct_attempt_id: None,
            relay_attempt_id: None,
            upgrade_attempt_id: None,
            live_attempts: HashSet::new(),
            direct_done: false,
            relay_done: false,
            relay_started: false,
            current_candidate_idx: 0,
            current_candidate_retries: 0,
            tcp_phase: false,
            active_attempt_id: None,
            active_channel: None,
            active_status: None,
            committing: None,
            queued_direct_upgrade: None,
            last_relay_error: RouteErrorCode::ErrNoRoute,
            room_joined: false,
            closed: false,
        }
    }

    pub fn status(&self) -> Option<RouteStatus> {
        self.active_status
    }

    pub fn active_channel(&self) -> Option<TransportChannelKind> {
        self.active_channel
    }

    pub fn active_attempt_id(&self) -> Option<u32> {
        self.active_attempt_id
    }

    pub fn is_room_joined(&self) -> bool {
        self.room_joined
    }

    fn alloc_attempt(&mut self) -> u32 {
        let id = self.next_attempt_id;
        self.next_attempt_id += 1;
        self.live_attempts.insert(id);
        id
    }

    fn remaining_budget(&self, now_ms: u64) -> u64 {
        self.deadline_ms.saturating_sub(now_ms)
    }

    fn has_tcp_candidates(&self) -> bool {
        self.candidates.iter().any(|c| c.tcp_endpoint.is_some())
    }

    /// Reserves a fair share of `total_connect_budget_ms` for TCP/TLS 443 fallback when
    /// both UDP and TCP relay candidates exist, so slow/failing UDP attempts never starve TCP.
    fn tcp_reserve_ms(&self) -> u64 {
        if !self.has_tcp_candidates() {
            return 0;
        }
        let quarter = self.profile.total_connect_budget_ms / 4;
        quarter.clamp(4_000, 8_000).min(self.profile.relay_timeout_ms)
    }

    fn relay_phase_budget(&self, now_ms: u64) -> u64 {
        let reserve = if self.tcp_phase {
            0
        } else {
            self.tcp_reserve_ms()
        };
        self.remaining_budget(now_ms).saturating_sub(reserve)
    }

    fn cancel_attempt_if_live(&mut self, aid: u32, cmds: &mut Vec<RouteCommand>) {
        if self.live_attempts.remove(&aid) {
            cmds.push(RouteCommand::CancelAttempt { attempt_id: aid });
        }
    }

    pub fn handle(&mut self, event: RouteEvent) -> Vec<RouteCommand> {
        let mut cmds = Vec::new();

        if self.closed {
            return cmds;
        }

        match event {
            RouteEvent::LeaveRoom => {
                self.closed = true;
                self.committing = None;
                self.queued_direct_upgrade = None;
                let mut ids: Vec<u32> = self.live_attempts.drain().collect();
                ids.sort_unstable();
                for aid in ids {
                    cmds.push(RouteCommand::CancelAttempt { attempt_id: aid });
                }
                if let Some(active) = self.active_attempt_id.take() {
                    if !cmds.iter().any(|c| matches!(c, RouteCommand::CancelAttempt { attempt_id } if *attempt_id == active)) {
                        cmds.push(RouteCommand::CancelAttempt { attempt_id: active });
                    }
                }
                self.direct_attempt_id = None;
                self.relay_attempt_id = None;
                self.upgrade_attempt_id = None;
                return cmds;
            }

            RouteEvent::Start { now_ms } => {
                self.started_at_ms = now_ms;
                self.deadline_ms = now_ms + self.profile.total_connect_budget_ms;
                // HyperDHT relayThrough can fall back or migrate to direct UDP.
                self.tcp_phase = self.profile.transport_policy != TransportPolicy::Auto;

                match self.profile.transport_policy {
                    TransportPolicy::Auto => {
                        let aid = self.alloc_attempt();
                        self.direct_attempt_id = Some(aid);
                        self.active_status = Some(RouteStatus::DirectConnecting);
                        cmds.push(RouteCommand::EmitStatus(RouteStatus::DirectConnecting));
                        cmds.push(RouteCommand::StartDirect {
                            attempt_id: aid,
                            timeout_ms: self
                                .profile
                                .direct_timeout_ms
                                .min(self.remaining_budget(now_ms)),
                        });
                        cmds.push(RouteCommand::ScheduleTimer {
                            timer_id: "relay_start_delay",
                            delay_ms: self.profile.relay_start_delay_ms,
                        });
                    }
                    TransportPolicy::ForceRelay | TransportPolicy::TcpOnly => {
                        self.direct_done = true;
                        self.relay_started = true;
                        self.advance_relay(now_ms, &mut cmds);
                    }
                }
            }

            RouteEvent::RelayDelayElapsed { now_ms } => {
                if self.active_channel == Some(TransportChannelKind::Direct)
                    || self.committing.is_some_and(|c| c.channel == TransportChannelKind::Direct)
                    || self.relay_started
                {
                    return cmds;
                }
                self.relay_started = true;
                self.advance_relay(now_ms, &mut cmds);
            }

            RouteEvent::DirectSucceeded { now_ms, attempt_id } => {
                // Verify event belongs to a currently live direct or upgrade attempt!
                let is_direct = self.direct_attempt_id == Some(attempt_id);
                let is_upgrade = self.upgrade_attempt_id == Some(attempt_id);
                if !is_direct && !is_upgrade {
                    cmds.push(RouteCommand::CancelAttempt { attempt_id });
                    return cmds;
                }
                if is_direct {
                    self.direct_done = true;
                    self.direct_attempt_id = None;
                }
                if is_upgrade {
                    self.upgrade_attempt_id = None;
                }

                // If another commit is already in flight for direct, discard duplicate
                if self.active_channel == Some(TransportChannelKind::Direct)
                    || self.committing.is_some_and(|c| c.channel == TransportChannelKind::Direct)
                {
                    self.cancel_attempt_if_live(attempt_id, &mut cmds);
                    return cmds;
                }

                // Cancel any pending relay attempt immediately because Direct is ready!
                if let Some(rid) = self.relay_attempt_id.take() {
                    self.cancel_attempt_if_live(rid, &mut cmds);
                }

                // CRITICAL COMMIT-RACE GUARD:
                // If a Relay commit is ALREADY in flight (`self.committing` is Some), NEVER overwrite
                // `self.committing`! Queue this Direct attempt until the Relay commit settles so both
                // peers stay strictly synchronized even if the subsequent Direct upgrade commit fails.
                if self.committing.is_some() {
                    if let Some(old_queued) = self.queued_direct_upgrade.replace(attempt_id) {
                        self.cancel_attempt_if_live(old_queued, &mut cmds);
                    }
                    return cmds;
                }

                let previous_status = self.active_channel.and(self.active_status);
                if previous_status.is_some() {
                    self.active_status = Some(RouteStatus::Upgrading);
                    cmds.push(RouteCommand::EmitStatus(RouteStatus::Upgrading));
                }

                let commit_timeout_ms = if previous_status.is_some() {
                    self.profile.relay_timeout_ms.min(8_000)
                } else {
                    self.remaining_budget(now_ms).min(8_000)
                };

                self.committing = Some(PendingCommit {
                    attempt_id,
                    channel: TransportChannelKind::Direct,
                    target_status: RouteStatus::ConnectedDirect,
                    previous_status,
                });
                cmds.push(RouteCommand::CommitRoute {
                    attempt_id,
                    channel: TransportChannelKind::Direct,
                    timeout_ms: commit_timeout_ms,
                });
            }

            RouteEvent::DirectFailed { attempt_id, .. } => {
                if self.direct_attempt_id != Some(attempt_id) {
                    return cmds; // Ignore stale attempt event
                }
                self.live_attempts.remove(&attempt_id);
                self.direct_attempt_id = None;
                self.direct_done = true;
                self.maybe_fail_all(&mut cmds);
            }

            RouteEvent::RelaySucceeded {
                now_ms,
                attempt_id,
                candidate_index,
                channel,
            } => {
                // Verify attempt_id matches the currently active relay attempt
                if self.relay_attempt_id != Some(attempt_id) {
                    cmds.push(RouteCommand::CancelAttempt { attempt_id });
                    return cmds;
                }
                self.relay_attempt_id = None;

                // If direct already won or is currently committing, discard this losing relay immediately!
                if self.active_channel.is_some() || self.committing.is_some() {
                    self.cancel_attempt_if_live(attempt_id, &mut cmds);
                    return cmds;
                }

                // Do NOT set `self.relay_done = true` here: if this commit fails (or if a
                // queued Direct commit also fails), remaining relay candidates MUST still be tried!
                let kind = self
                    .candidates
                    .get(candidate_index)
                    .map(|c| c.kind)
                    .unwrap_or(RelayCandidateKind::External);
                let target_status = match kind {
                    RelayCandidateKind::Peer => RouteStatus::ConnectedRelayPeer,
                    RelayCandidateKind::External => RouteStatus::ConnectedRelayExternal,
                };

                self.committing = Some(PendingCommit {
                    attempt_id,
                    channel,
                    target_status,
                    previous_status: None,
                });
                cmds.push(RouteCommand::CommitRoute {
                    attempt_id,
                    channel,
                    timeout_ms: self.relay_phase_budget(now_ms).min(8_000),
                });
            }

            RouteEvent::RelayFailed {
                now_ms,
                attempt_id,
                error,
            } => {
                if self.relay_attempt_id != Some(attempt_id) {
                    return cmds; // Ignore stale attempt event
                }
                self.live_attempts.remove(&attempt_id);
                self.relay_attempt_id = None;

                if error != RouteErrorCode::ErrNoRoute {
                    self.last_relay_error = error;
                }
                if self.active_channel.is_some() || self.committing.is_some() {
                    return cmds;
                }
                if error != RouteErrorCode::ErrRelayAuth
                    && self.current_candidate_retries < self.profile.retry_count
                {
                    self.current_candidate_retries += 1;
                } else {
                    self.current_candidate_idx += 1;
                    self.current_candidate_retries = 0;
                }
                self.advance_relay(now_ms, &mut cmds);
            }

            RouteEvent::CommitConfirmed { attempt_id, .. }
            | RouteEvent::UpgradeCommitted { attempt_id, .. } => {
                let Some(pending) = self.committing else {
                    return cmds; // Ignore stale commit confirmation
                };
                if pending.attempt_id != attempt_id {
                    return cmds; // Ignore mismatched attempt_id
                }
                self.committing = None;
                self.live_attempts.remove(&attempt_id);

                if let Some(prev) = self.active_attempt_id {
                    if prev != attempt_id {
                        cmds.push(RouteCommand::CancelAttempt { attempt_id: prev });
                    }
                }
                self.active_attempt_id = Some(attempt_id);
                self.active_channel = Some(pending.channel);
                self.active_status = Some(pending.target_status);
                cmds.push(RouteCommand::EmitStatus(pending.target_status));

                // If a Direct candidate became ready while this Relay commit was in flight,
                // start the serialized live upgrade NOW (strictly after Relay is active!).
                if let Some(queued_direct_id) = self.queued_direct_upgrade.take() {
                    if pending.channel != TransportChannelKind::Direct
                        && self.profile.transport_policy == TransportPolicy::Auto
                    {
                        self.active_status = Some(RouteStatus::Upgrading);
                        cmds.push(RouteCommand::EmitStatus(RouteStatus::Upgrading));
                        self.committing = Some(PendingCommit {
                            attempt_id: queued_direct_id,
                            channel: TransportChannelKind::Direct,
                            target_status: RouteStatus::ConnectedDirect,
                            previous_status: Some(pending.target_status),
                        });
                        cmds.push(RouteCommand::CommitRoute {
                            attempt_id: queued_direct_id,
                            channel: TransportChannelKind::Direct,
                            timeout_ms: self.profile.relay_timeout_ms.min(8_000),
                        });
                        return cmds;
                    } else {
                        self.cancel_attempt_if_live(queued_direct_id, &mut cmds);
                    }
                }

                if pending.channel != TransportChannelKind::Direct
                    && self.profile.transport_policy == TransportPolicy::Auto
                {
                    cmds.push(RouteCommand::ScheduleTimer {
                        timer_id: "upgrade_interval",
                        delay_ms: self.profile.upgrade_interval_ms,
                    });
                }
            }

            RouteEvent::CommitFailed { now_ms, attempt_id } => {
                let Some(pending) = self.committing else {
                    return cmds;
                };
                if pending.attempt_id != attempt_id {
                    return cmds;
                }
                self.committing = None;
                self.cancel_attempt_if_live(attempt_id, &mut cmds);

                if let Some(previous_status) = pending.previous_status {
                    self.active_status = Some(previous_status);
                    cmds.push(RouteCommand::EmitStatus(previous_status));
                    if self.profile.transport_policy == TransportPolicy::Auto {
                        cmds.push(RouteCommand::ScheduleTimer {
                            timer_id: "upgrade_interval",
                            delay_ms: self.profile.upgrade_interval_ms,
                        });
                    }
                } else if let Some(queued_direct_id) = self.queued_direct_upgrade.take() {
                    // Initial Relay commit failed, but Direct is already ready -> advance relay
                    // cursor past the failed relay candidate while preserving remaining candidates
                    // in case Direct commit ALSO fails!
                    if pending.channel != TransportChannelKind::Direct {
                        self.relay_done = false;
                        self.current_candidate_idx += 1;
                        self.current_candidate_retries = 0;
                    }
                    self.committing = Some(PendingCommit {
                        attempt_id: queued_direct_id,
                        channel: TransportChannelKind::Direct,
                        target_status: RouteStatus::ConnectedDirect,
                        previous_status: None,
                    });
                    cmds.push(RouteCommand::CommitRoute {
                        attempt_id: queued_direct_id,
                        channel: TransportChannelKind::Direct,
                        timeout_ms: self.remaining_budget(now_ms).min(8_000),
                    });
                } else {
                    // Initial commit failed -> continue remaining candidates or resume cancelled relay search!
                    if pending.channel != TransportChannelKind::Direct {
                        self.relay_done = false;
                        self.current_candidate_idx += 1;
                        self.current_candidate_retries = 0;
                        self.advance_relay(now_ms, &mut cmds);
                    } else if self.active_channel.is_none()
                        && self.relay_attempt_id.is_none()
                        && !self.relay_done
                    {
                        // DirectSucceeded may have cancelled an in-flight relay attempt, fired before
                        // relay_start_delay, or followed a failed relay candidate -> resume relay search
                        // from the preserved cursor so remaining candidates are always attempted!
                        self.relay_started = true;
                        self.advance_relay(now_ms, &mut cmds);
                    } else {
                        self.maybe_fail_all(&mut cmds);
                    }
                }
            }

            RouteEvent::UpgradeTimerElapsed { .. } => {
                if self.profile.transport_policy != TransportPolicy::Auto {
                    return cmds;
                }
                if self.committing.is_some() || self.upgrade_attempt_id.is_some() {
                    return cmds;
                }
                if matches!(
                    self.active_channel,
                    Some(TransportChannelKind::UdpBlindRelay | TransportChannelKind::TcpTls443)
                ) {
                    let aid = self.alloc_attempt();
                    self.upgrade_attempt_id = Some(aid);
                    cmds.push(RouteCommand::ProbeDirectUpgrade {
                        attempt_id: aid,
                        timeout_ms: self.profile.direct_timeout_ms,
                    });
                }
            }

            RouteEvent::UpgradeFailed { attempt_id, .. } => {
                if self.upgrade_attempt_id != Some(attempt_id) {
                    return cmds;
                }
                self.live_attempts.remove(&attempt_id);
                self.upgrade_attempt_id = None;
                if self.profile.transport_policy == TransportPolicy::Auto
                    && self.active_channel != Some(TransportChannelKind::Direct)
                {
                    cmds.push(RouteCommand::ScheduleTimer {
                        timer_id: "upgrade_interval",
                        delay_ms: self.profile.upgrade_interval_ms,
                    });
                }
            }

            RouteEvent::RoomJoined => {
                self.room_joined = true;
            }

            RouteEvent::ActiveTransportLost { now_ms, attempt_id } => {
                if self.active_channel.is_none() {
                    return cmds;
                }
                if let Some(id) = attempt_id {
                    if self.active_attempt_id != Some(id) {
                        return cmds; // Ignore stale close from a superseded attempt
                    }
                }

                // Active transport died -> clear connected state, cancel any pending upgrade/commit,
                // and immediately start a fresh recovery search with a new connect budget!
                self.active_attempt_id = None;
                self.active_channel = None;
                if let Some(pending) = self.committing.take() {
                    self.cancel_attempt_if_live(pending.attempt_id, &mut cmds);
                }
                if let Some(uid) = self.upgrade_attempt_id.take() {
                    self.cancel_attempt_if_live(uid, &mut cmds);
                }
                if let Some(qid) = self.queued_direct_upgrade.take() {
                    self.cancel_attempt_if_live(qid, &mut cmds);
                }
                if let Some(did) = self.direct_attempt_id.take() {
                    self.cancel_attempt_if_live(did, &mut cmds);
                }
                if let Some(rid) = self.relay_attempt_id.take() {
                    self.cancel_attempt_if_live(rid, &mut cmds);
                }

                self.started_at_ms = now_ms;
                self.deadline_ms = now_ms + self.profile.total_connect_budget_ms;
                self.direct_done = false;
                self.relay_done = false;
                self.relay_started = false;
                self.current_candidate_idx = 0;
                self.current_candidate_retries = 0;
                self.tcp_phase = self.profile.transport_policy != TransportPolicy::Auto;
                self.last_relay_error = RouteErrorCode::ErrNoRoute;

                match self.profile.transport_policy {
                    TransportPolicy::Auto => {
                        let aid = self.alloc_attempt();
                        self.direct_attempt_id = Some(aid);
                        self.active_status = Some(RouteStatus::DirectConnecting);
                        cmds.push(RouteCommand::EmitStatus(RouteStatus::DirectConnecting));
                        cmds.push(RouteCommand::StartDirect {
                            attempt_id: aid,
                            timeout_ms: self
                                .profile
                                .direct_timeout_ms
                                .min(self.remaining_budget(now_ms)),
                        });
                        cmds.push(RouteCommand::ScheduleTimer {
                            timer_id: "relay_start_delay",
                            delay_ms: self.profile.relay_start_delay_ms,
                        });
                    }
                    TransportPolicy::ForceRelay | TransportPolicy::TcpOnly => {
                        self.direct_done = true;
                        self.relay_started = true;
                        self.advance_relay(now_ms, &mut cmds);
                    }
                }
            }
        }

        cmds
    }

    fn advance_relay(&mut self, now_ms: u64, cmds: &mut Vec<RouteCommand>) {
        if self.remaining_budget(now_ms) < 500 {
            self.relay_done = true;
            self.maybe_fail_all(cmds);
            return;
        }

        loop {
            let rem = self.remaining_budget(now_ms);
            if rem < 500 {
                self.relay_done = true;
                self.maybe_fail_all(cmds);
                return;
            }

            // If we are still in UDP phase and TCP candidates exist, switch to TCP phase
            // once remaining budget reaches the reserved TCP window so UDP failures never starve TCP!
            let phase_budget = self.relay_phase_budget(now_ms);
            if !self.tcp_phase && phase_budget < 500 {
                self.tcp_phase = true;
                self.current_candidate_idx = 0;
                self.current_candidate_retries = 0;
                continue;
            }

            while self.current_candidate_idx < self.candidates.len() {
                let cand = &self.candidates[self.current_candidate_idx];
                let usable = if self.tcp_phase {
                    cand.tcp_endpoint.is_some()
                } else {
                    cand.public_key.is_some()
                };
                if usable {
                    let channel = if self.tcp_phase {
                        TransportChannelKind::TcpTls443
                    } else {
                        TransportChannelKind::UdpBlindRelay
                    };
                    let aid = self.alloc_attempt();
                    self.relay_attempt_id = Some(aid);
                    self.active_status = Some(RouteStatus::RelayConnecting);
                    cmds.push(RouteCommand::EmitStatus(RouteStatus::RelayConnecting));
                    cmds.push(RouteCommand::ProbeAndStartRelay {
                        attempt_id: aid,
                        candidate_index: self.current_candidate_idx,
                        channel,
                        probe_timeout_ms: self.profile.probe_timeout_ms.min(phase_budget),
                        relay_timeout_ms: self.profile.relay_timeout_ms.min(phase_budget),
                        phase_timeout_ms: phase_budget,
                    });
                    return;
                }
                self.current_candidate_idx += 1;
                self.current_candidate_retries = 0;
            }

            if !self.tcp_phase {
                self.tcp_phase = true;
                self.current_candidate_idx = 0;
                self.current_candidate_retries = 0;
                continue;
            }

            self.relay_done = true;
            self.maybe_fail_all(cmds);
            return;
        }
    }

    fn maybe_fail_all(&mut self, cmds: &mut Vec<RouteCommand>) {
        if self.active_channel.is_some()
            || self.committing.is_some()
            || !self.direct_done
            || !self.relay_done
        {
            return;
        }
        let st = match self.last_relay_error {
            RouteErrorCode::ErrNoRoute => RouteStatus::ErrNoRoute,
            RouteErrorCode::ErrRelayAuth => RouteStatus::ErrRelayAuth,
            RouteErrorCode::ErrRelayLimit => RouteStatus::ErrRelayLimit,
        };
        self.active_status = Some(st);
        cmds.push(RouteCommand::EmitStatus(st));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::RelayCandidateSource;

    fn sample_candidate(alias: &str, pk: Option<&str>, tcp: Option<&str>) -> RelayCandidate {
        RelayCandidate {
            source: RelayCandidateSource::Config,
            kind: RelayCandidateKind::External,
            alias: alias.into(),
            public_key: pk.map(|s| s.into()),
            tcp_endpoint: tcp.map(|s| s.into()),
            tls_pin_sha256: None,
            guest_ticket: None,
            has_local_token: true,
        }
    }

    #[test]
    fn relay_first_then_late_direct_uses_explicit_commit_route_and_upgrades_cleanly() {
        let profile = NetworkProfile::default();
        let cands = vec![sample_candidate("r1", Some(&"11".repeat(32)), Some("r1.test:443"))];
        let mut m = RouteMachine::new(profile, cands);

        let c0 = m.handle(RouteEvent::Start { now_ms: 0 });
        assert!(c0.contains(&RouteCommand::StartDirect {
            attempt_id: 1,
            timeout_ms: 18_000,
        }));

        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        // Relay attempt 2 becomes ready -> machine emits explicit CommitRoute (not connected yet!)
        let c2 = m.handle(RouteEvent::RelaySucceeded {
            now_ms: 5000,
            attempt_id: 2,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        assert!(c2.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 2,
                channel: TransportChannelKind::UdpBlindRelay,
                timeout_ms: 8_000,
            }
        )));
        assert_eq!(m.active_channel(), None);

        // Bridge confirms CommitRoute -> now active_channel is UdpBlindRelay
        let c2_ack = m.handle(RouteEvent::CommitConfirmed {
            now_ms: 5050,
            attempt_id: 2,
        });
        assert_eq!(m.status(), Some(RouteStatus::ConnectedRelayExternal));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::UdpBlindRelay));
        assert!(c2_ack.iter().any(|c| matches!(
            c,
            RouteCommand::ScheduleTimer { timer_id: "upgrade_interval", delay_ms: 45000 }
        )));

        m.handle(RouteEvent::RoomJoined);
        assert!(m.is_room_joined());

        // Direct attempt 1 finishes later -> machine emits Upgrading + CommitRoute(1)
        let c3 = m.handle(RouteEvent::DirectSucceeded { now_ms: 7000, attempt_id: 1 });
        assert_eq!(m.status(), Some(RouteStatus::Upgrading));
        assert!(c3.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 1,
                channel: TransportChannelKind::Direct,
                ..
            }
        )));

        // Bridge confirms upgrade -> cancels old relay attempt 2 and sets ConnectedDirect
        let c4 = m.handle(RouteEvent::CommitConfirmed { now_ms: 7100, attempt_id: 1 });
        assert_eq!(m.status(), Some(RouteStatus::ConnectedDirect));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::Direct));
        assert!(c4.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));
        assert!(m.is_room_joined());
    }

    #[test]
    fn direct_wins_first_cancels_in_flight_relay_and_rejects_late_relay() {
        let profile = NetworkProfile::default();
        let cands = vec![sample_candidate("r1", Some(&"11".repeat(32)), None)];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        // Direct attempt 1 ready while Relay attempt 2 is in flight
        let cmds = m.handle(RouteEvent::DirectSucceeded { now_ms: 4000, attempt_id: 1 });
        assert!(cmds.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));
        assert!(cmds.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 1,
                channel: TransportChannelKind::Direct,
                ..
            }
        )));
        m.handle(RouteEvent::CommitConfirmed { now_ms: 4020, attempt_id: 1 });
        assert_eq!(m.active_channel(), Some(TransportChannelKind::Direct));

        // Late RelaySucceeded(2) arrives -> MUST be cancelled, NEVER overwrites Direct!
        let late = m.handle(RouteEvent::RelaySucceeded {
            now_ms: 4200,
            attempt_id: 2,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        assert!(late.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::Direct));
        assert_eq!(m.status(), Some(RouteStatus::ConnectedDirect));
    }

    #[test]
    fn direct_commit_failure_resumes_cancelled_relay_search() {
        let profile = NetworkProfile::default();
        let cands = vec![sample_candidate("r1", Some(&"11".repeat(32)), Some("r1.test:443"))];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        // Direct(1) becomes ready while Relay(2) is in flight -> cancels Relay(2) and commits Direct(1)
        let c_dir = m.handle(RouteEvent::DirectSucceeded { now_ms: 4000, attempt_id: 1 });
        assert!(c_dir.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));
        assert!(c_dir.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 1,
                channel: TransportChannelKind::Direct,
                ..
            }
        )));

        // Direct(1) CommitFailed -> MUST immediately resume relay search (new attempt 3) instead of deadlocking!
        let c_fail = m.handle(RouteEvent::CommitFailed { now_ms: 4500, attempt_id: 1 });
        assert!(c_fail.iter().any(|c| matches!(
            c,
            RouteCommand::ProbeAndStartRelay {
                attempt_id: 3,
                candidate_index: 0,
                channel: TransportChannelKind::UdpBlindRelay,
                ..
            }
        )));

        // Resumed Relay(3) succeeds and commits cleanly!
        let c_rel = m.handle(RouteEvent::RelaySucceeded {
            now_ms: 5200,
            attempt_id: 3,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        assert!(c_rel.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 3,
                channel: TransportChannelKind::UdpBlindRelay,
                ..
            }
        )));
        m.handle(RouteEvent::CommitConfirmed { now_ms: 5250, attempt_id: 3 });
        assert_eq!(m.active_channel(), Some(TransportChannelKind::UdpBlindRelay));
        assert_eq!(m.status(), Some(RouteStatus::ConnectedRelayExternal));
    }

    #[test]
    fn leave_room_mid_connect_cancels_all_live_attempts_and_ignores_stale_events() {
        let profile = NetworkProfile::default();
        let cands = vec![sample_candidate("r1", Some(&"11".repeat(32)), None)];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        let leave_cmds = m.handle(RouteEvent::LeaveRoom);
        assert!(leave_cmds.contains(&RouteCommand::CancelAttempt { attempt_id: 1 }));
        assert!(leave_cmds.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));

        // Late events after LeaveRoom produce ZERO commands
        let after = m.handle(RouteEvent::DirectSucceeded { now_ms: 4100, attempt_id: 1 });
        assert!(after.is_empty());
    }

    #[test]
    fn dead_first_udp_candidate_fails_over_to_second_and_tcp_within_budget() {
        let mut profile = NetworkProfile::default();
        profile.retry_count = 0;
        let cands = vec![
            sample_candidate("dead-1", Some(&"11".repeat(32)), None),
            sample_candidate("live-tcp", None, Some("relay.test:443")),
        ];
        let mut m = RouteMachine::new(profile, cands);
        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });
        let next = m.handle(RouteEvent::RelayFailed {
            now_ms: 6000,
            attempt_id: 2,
            error: RouteErrorCode::ErrNoRoute,
        });
        assert!(next.iter().any(|c| matches!(
            c,
            RouteCommand::ProbeAndStartRelay {
                candidate_index: 1,
                channel: TransportChannelKind::TcpTls443,
                ..
            }
        )));
    }

    #[test]
    fn relay_commit_delayed_direct_ready_then_direct_commit_fails_keeps_relay_active() {
        let profile = NetworkProfile::default();
        let mut relay = sample_candidate("r1", Some(&"11".repeat(32)), None);
        relay.kind = RelayCandidateKind::Peer;
        let mut m = RouteMachine::new(profile, vec![relay]);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        // 1. Relay (attempt 2) ready -> emits CommitRoute(2), still in-flight (delayed!)
        let c_rel = m.handle(RouteEvent::RelaySucceeded {
            now_ms: 4000,
            attempt_id: 2,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        assert!(c_rel.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 2,
                channel: TransportChannelKind::UdpBlindRelay,
                ..
            }
        )));

        // 2. While Relay CommitRoute(2) is STILL delayed, Direct (attempt 1) becomes ready!
        //    Machine MUST NOT clobber self.committing or emit a concurrent CommitRoute(1)!
        let c_dir = m.handle(RouteEvent::DirectSucceeded {
            now_ms: 4050,
            attempt_id: 1,
        });
        assert!(
            !c_dir.iter().any(|c| matches!(c, RouteCommand::CommitRoute { .. })),
            "Direct must be queued until in-flight Relay commit settles"
        );
        assert_eq!(m.active_channel(), None);

        // 3. Relay CommitConfirmed(2) arrives -> Relay becomes active, THEN queued Direct starts upgrade!
        let c_rel_ok = m.handle(RouteEvent::CommitConfirmed {
            now_ms: 4100,
            attempt_id: 2,
        });
        assert_eq!(m.active_attempt_id(), Some(2));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::UdpBlindRelay));
        assert!(c_rel_ok.contains(&RouteCommand::EmitStatus(RouteStatus::ConnectedRelayPeer)));
        assert!(c_rel_ok.contains(&RouteCommand::EmitStatus(RouteStatus::Upgrading)));
        assert!(c_rel_ok.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 1,
                channel: TransportChannelKind::Direct,
                ..
            }
        )));

        // 4. Direct upgrade CommitFailed(1) -> BOTH ends remain cleanly on working Relay (attempt 2)!
        let c_dir_fail = m.handle(RouteEvent::CommitFailed {
            now_ms: 4300,
            attempt_id: 1,
        });
        assert!(c_dir_fail.contains(&RouteCommand::CancelAttempt { attempt_id: 1 }));
        assert!(!c_dir_fail.contains(&RouteCommand::CancelAttempt { attempt_id: 2 }));
        assert_eq!(m.active_attempt_id(), Some(2));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::UdpBlindRelay));
        assert_eq!(m.status(), Some(RouteStatus::ConnectedRelayPeer));
        assert!(c_dir_fail.contains(&RouteCommand::EmitStatus(RouteStatus::ConnectedRelayPeer)));
    }

    #[test]
    fn strict_relay_policy_skips_udp_even_when_it_is_the_first_candidate() {
        let profile = NetworkProfile {
            transport_policy: TransportPolicy::ForceRelay,
            ..NetworkProfile::default()
        };
        let udp = sample_candidate("udp", Some(&"11".repeat(32)), None);
        let tcp = sample_candidate("tcp", None, Some("relay.test:443"));
        let mut machine = RouteMachine::new(profile.clone(), vec![udp.clone(), tcp]);
        let commands = machine.handle(RouteEvent::Start { now_ms: 0 });
        assert!(matches!(
            commands.as_slice(),
            [
                RouteCommand::EmitStatus(RouteStatus::RelayConnecting),
                RouteCommand::ProbeAndStartRelay {
                    candidate_index: 1,
                    channel: TransportChannelKind::TcpTls443,
                    ..
                }
            ]
        ));

        let mut udp_only = RouteMachine::new(profile, vec![udp]);
        assert_eq!(
            udp_only.handle(RouteEvent::Start { now_ms: 0 }),
            vec![RouteCommand::EmitStatus(RouteStatus::ErrNoRoute)]
        );
    }

    #[test]
    fn relay0_and_queued_direct_both_fail_commit_continues_to_relay1() {
        let mut profile = NetworkProfile::default();
        profile.retry_count = 0;
        let cands = vec![
            sample_candidate("r1", Some(&"11".repeat(32)), None),
            sample_candidate("r2", Some(&"22".repeat(32)), None),
        ];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });

        // 1. Relay #0 (attempt 2) reports ready -> starts CommitRoute(2)
        m.handle(RouteEvent::RelaySucceeded {
            now_ms: 4000,
            attempt_id: 2,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });

        // 2. Direct (attempt 1) reports ready while Relay #0 is committing -> queued
        m.handle(RouteEvent::DirectSucceeded {
            now_ms: 4100,
            attempt_id: 1,
        });

        // 3. Relay #0 CommitFailed -> hands off to queued Direct(1) while preserving cursor at cand 1
        let c_r0_fail = m.handle(RouteEvent::CommitFailed {
            now_ms: 4200,
            attempt_id: 2,
        });
        assert!(c_r0_fail.iter().any(|c| matches!(
            c,
            RouteCommand::CommitRoute {
                attempt_id: 1,
                channel: TransportChannelKind::Direct,
                ..
            }
        )));

        // 4. Direct(1) ALSO returns CommitFailed at 4.3s -> MUST advance to Relay #1 (cand 1), NOT ErrNoRoute!
        let c_dir_fail = m.handle(RouteEvent::CommitFailed {
            now_ms: 4300,
            attempt_id: 1,
        });
        assert!(
            !c_dir_fail.contains(&RouteCommand::EmitStatus(RouteStatus::ErrNoRoute)),
            "Must NOT emit ErrNoRoute while candidate #1 has not been tried"
        );
        assert!(c_dir_fail.iter().any(|c| matches!(
            c,
            RouteCommand::ProbeAndStartRelay {
                attempt_id: 3,
                candidate_index: 1,
                channel: TransportChannelKind::UdpBlindRelay,
                ..
            }
        )));

        // 5. Relay #1 succeeds and commits cleanly!
        m.handle(RouteEvent::RelaySucceeded {
            now_ms: 5000,
            attempt_id: 3,
            candidate_index: 1,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        m.handle(RouteEvent::CommitConfirmed {
            now_ms: 5050,
            attempt_id: 3,
        });
        assert_eq!(m.status(), Some(RouteStatus::ConnectedRelayExternal));
        assert_eq!(m.active_attempt_id(), Some(3));
    }

    #[test]
    fn active_transport_lost_leaves_connected_status_and_recovers_to_actual_path() {
        let profile = NetworkProfile::default();
        let cands = vec![sample_candidate("r1", Some(&"11".repeat(32)), Some("r1.test:443"))];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        m.handle(RouteEvent::DirectSucceeded { now_ms: 500, attempt_id: 1 });
        m.handle(RouteEvent::CommitConfirmed { now_ms: 550, attempt_id: 1 });
        assert_eq!(m.status(), Some(RouteStatus::ConnectedDirect));
        assert_eq!(m.active_attempt_id(), Some(1));

        // Active Direct transport drops at 60s -> status MUST immediately leave ConnectedDirect!
        let c_lost = m.handle(RouteEvent::ActiveTransportLost {
            now_ms: 60_000,
            attempt_id: Some(1),
        });
        assert_eq!(m.active_channel(), None);
        assert_eq!(m.status(), Some(RouteStatus::DirectConnecting));
        assert!(c_lost.contains(&RouteCommand::EmitStatus(RouteStatus::DirectConnecting)));
        let new_direct_id = c_lost
            .iter()
            .find_map(|c| match c {
                RouteCommand::StartDirect { attempt_id, .. } => Some(*attempt_id),
                _ => None,
            })
            .expect("Expected fresh StartDirect after ActiveTransportLost");

        // Recovery via relay after direct fails -> status reflects actual recovered Relay route
        m.handle(RouteEvent::DirectFailed {
            now_ms: 65_000,
            attempt_id: new_direct_id,
        });
        let c_rel = m.handle(RouteEvent::RelayDelayElapsed { now_ms: 65_000 });
        let rel_id = c_rel
            .iter()
            .find_map(|c| match c {
                RouteCommand::ProbeAndStartRelay { attempt_id, .. } => Some(*attempt_id),
                _ => None,
            })
            .expect("Expected relay attempt during recovery");
        m.handle(RouteEvent::RelaySucceeded {
            now_ms: 66_000,
            attempt_id: rel_id,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
        });
        m.handle(RouteEvent::CommitConfirmed {
            now_ms: 66_050,
            attempt_id: rel_id,
        });
        assert_eq!(m.status(), Some(RouteStatus::ConnectedRelayExternal));
        assert_eq!(m.active_channel(), Some(TransportChannelKind::UdpBlindRelay));
    }

    #[test]
    fn failing_udp_candidates_reserve_budget_for_tcp_fallback() {
        let mut profile = NetworkProfile::default();
        profile.total_connect_budget_ms = 16_000;
        profile.relay_timeout_ms = 10_000;
        profile.retry_count = 1;
        let cands = vec![
            sample_candidate("r1", Some(&"11".repeat(32)), None),
            sample_candidate("r2", Some(&"22".repeat(32)), Some("r2.test:443")),
        ];
        let mut m = RouteMachine::new(profile, cands);

        m.handle(RouteEvent::Start { now_ms: 0 });
        let udp = m.handle(RouteEvent::RelayDelayElapsed { now_ms: 3500 });
        assert!(udp.contains(&RouteCommand::ProbeAndStartRelay {
            attempt_id: 2,
            candidate_index: 0,
            channel: TransportChannelKind::UdpBlindRelay,
            probe_timeout_ms: 2_500,
            relay_timeout_ms: 8_500,
            phase_timeout_ms: 8_500,
        }));

        // Simulate UDP attempt #1 failing near the TCP reserve threshold (rem = 4000ms <= reserve 4000ms)
        let cmds = m.handle(RouteEvent::RelayFailed {
            now_ms: 12_000,
            attempt_id: 2,
            error: RouteErrorCode::ErrNoRoute,
        });
        assert!(
            cmds.iter().any(|c| matches!(
                c,
                RouteCommand::ProbeAndStartRelay {
                    candidate_index: 1,
                    channel: TransportChannelKind::TcpTls443,
                    relay_timeout_ms,
                    phase_timeout_ms: 4_000,
                    ..
                } if *relay_timeout_ms >= 3500
            )),
            "Must switch to TCP/TLS 443 with reserved budget instead of spending remaining time on UDP retries"
        );
    }
}
