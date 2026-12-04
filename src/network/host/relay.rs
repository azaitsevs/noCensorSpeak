use std::net::SocketAddr;
use std::time::Duration;

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nocensorspeak_route::config::{
    CapabilityProfile, NetworkProfile, ReachabilityState, TransportPolicy,
};
use nocensorspeak_route::pv5::{Pv5RelayHint, PV5_MAX_BINARY_BYTES, PV5_MAX_RELAYS};

use crate::network::overlay_v2::Bridge;

use super::Invite;

pub(super) const START_ERROR: &str = "Не удалось открыть комнату через внешний релей";
const PROFILE_ERROR: &str = "Сетевой модуль отклонил настройки релея";
const START_TIMEOUT: Duration = Duration::from_secs(12);
const MAX_ENDPOINT_LEN: usize = 128;
const MAX_TICKET_LEN: usize = 96;
// Use the IPv6 header size so the chosen hints still fit if the native address changes.
const MAX_HEADER_LEN: usize = 135;

pub(super) fn requires_relay(profile: &NetworkProfile) -> bool {
    profile.transport_policy != TransportPolicy::Auto
}

pub(super) fn prepare_profile(
    mut profile: NetworkProfile,
) -> Result<Option<NetworkProfile>, String> {
    let restricted = requires_relay(&profile);
    profile.external_relays.retain_mut(|relay| {
        if relay
            .tcp_endpoint
            .as_ref()
            .is_some_and(|ep| ep.len() > MAX_ENDPOINT_LEN)
        {
            relay.tcp_endpoint = None;
            relay.tls_pin_sha256 = None;
        }
        relay.enabled
            && (relay.tcp_endpoint.is_some() || (!restricted && relay.public_key.is_some()))
    });
    profile.external_relays.sort_by_key(|relay| relay.priority);
    if profile.external_relays.is_empty() {
        if restricted {
            return Err("Для выбранного режима комнаты настройте внешний TCP-релей".into());
        }
        return Ok(None);
    }
    Ok(Some(profile))
}

pub(super) struct Announcement {
    bridge: Bridge,
    host_key: [u8; 32],
    hints: Vec<Pv5RelayHint>,
    ticket: Option<(u8, Vec<u8>)>,
    capabilities: CapabilityProfile,
}

impl Announcement {
    pub(super) async fn start(
        loopback: SocketAddr,
        invite: &Invite,
        profile: NetworkProfile,
    ) -> Result<Self, String> {
        tokio::time::timeout(START_TIMEOUT, Self::register(loopback, invite, profile))
            .await
            .map_err(|_| START_ERROR.to_owned())?
    }

    async fn register(
        loopback: SocketAddr,
        invite: &Invite,
        profile: NetworkProfile,
    ) -> Result<Self, String> {
        let mut bridge = Bridge::host(loopback).await?;
        let init = serde_json::json!({
            "v": 2,
            "cmd": "init",
            "profile": &profile,
            "roomIdHex": encode_hex(&invite.room),
            "certFingerprintHex": encode_hex(&invite.fingerprint),
            // HyperDHT can upgrade its relayed UDP streams to a direct route.
            "disableUdp": requires_relay(&profile),
        });
        bridge.send(&init).await?;
        drop(init);
        let startup = read_startup(&mut bridge).await?;
        let (hints, ticket) = select_hints(available_hints(&profile, &startup)?);
        let mut capabilities = profile.capabilities;
        if hints.iter().any(|hint| hint.tcp_endpoint.is_some()) {
            capabilities.tcp443_reachable = ReachabilityState::Reachable;
        } else if !startup.udp_ready || !hints.iter().any(|hint| hint.public_key.is_some()) {
            return Err(START_ERROR.into());
        }
        Ok(Self {
            bridge,
            host_key: startup.key,
            hints,
            ticket,
            capabilities,
        })
    }

    pub(super) fn invitation(
        &self,
        invite: &Invite,
        address: SocketAddr,
    ) -> Result<String, String> {
        invite.encode_pv5(
            address,
            self.host_key,
            self.hints.clone(),
            self.ticket.clone(),
            self.capabilities.clone(),
        )
    }

    pub(super) async fn wait_for_stop(&mut self) {
        // The host bridge has no post-startup reports. EOF or an unexpected line ends the announcement.
        let _ = self.bridge.next_line().await;
    }
}

struct Startup {
    key: [u8; 32],
    udp_ready: bool,
    tcp: Vec<TcpRegistration>,
}

struct TcpRegistration {
    index: usize,
    endpoint: String,
    ticket: Option<Vec<u8>>,
}

async fn read_startup(bridge: &mut Bridge) -> Result<Startup, String> {
    let mut key = None;
    let mut udp_ready = None;
    let mut tcp: Vec<TcpRegistration> = Vec::new();
    loop {
        let line = bridge.next_line().await?;
        match line.as_str() {
            "ERROR INVALID_PROFILE"
            | "V2 EVENT INIT_ERROR id=init code=ERR_INVALID_PROFILE ms=0" => {
                return Err(PROFILE_ERROR.into());
            }
            "V2 EVENT HOST_READY id=host code=udp_ready ms=0"
                if key.is_some() && udp_ready.is_none() =>
            {
                udp_ready = Some(true);
            }
            "V2 EVENT HOST_READY id=host code=udp_unavailable ms=0"
                if key.is_some() && udp_ready.is_none() =>
            {
                udp_ready = Some(false);
            }
            "READY" => {
                return Ok(Startup {
                    key: key.ok_or(START_ERROR)?,
                    udp_ready: udp_ready.ok_or(START_ERROR)?,
                    tcp,
                });
            }
            line if key.is_none() && line.starts_with("KEY ") => {
                key = line
                    .strip_prefix("KEY ")
                    .and_then(decode_hex)
                    .filter(|key| *key != [0; 32]);
                if key.is_none() {
                    return Err(START_ERROR.into());
                }
            }
            line if key.is_some() && udp_ready.is_none() && line.starts_with("V2 TCP_REG ") => {
                let registration = parse_registration(line).ok_or(START_ERROR)?;
                if tcp.len() >= 32 || tcp.iter().any(|known| known.index == registration.index) {
                    return Err(START_ERROR.into());
                }
                tcp.push(registration);
            }
            _ => return Err(START_ERROR.into()),
        }
    }
}

fn parse_registration(line: &str) -> Option<TcpRegistration> {
    let mut fields = line.strip_prefix("V2 TCP_REG ")?.split(' ');
    let index = fields.next()?.strip_prefix("idx=")?.parse().ok()?;
    let endpoint = fields.next()?.strip_prefix("ep=")?;
    if endpoint.len() > MAX_ENDPOINT_LEN
        || !nocensorspeak_route::config::is_valid_host_port(endpoint)
    {
        return None;
    }
    let ticket = match fields.next()?.strip_prefix("tkt=")? {
        "none" => None,
        value => {
            let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
            if !(1..=MAX_TICKET_LEN).contains(&bytes.len()) {
                return None;
            }
            Some(bytes)
        }
    };
    if fields.next().is_some() {
        return None;
    }
    Some(TcpRegistration {
        index,
        endpoint: endpoint.to_owned(),
        ticket,
    })
}

struct Candidate {
    hint: Pv5RelayHint,
    ticket: Option<Vec<u8>>,
}

impl Candidate {
    fn hint_len(&self) -> usize {
        let hint = &self.hint;
        1 + hint.public_key.map_or(0, |key| key.len())
            + hint.tcp_endpoint.as_ref().map_or(0, |ep| 1 + ep.len())
            + hint.tls_pin_sha256.map_or(0, |pin| pin.len())
    }
}

fn available_hints(profile: &NetworkProfile, startup: &Startup) -> Result<Vec<Candidate>, String> {
    let mut candidates: Vec<Candidate> = Vec::new();
    let mut tcp_index = 0;
    for relay in &profile.external_relays {
        let tcp = if let Some(expected) = &relay.tcp_endpoint {
            let registration = startup.tcp.iter().find(|entry| entry.index == tcp_index);
            tcp_index += 1;
            if registration.is_some_and(|entry| !entry.endpoint.eq_ignore_ascii_case(expected)) {
                return Err(START_ERROR.into());
            }
            registration
        } else {
            None
        };
        // A ticket-less TCP connection still needs the key to match the guest's local relay credentials.
        let needs_key = startup.udp_ready || tcp.is_some_and(|entry| entry.ticket.is_none());
        let key = relay
            .public_key
            .as_deref()
            .and_then(decode_hex)
            .filter(|_| needs_key);
        if key.is_none() && tcp.is_none() {
            continue;
        }
        let candidate = Candidate {
            hint: Pv5RelayHint {
                public_key: key,
                tcp_endpoint: tcp.map(|entry| entry.endpoint.clone()),
                tls_pin_sha256: tcp
                    .and_then(|_| relay.tls_pin_sha256.as_deref().and_then(decode_hex)),
                is_host_role: false,
            },
            ticket: tcp.and_then(|entry| entry.ticket.clone()),
        };
        let duplicate = candidates.iter_mut().find(|existing| {
            existing.hint.public_key == candidate.hint.public_key
                && existing.hint.tcp_endpoint == candidate.hint.tcp_endpoint
        });
        if let Some(existing) = duplicate {
            if existing.ticket.is_none() && candidate.ticket.is_some() {
                *existing = candidate;
            }
        } else {
            candidates.push(candidate);
        }
    }
    if startup.tcp.iter().any(|entry| entry.index >= tcp_index) {
        return Err(START_ERROR.into());
    }
    Ok(candidates)
}

fn select_hints(candidates: Vec<Candidate>) -> (Vec<Pv5RelayHint>, Option<(u8, Vec<u8>)>) {
    // The invitation can carry one ticket. Reserve space for its relay before selecting
    // other hints so a guest without a local profile can still use TCP.
    let preferred = candidates
        .iter()
        .position(|candidate| candidate.ticket.is_some())
        .or_else(|| {
            candidates
                .iter()
                .position(|candidate| candidate.hint.tcp_endpoint.is_some())
        });
    let reserve = preferred.map_or(0, |index| {
        let candidate = &candidates[index];
        candidate.hint_len() + candidate.ticket.as_ref().map_or(0, |bytes| 2 + bytes.len())
    });
    let mut bytes = PV5_MAX_BINARY_BYTES - MAX_HEADER_LEN - reserve;
    let mut slots = PV5_MAX_RELAYS - usize::from(preferred.is_some());
    let mut hints = Vec::with_capacity(PV5_MAX_RELAYS);
    let mut ticket = None;
    for (index, candidate) in candidates.into_iter().enumerate() {
        if preferred == Some(index) {
            ticket = candidate.ticket.map(|bytes| (hints.len() as u8, bytes));
        } else {
            let len = candidate.hint_len();
            if slots == 0 || len > bytes {
                continue;
            }
            slots -= 1;
            bytes -= len;
        }
        hints.push(candidate.hint);
    }
    (hints, ticket)
}

fn encode_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;

    let mut text = String::with_capacity(2 * bytes.len());
    for byte in bytes {
        let _ = write!(text, "{byte:02x}");
    }
    text
}

fn decode_hex(text: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    if text.len() != bytes.len() * 2 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    for (index, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * index..2 * index + 2], 16).ok()?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use nocensorspeak_route::config::ExternalRelay;

    use super::*;

    #[test]
    fn advertises_only_registered_tcp_endpoints_and_binds_ticket_to_its_relay() {
        let relay = |name: &str, public_key, tcp_endpoint| ExternalRelay {
            name: name.into(),
            public_key: Some(encode_hex(&[public_key; 32])),
            tcp_endpoint,
            token: None,
            priority: 10,
            tls_pin_sha256: Some(encode_hex(&[9; 32])),
            enabled: true,
        };
        let profile = NetworkProfile {
            external_relays: vec![
                relay("udp", 1, None),
                relay("offline", 2, Some("offline.example:443".into())),
                relay("online", 3, Some("ONLINE.example:443".into())),
            ],
            ..NetworkProfile::default()
        };
        let mut startup = Startup {
            key: [7; 32],
            udp_ready: true,
            tcp: vec![
                parse_registration("V2 TCP_REG idx=1 ep=online.example:443 tkt=AAH-_w").unwrap(),
            ],
        };
        let (hints, ticket) = select_hints(available_hints(&profile, &startup).unwrap());
        assert_eq!(hints.len(), 3);
        assert_eq!(hints[1].public_key, Some([2; 32]));
        assert!(hints[1].tcp_endpoint.is_none());
        assert!(hints[1].tls_pin_sha256.is_none());
        assert_eq!(hints[2].tcp_endpoint.as_deref(), Some("online.example:443"));
        assert_eq!(hints[2].tls_pin_sha256, Some([9; 32]));
        assert_eq!(ticket, Some((2, vec![0, 1, 254, 255])));

        startup.udp_ready = false;
        let (hints, ticket) = select_hints(available_hints(&profile, &startup).unwrap());
        assert_eq!(hints.len(), 1);
        assert!(hints[0].public_key.is_none());
        assert_eq!(ticket, Some((0, vec![0, 1, 254, 255])));
        startup.tcp[0].ticket = None;
        let hints = available_hints(&profile, &startup).unwrap();
        assert_eq!(hints[0].hint.public_key, Some([3; 32]));

        startup.tcp[0].index = 0;
        assert!(available_hints(&profile, &startup).is_err());
    }

    #[test]
    fn reserves_invite_space_for_a_ticket_after_higher_priority_hints() {
        let tcp_hint = |subdomain: char, ticket| Candidate {
            hint: Pv5RelayHint {
                public_key: Some([2; 32]),
                tcp_endpoint: Some(format!("{}.example:443", subdomain.to_string().repeat(116))),
                tls_pin_sha256: Some([3; 32]),
                is_host_role: false,
            },
            ticket,
        };
        let udp_hint = Candidate {
            hint: Pv5RelayHint {
                public_key: Some([1; 32]),
                tcp_endpoint: None,
                tls_pin_sha256: None,
                is_host_role: false,
            },
            ticket: None,
        };
        let ticket_bytes = vec![17; MAX_TICKET_LEN];
        let mut candidates = vec![udp_hint];
        candidates.extend(['a', 'b', 'c', 'd'].map(|name| tcp_hint(name, None)));
        candidates.push(tcp_hint('e', Some(ticket_bytes.clone())));
        let (hints, ticket) = select_hints(candidates);
        let addr = "[2001:db8::1]:47000".parse().unwrap();
        let invite = Invite::new(addr, [7; 32]).unwrap();
        let encoded = invite
            .encode_pv5(addr, [8; 32], hints, ticket, CapabilityProfile::default())
            .unwrap();
        let pv5 = nocensorspeak_route::pv5::decode_pv5_string(&encoded).unwrap();
        assert_eq!(pv5.relays.len(), 2);
        assert_eq!(pv5.relays[0].public_key, Some([1; 32]));
        assert!(pv5.relays[1]
            .tcp_endpoint
            .as_ref()
            .unwrap()
            .starts_with('e'));
        assert_eq!(pv5.guest_ticket_relay_index, Some(1));
        assert_eq!(pv5.guest_ticket, Some(ticket_bytes));
    }
}
