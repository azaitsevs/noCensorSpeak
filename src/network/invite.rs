use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use nocensorspeak_route::{
    config::CapabilityProfile,
    pv5::{self, LocalIp, Pv5Invite, Pv5RelayHint},
};
use zeroize::Zeroizing;

use super::protocol::VERSION;
use super::transport::public_ip;

const SINGLE_PREFIX: &str = "PV1";
const MULTI_PREFIX: &str = "PV3";
const DISCOVERY_PREFIX: &str = "PV4";
const INVALID: &str = "Неверный формат ключа";
const INCOMPATIBLE: &str = "Несовместимая версия приложения";
const MAX_SINGLE_KEY_LEN: usize = 140;
const MAX_KEY_LEN: usize = 190;
const MAX_CANDIDATES: usize = 3;

pub(super) struct Invite {
    pub(super) address: SocketAddr,
    additional: Vec<SocketAddr>,
    pub(super) discovery_key: Option<[u8; 32]>,
    pub(super) room: [u8; 16],
    pub(super) secret: Zeroizing<[u8; 32]>,
    pub(super) fingerprint: [u8; 32],
    relay: Option<Box<RelayHints>>,
}

struct RelayHints {
    capabilities: CapabilityProfile,
    relays: Vec<Pv5RelayHint>,
    ticket: Option<(u8, Zeroizing<Vec<u8>>)>,
}

impl Invite {
    pub(super) fn new(address: SocketAddr, fingerprint: [u8; 32]) -> Result<Self, String> {
        Ok(Self {
            address,
            additional: Vec::new(),
            discovery_key: None,
            relay: None,
            room: random()?,
            secret: Zeroizing::new(random()?),
            fingerprint,
        })
    }

    pub(super) fn encode(&self) -> String {
        self.encode_for(self.address)
    }

    pub(super) fn encode_for(&self, address: SocketAddr) -> String {
        self.encode_addresses(SINGLE_PREFIX, &[address])
    }

    pub(super) fn encode_discovery(&self, public_key: [u8; 32]) -> String {
        self.encode_payload(DISCOVERY_PREFIX, &[self.address], Some(&public_key))
    }

    fn relay_invite(
        &self,
        address: SocketAddr,
        host_key: [u8; 32],
        relays: Vec<Pv5RelayHint>,
        ticket: Option<(u8, Vec<u8>)>,
        capabilities: CapabilityProfile,
    ) -> Pv5Invite {
        let (index, ticket) = ticket.map(|(i, t)| (Some(i), Some(t))).unwrap_or_default();
        Pv5Invite {
            local_ip: match address.ip() {
                IpAddr::V4(ip) => LocalIp::V4(ip),
                IpAddr::V6(ip) => LocalIp::V6(ip),
            },
            local_port: address.port(),
            room_id: self.room,
            join_secret: *self.secret,
            cert_fingerprint: self.fingerprint,
            host_dht_public_key: host_key,
            capabilities,
            relays,
            guest_ticket: ticket,
            guest_ticket_relay_index: index,
        }
    }

    pub(super) fn encode_pv5(
        &self,
        address: SocketAddr,
        host_key: [u8; 32],
        relays: Vec<Pv5RelayHint>,
        ticket: Option<(u8, Vec<u8>)>,
        capabilities: CapabilityProfile,
    ) -> Result<String, String> {
        pv5::encode_pv5_string(&self.relay_invite(address, host_key, relays, ticket, capabilities))
            .map_err(|_| "Не удалось сформировать ключ комнаты с ретранслятором".to_owned())
    }

    pub(super) fn pv5(&self) -> Option<Pv5Invite> {
        let hints = self.relay.as_ref()?;
        Some(self.relay_invite(
            self.address,
            self.discovery_key?,
            hints.relays.clone(),
            hints.ticket.as_ref().map(|(i, t)| (*i, t.to_vec())),
            hints.capabilities.clone(),
        ))
    }

    #[cfg(not(windows))]
    pub(super) fn is_pv5(&self) -> bool {
        self.relay.is_some()
    }

    pub(super) fn encode_candidates(&self, candidates: &[SocketAddr]) -> String {
        let mut public = Vec::with_capacity(MAX_CANDIDATES);
        for address in candidates.iter().copied().filter_map(public_address) {
            if !public.contains(&address) {
                public.push(address);
                if public.len() == MAX_CANDIDATES {
                    break;
                }
            }
        }
        match public.as_slice() {
            [] => self.encode_for(
                candidates
                    .iter()
                    .copied()
                    .find_map(checked_address)
                    .unwrap_or(self.address),
            ),
            &[address] => self.encode_for(address),
            _ => self.encode_addresses(MULTI_PREFIX, &public),
        }
    }

    pub(super) fn candidates(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        std::iter::once(self.address).chain(self.additional.iter().copied())
    }

    // PV3 includes a route count. PV4 appends the discovery public key after the fingerprint.
    fn encode_addresses(&self, prefix: &str, addresses: &[SocketAddr]) -> String {
        self.encode_payload(prefix, addresses, None)
    }

    fn encode_payload(
        &self,
        prefix: &str,
        addresses: &[SocketAddr],
        discovery: Option<&[u8; 32]>,
    ) -> String {
        let mut bytes = Zeroizing::new(Vec::with_capacity(
            82 + addresses.len() * 19 + discovery.map_or(0, |key| key.len()),
        ));
        bytes.push(VERSION);
        if prefix == MULTI_PREFIX {
            bytes.push(addresses.len() as u8);
        }
        for address in addresses {
            match address.ip() {
                IpAddr::V4(ip) => {
                    bytes.push(4);
                    bytes.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    bytes.push(6);
                    bytes.extend_from_slice(&ip.octets());
                }
            }
            bytes.extend_from_slice(&address.port().to_be_bytes());
        }
        bytes.extend_from_slice(&self.room);
        bytes.extend_from_slice(self.secret.as_ref());
        bytes.extend_from_slice(&self.fingerprint);
        if let Some(key) = discovery {
            bytes.extend_from_slice(key);
        }

        let mut key = String::with_capacity(MAX_KEY_LEN);
        key.push_str(prefix);
        key.push('-');
        URL_SAFE_NO_PAD.encode_string(bytes.as_slice(), &mut key);
        key
    }

    pub(super) fn parse(key: &str) -> Result<Self, String> {
        let key = key.trim();
        if key.starts_with(pv5::PV5_PREFIX) {
            let parsed = pv5::decode_pv5_string(key).map_err(|_| INVALID)?;
            let ip = match parsed.local_ip {
                LocalIp::V4(ip) => IpAddr::V4(ip),
                LocalIp::V6(ip) => IpAddr::V6(ip),
            };
            let address = checked_address(SocketAddr::new(ip, parsed.local_port)).ok_or(INVALID)?;
            if parsed.host_dht_public_key == [0; 32]
                || parsed.guest_ticket_relay_index.is_some_and(|index| {
                    parsed
                        .relays
                        .get(usize::from(index))
                        .is_none_or(|hint| hint.tcp_endpoint.is_none())
                })
                || parsed.relays.iter().any(|r| {
                    r.tcp_endpoint
                        .as_deref()
                        .is_some_and(|ep| !nocensorspeak_route::config::is_valid_host_port(ep))
                        || (r.public_key.is_none() && r.tcp_endpoint.is_none())
                        || r.public_key == Some([0; 32])
                        || (r.tls_pin_sha256.is_some() && r.tcp_endpoint.is_none())
                })
            {
                return Err(INVALID.into());
            }
            return Ok(Self {
                address,
                additional: Vec::new(),
                discovery_key: Some(parsed.host_dht_public_key),
                room: parsed.room_id,
                secret: Zeroizing::new(parsed.join_secret),
                fingerprint: parsed.cert_fingerprint,
                relay: Some(Box::new(RelayHints {
                    capabilities: parsed.capabilities,
                    relays: parsed.relays,
                    ticket: parsed
                        .guest_ticket_relay_index
                        .zip(parsed.guest_ticket.map(Zeroizing::new)),
                })),
            });
        }
        if key.len() > MAX_KEY_LEN {
            return Err(INVALID.into());
        }
        let (prefix, encoded) = key.split_once('-').ok_or(INVALID)?;
        if prefix != SINGLE_PREFIX && prefix != MULTI_PREFIX && prefix != DISCOVERY_PREFIX {
            return Err(if prefix.strip_prefix("PV").is_some_and(|version| {
                !version.is_empty() && version.bytes().all(|b| b.is_ascii_digit())
            }) {
                INCOMPATIBLE
            } else {
                INVALID
            }
            .into());
        }
        if prefix == SINGLE_PREFIX && key.len() > MAX_SINGLE_KEY_LEN {
            return Err(INVALID.into());
        }
        let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(encoded).map_err(|_| INVALID)?);
        let (&version, mut fields) = bytes.split_first().ok_or(INVALID)?;
        if version != VERSION {
            return Err(INCOMPATIBLE.into());
        }
        let multi = prefix == MULTI_PREFIX;
        let count = if multi {
            let (&count, rest) = fields.split_first().ok_or(INVALID)?;
            fields = rest;
            let count = usize::from(count);
            if !(2..=MAX_CANDIDATES).contains(&count) {
                return Err(INVALID.into());
            }
            count
        } else {
            1
        };
        let (address, rest) = parse_address(fields, multi).ok_or(INVALID)?;
        fields = rest;
        let mut additional = Vec::with_capacity(count - 1);
        for _ in 1..count {
            let (candidate, rest) = parse_address(fields, multi).ok_or(INVALID)?;
            if candidate == address || additional.contains(&candidate) {
                return Err(INVALID.into());
            }
            additional.push(candidate);
            fields = rest;
        }
        let discovery_key = if prefix == DISCOVERY_PREFIX {
            if fields.len() != 112 {
                return Err(INVALID.into());
            }
            let key = fields[80..].try_into().map_err(|_| INVALID)?;
            if key == [0; 32] || public_ip(address.ip()) {
                return Err(INVALID.into());
            }
            fields = &fields[..80];
            Some(key)
        } else {
            None
        };
        if fields.len() != 80 {
            return Err(INVALID.into());
        }
        Ok(Self {
            address,
            additional,
            relay: None,
            discovery_key,
            room: fields[..16].try_into().map_err(|_| INVALID)?,
            secret: Zeroizing::new(fields[16..48].try_into().map_err(|_| INVALID)?),
            fingerprint: fields[48..].try_into().map_err(|_| INVALID)?,
        })
    }
}

fn parse_address(fields: &[u8], multi: bool) -> Option<(SocketAddr, &[u8])> {
    let (ip, fields) = match fields {
        [4, a, b, c, d, rest @ ..] => (IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d)), rest),
        [6, rest @ ..] => {
            let (ip, fields) = rest.split_at_checked(16)?;
            let octets: [u8; 16] = ip.try_into().ok()?;
            (IpAddr::V6(Ipv6Addr::from(octets)), fields)
        }
        _ => return None,
    };
    let [high, low, rest @ ..] = fields else {
        return None;
    };
    let address = SocketAddr::new(ip, u16::from_be_bytes([*high, *low]));
    let address = if multi {
        public_address(address)?
    } else {
        checked_address(address)?
    };
    Some((address, rest))
}

fn public_address(address: SocketAddr) -> Option<SocketAddr> {
    checked_address(address).filter(|address| public_ip(address.ip()))
}

pub(super) fn checked_address(address: SocketAddr) -> Option<SocketAddr> {
    if address.port() == 0 {
        return None;
    }
    let ip = match address {
        SocketAddr::V6(address) if address.scope_id() != 0 || address.flowinfo() != 0 => {
            return None
        }
        SocketAddr::V6(address) => address
            .ip()
            .to_ipv4_mapped()
            .map_or(IpAddr::V6(*address.ip()), IpAddr::V4),
        SocketAddr::V4(address) => IpAddr::V4(*address.ip()),
    };
    let usable = match ip {
        IpAddr::V4(ip) => {
            !ip.is_unspecified() && !ip.is_multicast() && !ip.is_broadcast() && ip.octets()[0] != 0
        }
        IpAddr::V6(ip) => !ip.is_unspecified() && !ip.is_multicast() && !ip.is_unicast_link_local(),
    };
    usable.then(|| SocketAddr::new(ip, address.port()))
}

pub(super) fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| "Генератор случайных чисел недоступен")?;
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{Event, Network, Session};
    use std::io::ErrorKind;
    use std::net::UdpSocket;
    use std::time::{Duration, Instant};

    #[test]
    fn pv5_accepts_long_tickets_only_for_a_named_tcp_route() {
        let address = "192.168.1.22:47000".parse().unwrap();
        let room = Invite::new(address, [7; 32]).unwrap();
        let hint = Pv5RelayHint {
            public_key: Some([8; 32]),
            tcp_endpoint: Some("relay.example.net:443".into()),
            tls_pin_sha256: Some([9; 32]),
            is_host_role: false,
        };
        let make_key = |hint| {
            room.encode_pv5(
                address,
                [5; 32],
                vec![hint],
                Some((0, vec![42; 96])),
                CapabilityProfile::default(),
            )
            .unwrap()
        };
        let text = make_key(hint.clone());
        assert!(text.len() > 256);
        let parsed = Invite::parse(&text).unwrap();
        assert_eq!(parsed.room, room.room);
        assert!(parsed.secret.as_ref() == room.secret.as_ref());
        let invite = parsed.pv5().unwrap();
        assert_eq!(invite.relays[0], hint);
        assert_eq!(invite.guest_ticket_relay_index, Some(0));
        let mut udp_only = hint;
        udp_only.tcp_endpoint = None;
        udp_only.tls_pin_sha256 = None;
        assert!(Invite::parse(&make_key(udp_only)).is_err());
        assert!(Invite::parse(&format!("{text}{}", "A".repeat(688))).is_err());
    }

    #[test]
    fn discovery_invites_keep_room_credentials_and_require_a_complete_public_key() {
        let local = "192.168.1.22:47000".parse().unwrap();
        let invite = Invite::new(local, [7; 32]).unwrap();
        let key = invite.encode_discovery([9; 32]);
        assert!(key.starts_with("PV4-"));
        let parsed = Invite::parse(&key).unwrap();
        assert_eq!(parsed.discovery_key, Some([9; 32]));
        assert_eq!(parsed.address, local);
        assert_eq!(parsed.room, invite.room);
        assert!(*parsed.secret == *invite.secret);
        assert_eq!(parsed.fingerprint, invite.fingerprint);
        assert!(Invite::parse(&key[..key.len() - 4]).is_err());
        assert!(Invite::parse(&invite.encode_discovery([0; 32])).is_err());
        let public = Invite::new("8.8.8.8:47000".parse().unwrap(), [7; 32]).unwrap();
        assert!(Invite::parse(&public.encode_discovery([9; 32])).is_err());
        assert!(Invite::parse(&invite.encode())
            .unwrap()
            .discovery_key
            .is_none());
    }

    #[test]
    fn encodes_three_distinct_public_routes_with_shared_credentials() {
        let first = "[2606:4700:4700::1111]:47000".parse().unwrap();
        let second = "[2001:4860:4860::8888]:47001".parse().unwrap();
        let third = "[2620:fe::fe]:47002".parse().unwrap();
        let fourth = "8.8.8.8:47003".parse().unwrap();
        let invite = Invite::new(first, [7; 32]).unwrap();
        let key = invite.encode_candidates(&[first, first, second, third, fourth]);
        assert!(key.starts_with("PV3-"));
        assert_eq!(key.len(), MAX_KEY_LEN);
        let parsed = Invite::parse(&key).unwrap();
        assert_eq!(
            parsed.candidates().collect::<Vec<_>>(),
            [first, second, third]
        );
        assert_eq!(parsed.room, invite.room);
        assert!(*parsed.secret == *invite.secret);
        assert_eq!(parsed.fingerprint, invite.fingerprint);

        let mixed = invite.encode_candidates(&[fourth, first]);
        assert_eq!(
            Invite::parse(&mixed)
                .unwrap()
                .candidates()
                .collect::<Vec<_>>(),
            [fourth, first]
        );
        let single = invite.encode_candidates(&[fourth, fourth]);
        assert!(single.starts_with("PV1-"));
        assert_eq!(Invite::parse(&single).unwrap().address, fourth);
    }

    #[test]
    fn rejects_invalid_multi_route_keys_and_keeps_local_single_route_keys() {
        let public = "8.8.8.8:47000".parse().unwrap();
        let second = "9.9.9.9:47001".parse().unwrap();
        let local = "192.168.1.2:47000".parse().unwrap();
        let invite = Invite::new(local, [7; 32]).unwrap();
        assert_eq!(Invite::parse(&invite.encode()).unwrap().address, local);
        for addresses in [
            vec![public],
            vec![public, public],
            vec![public, local],
            vec![public, "127.0.0.1:47000".parse().unwrap()],
            vec![public, "[fe80::1]:47000".parse().unwrap()],
            vec![public, "9.9.9.9:0".parse().unwrap()],
            vec![public, second, local, public],
        ] {
            let key = invite.encode_addresses(MULTI_PREFIX, &addresses);
            assert_eq!(Invite::parse(&key).err().as_deref(), Some(INVALID));
        }
        let valid = invite.encode_candidates(&[public, second]);
        assert!(Invite::parse(&valid[..valid.len() - 1]).is_err());
        assert!(Invite::parse(&format!("{valid}A")).is_err());
    }

    #[test]
    fn falls_back_to_a_pinned_room_after_a_silent_route() {
        let (_host, mut invite) = local_host();
        let silent = UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))
            .or_else(|_| UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)))
            .unwrap();
        let reachable = invite.address;
        // Local sockets exercise real QUIC without contacting any public address.
        invite.address = silent.local_addr().unwrap();
        invite.additional.push(reachable);
        let guest = start_guest(invite);
        event(&guest, |event| match event {
            Event::Members(members) if members.len() == 2 => Some(()),
            Event::Closed(error) => panic!("join failed: {error}"),
            _ => None,
        });
        silent.set_nonblocking(true).unwrap();
        assert!(silent.recv_from(&mut [0; 2048]).unwrap().0 > 0);
    }

    #[test]
    fn stops_trying_routes_after_authentication_errors() {
        let (_host, mut invite) = local_host();
        let (_other_host, other_invite) = local_host();
        let reachable = invite.address;
        invite.address = other_invite.address;
        invite.additional.push(reachable);
        assert_eq!(
            closed(&start_guest(invite)),
            "Не удалось подтвердить подлинность комнаты"
        );

        let (_host, mut invite) = local_host();
        let unused = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        unused.set_nonblocking(true).unwrap();
        invite.secret[0] ^= 1;
        invite.additional.push(unused.local_addr().unwrap());
        assert_eq!(closed(&start_guest(invite)), "Доступ к комнате отклонён");
        assert_eq!(
            unused.recv_from(&mut [0; 2048]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }

    fn local_host() -> (Network, Invite) {
        let host = Network::host("Хост".to_owned(), 0, None).unwrap();
        let mut invite = event(&host, |event| match event {
            Event::Ready {
                invite: Some(key), ..
            } => Some(Invite::parse(&key).unwrap()),
            Event::Closed(error) => panic!("host failed: {error}"),
            _ => None,
        });
        invite.address.set_ip(Ipv4Addr::LOCALHOST.into());
        (host, invite)
    }

    fn start_guest(invite: Invite) -> Network {
        Network::start(Session::Client {
            name: "Гость".to_owned(),
            invite,
        })
        .unwrap()
    }

    fn closed(network: &Network) -> String {
        event(network, |event| match event {
            Event::Closed(error) => Some(error),
            Event::Ready { .. } => panic!("unexpected admission"),
            _ => None,
        })
    }

    fn event<T>(network: &Network, mut select: impl FnMut(Event) -> Option<T>) -> T {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let event = network
                .events
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .expect("expected network event");
            if let Some(result) = select(event) {
                return result;
            }
        }
    }
}
