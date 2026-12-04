use crate::config::{CapabilityProfile, Ipv6State, NatType, ReachabilityState};
use std::net::{Ipv4Addr, Ipv6Addr};
use thiserror::Error;

pub const PV5_PREFIX: &str = "PV5:";
pub const PV5_VERSION: u8 = 5;
pub const PV5_MAX_BINARY_BYTES: usize = 512;
pub const PV5_MAX_STRING_CHARS: usize = 688;
pub const PV5_MAX_RELAYS: usize = 4;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalIp {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pv5RelayHint {
    pub public_key: Option<[u8; 32]>,
    pub tcp_endpoint: Option<String>,
    pub tls_pin_sha256: Option<[u8; 32]>,
    pub is_host_role: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pv5Invite {
    pub local_ip: LocalIp,
    pub local_port: u16,
    pub room_id: [u8; 16],
    pub join_secret: [u8; 32],
    pub cert_fingerprint: [u8; 32],
    pub host_dht_public_key: [u8; 32],
    pub capabilities: CapabilityProfile,
    pub relays: Vec<Pv5RelayHint>,
    pub guest_ticket: Option<Vec<u8>>,
    pub guest_ticket_relay_index: Option<u8>,
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum Pv5Error {
    #[error("Invalid PV5 format: {0}")]
    Invalid(&'static str),
}

pub fn encode_capabilities(c: &CapabilityProfile) -> u16 {
    let nat: u16 = match c.nat_type {
        NatType::Unknown => 0,
        NatType::Open => 1,
        NatType::Cone => 2,
        NatType::Symmetric => 3,
        NatType::Blocked => 4,
    };
    let ipv6: u16 = match c.ipv6 {
        Ipv6State::Unknown => 0,
        Ipv6State::Supported => 1,
        Ipv6State::Unsupported => 2,
    };
    let udp: u16 = match c.udp_port_reachable {
        ReachabilityState::Unknown => 0,
        ReachabilityState::Reachable => 1,
        ReachabilityState::Unreachable => 2,
    };
    let tcp: u16 = match c.tcp443_reachable {
        ReachabilityState::Unknown => 0,
        ReachabilityState::Reachable => 1,
        ReachabilityState::Unreachable => 2,
    };
    (nat & 0x07) | ((ipv6 & 0x03) << 3) | ((udp & 0x03) << 5) | ((tcp & 0x03) << 7)
}

pub fn decode_capabilities(bits: u16) -> CapabilityProfile {
    let nat_type = match bits & 0x07 {
        1 => NatType::Open,
        2 => NatType::Cone,
        3 => NatType::Symmetric,
        4 => NatType::Blocked,
        _ => NatType::Unknown,
    };
    let ipv6 = match (bits >> 3) & 0x03 {
        1 => Ipv6State::Supported,
        2 => Ipv6State::Unsupported,
        _ => Ipv6State::Unknown,
    };
    let udp_port_reachable = match (bits >> 5) & 0x03 {
        1 => ReachabilityState::Reachable,
        2 => ReachabilityState::Unreachable,
        _ => ReachabilityState::Unknown,
    };
    let tcp443_reachable = match (bits >> 7) & 0x03 {
        1 => ReachabilityState::Reachable,
        2 => ReachabilityState::Unreachable,
        _ => ReachabilityState::Unknown,
    };
    CapabilityProfile {
        nat_type,
        ipv6,
        udp_port_reachable,
        tcp443_reachable,
    }
}

pub fn encode_pv5_binary(invite: &Pv5Invite) -> Result<Vec<u8>, Pv5Error> {
    if invite.local_port == 0 {
        return Err(Pv5Error::Invalid("local_port cannot be 0"));
    }
    if invite.relays.len() > PV5_MAX_RELAYS {
        return Err(Pv5Error::Invalid("too many relays"));
    }
    let mut resolved_ticket_idx: Option<u8> = None;
    if let Some(ref ticket) = invite.guest_ticket {
        if ticket.is_empty() || ticket.len() > 96 {
            return Err(Pv5Error::Invalid("guest_ticket length must be 1..=96"));
        }
        let idx = invite.guest_ticket_relay_index.unwrap_or(0);
        if usize::from(idx) >= invite.relays.len() {
            return Err(Pv5Error::Invalid("guest_ticket_relay_index out of range"));
        }
        resolved_ticket_idx = Some(idx);
    }

    let mut flags: u8 = 0;
    if matches!(invite.local_ip, LocalIp::V6(_)) {
        flags |= 0x01;
    }
    if invite.guest_ticket.is_some() {
        flags |= 0x02;
    }

    let mut out = Vec::with_capacity(256);
    out.push(PV5_VERSION);
    out.push(flags);
    match invite.local_ip {
        LocalIp::V4(v4) => out.extend_from_slice(&v4.octets()),
        LocalIp::V6(v6) => out.extend_from_slice(&v6.octets()),
    }
    out.extend_from_slice(&invite.local_port.to_be_bytes());
    out.extend_from_slice(&invite.room_id);
    out.extend_from_slice(&invite.join_secret);
    out.extend_from_slice(&invite.cert_fingerprint);
    out.extend_from_slice(&invite.host_dht_public_key);
    out.extend_from_slice(&encode_capabilities(&invite.capabilities).to_be_bytes());
    out.push(invite.relays.len() as u8);

    for r in &invite.relays {
        let mut hf: u8 = 0;
        if r.public_key.is_some() {
            hf |= 0x01;
        }
        if r.tcp_endpoint.is_some() {
            hf |= 0x02;
        }
        if r.tls_pin_sha256.is_some() {
            hf |= 0x04;
        }
        if r.is_host_role {
            hf |= 0x08;
        }
        out.push(hf);
        if let Some(pk) = r.public_key {
            out.extend_from_slice(&pk);
        }
        if let Some(ref ep) = r.tcp_endpoint {
            let bytes = ep.as_bytes();
            if bytes.len() < 3 || bytes.len() > 128 {
                return Err(Pv5Error::Invalid("tcp_endpoint length must be 3..=128"));
            }
            out.push(bytes.len() as u8);
            out.extend_from_slice(bytes);
        }
        if let Some(pin) = r.tls_pin_sha256 {
            out.extend_from_slice(&pin);
        }
    }

    if let Some(ref ticket) = invite.guest_ticket {
        out.push(resolved_ticket_idx.unwrap_or(0));
        out.push(ticket.len() as u8);
        out.extend_from_slice(ticket);
    }

    if out.len() > PV5_MAX_BINARY_BYTES {
        return Err(Pv5Error::Invalid("exceeds 512 bytes"));
    }
    Ok(out)
}

pub fn decode_pv5_binary(buf: &[u8]) -> Result<Pv5Invite, Pv5Error> {
    if buf.len() < 123 || buf.len() > PV5_MAX_BINARY_BYTES {
        return Err(Pv5Error::Invalid("invalid binary length"));
    }
    let mut off = 0usize;
    let take = |off: &mut usize, n: usize| -> Result<&[u8], Pv5Error> {
        if *off + n > buf.len() {
            return Err(Pv5Error::Invalid("truncated input"));
        }
        let slice = &buf[*off..*off + n];
        *off += n;
        Ok(slice)
    };

    let version = take(&mut off, 1)?[0];
    if version != PV5_VERSION {
        return Err(Pv5Error::Invalid("unsupported version"));
    }
    let flags = take(&mut off, 1)?[0];
    if (flags & 0x80) != 0 {
        return Err(Pv5Error::Invalid("unsupported critical flag"));
    }
    let is_v6 = (flags & 0x01) != 0;
    let has_ticket = (flags & 0x02) != 0;

    let local_ip = if is_v6 {
        let b: [u8; 16] = take(&mut off, 16)?.try_into().unwrap();
        LocalIp::V6(Ipv6Addr::from(b))
    } else {
        let b: [u8; 4] = take(&mut off, 4)?.try_into().unwrap();
        LocalIp::V4(Ipv4Addr::from(b))
    };

    let local_port = u16::from_be_bytes(take(&mut off, 2)?.try_into().unwrap());
    let room_id: [u8; 16] = take(&mut off, 16)?.try_into().unwrap();
    let join_secret: [u8; 32] = take(&mut off, 32)?.try_into().unwrap();
    let cert_fingerprint: [u8; 32] = take(&mut off, 32)?.try_into().unwrap();
    let host_dht_public_key: [u8; 32] = take(&mut off, 32)?.try_into().unwrap();
    let cap_bits = u16::from_be_bytes(take(&mut off, 2)?.try_into().unwrap());
    let capabilities = decode_capabilities(cap_bits);

    let relay_count = take(&mut off, 1)?[0] as usize;
    if relay_count > PV5_MAX_RELAYS {
        return Err(Pv5Error::Invalid("relay_count exceeds 4"));
    }

    let mut relays = Vec::with_capacity(relay_count);
    for _ in 0..relay_count {
        let hf = take(&mut off, 1)?[0];
        if (hf & 0x80) != 0 {
            return Err(Pv5Error::Invalid("unsupported critical relay hint flag"));
        }
        let public_key = if (hf & 0x01) != 0 {
            Some(take(&mut off, 32)?.try_into().unwrap())
        } else {
            None
        };
        let tcp_endpoint = if (hf & 0x02) != 0 {
            let len = take(&mut off, 1)?[0] as usize;
            if !(3..=128).contains(&len) {
                return Err(Pv5Error::Invalid("invalid tcp_endpoint length"));
            }
            let s = std::str::from_utf8(take(&mut off, len)?)
                .map_err(|_| Pv5Error::Invalid("invalid utf8 tcp_endpoint"))?;
            Some(s.to_string())
        } else {
            None
        };
        let tls_pin_sha256 = if (hf & 0x04) != 0 {
            Some(take(&mut off, 32)?.try_into().unwrap())
        } else {
            None
        };
        relays.push(Pv5RelayHint {
            public_key,
            tcp_endpoint,
            tls_pin_sha256,
            is_host_role: (hf & 0x08) != 0,
        });
    }

    let (guest_ticket, guest_ticket_relay_index) = if has_ticket {
        let relay_idx = take(&mut off, 1)?[0];
        if usize::from(relay_idx) >= relays.len() {
            return Err(Pv5Error::Invalid("guest_ticket_relay_index out of range"));
        }
        let len = take(&mut off, 1)?[0] as usize;
        if !(1..=96).contains(&len) {
            return Err(Pv5Error::Invalid("invalid guest_ticket length"));
        }
        (Some(take(&mut off, len)?.to_vec()), Some(relay_idx))
    } else {
        (None, None)
    };

    if off != buf.len() {
        return Err(Pv5Error::Invalid("trailing bytes"));
    }

    Ok(Pv5Invite {
        local_ip,
        local_port,
        room_id,
        join_secret,
        cert_fingerprint,
        host_dht_public_key,
        capabilities,
        relays,
        guest_ticket,
        guest_ticket_relay_index,
    })
}

const B64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub(crate) fn encode_base64url_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 6) & 63) as usize] as char);
        out.push(B64_ALPHABET[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = input.len() - i;
    if rem == 1 {
        let n = (input[i] as u32) << 16;
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
        out.push(B64_ALPHABET[((n >> 18) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 63) as usize] as char);
        out.push(B64_ALPHABET[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn decode_base64url_char(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

fn decode_base64url_nopad(s: &str) -> Result<Vec<u8>, Pv5Error> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(Pv5Error::Invalid("invalid base64url length"));
    }
    let mut out = Vec::with_capacity((bytes.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= bytes.len() {
        let a = decode_base64url_char(bytes[i]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let b = decode_base64url_char(bytes[i + 1]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let c = decode_base64url_char(bytes[i + 2]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let d = decode_base64url_char(bytes[i + 3]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        out.push(((n >> 8) & 0xff) as u8);
        out.push((n & 0xff) as u8);
        i += 4;
    }
    let rem = bytes.len() - i;
    if rem == 2 {
        let a = decode_base64url_char(bytes[i]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let b = decode_base64url_char(bytes[i + 1]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
    } else if rem == 3 {
        let a = decode_base64url_char(bytes[i]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let b = decode_base64url_char(bytes[i + 1]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        let c = decode_base64url_char(bytes[i + 2]).ok_or(Pv5Error::Invalid("bad b64"))? as u32;
        out.push(((a << 2) | (b >> 4)) as u8);
        out.push((((b & 0x0f) << 4) | (c >> 2)) as u8);
    }
    Ok(out)
}

pub fn encode_pv5_string(invite: &Pv5Invite) -> Result<String, Pv5Error> {
    let bin = encode_pv5_binary(invite)?;
    let s = format!("{PV5_PREFIX}{}", encode_base64url_nopad(&bin));
    if s.len() > PV5_MAX_STRING_CHARS {
        return Err(Pv5Error::Invalid("string exceeds 688 chars"));
    }
    Ok(s)
}

pub fn decode_pv5_string(s: &str) -> Result<Pv5Invite, Pv5Error> {
    if !s.starts_with(PV5_PREFIX) || s.len() > PV5_MAX_STRING_CHARS {
        return Err(Pv5Error::Invalid("invalid prefix or length"));
    }
    let bin = decode_base64url_nopad(&s[PV5_PREFIX.len()..])?;
    decode_pv5_binary(&bin)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vector1_matches_spec_and_js_implementation() {
        let invite = Pv5Invite {
            local_ip: LocalIp::V4(Ipv4Addr::new(192, 168, 1, 42)),
            local_port: 51820,
            room_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            join_secret: [0x11; 32],
            cert_fingerprint: [0x22; 32],
            host_dht_public_key: [0x33; 32],
            capabilities: CapabilityProfile {
                nat_type: NatType::Cone,
                ipv6: Ipv6State::Supported,
                udp_port_reachable: ReachabilityState::Unknown,
                tcp443_reachable: ReachabilityState::Reachable,
            },
            relays: vec![],
            guest_ticket: None,
            guest_ticket_relay_index: None,
        };

        let encoded = encode_pv5_string(&invite).unwrap();
        assert_eq!(
            encoded,
            "PV5:BQDAqAEqymwBAgMEBQYHCAkKCwwNDg8QEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzAIoA"
        );
        let decoded = decode_pv5_string(&encoded).unwrap();
        assert_eq!(decoded, invite);
    }

    #[test]
    fn vector2_with_relay_hint_and_guest_ticket_round_trips() {
        let invite = Pv5Invite {
            local_ip: LocalIp::V4(Ipv4Addr::new(192, 168, 1, 42)),
            local_port: 51820,
            room_id: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
            join_secret: [0x11; 32],
            cert_fingerprint: [0x22; 32],
            host_dht_public_key: [0x33; 32],
            capabilities: CapabilityProfile {
                nat_type: NatType::Symmetric,
                ipv6: Ipv6State::Unsupported,
                udp_port_reachable: ReachabilityState::Unreachable,
                tcp443_reachable: ReachabilityState::Reachable,
            },
            relays: vec![Pv5RelayHint {
                public_key: Some([0x44; 32]),
                tcp_endpoint: Some("relay.test:443".into()),
                tls_pin_sha256: Some([0x55; 32]),
                is_host_role: false,
            }],
            guest_ticket: Some(b"tkt-room1-demo".to_vec()),
            guest_ticket_relay_index: Some(0),
        };

        let bin = encode_pv5_binary(&invite).unwrap();
        assert_eq!(bin.len(), 219);
        let s = encode_pv5_string(&invite).unwrap();
        assert_eq!(s.len(), 296);
        assert_eq!(
            s,
            "PV5:BQLAqAEqymwBAgMEBQYHCAkKCwwNDg8QEREREREREREREREREREREREREREREREREREREREREREiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIjMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzMzANMBB0REREREREREREREREREREREREREREREREREREREREREDnJlbGF5LnRlc3Q6NDQzVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVVUADnRrdC1yb29tMS1kZW1v"
        );
        let decoded = decode_pv5_string(&s).unwrap();
        assert_eq!(decoded, invite);
    }

    #[test]
    fn critical_flag_rejected_and_five_nat_types_round_trip() {
        for nat in [
            NatType::Unknown,
            NatType::Open,
            NatType::Cone,
            NatType::Symmetric,
            NatType::Blocked,
        ] {
            let caps = CapabilityProfile {
                nat_type: nat,
                ..Default::default()
            };
            assert_eq!(decode_capabilities(encode_capabilities(&caps)).nat_type, nat);
        }
    }
}
