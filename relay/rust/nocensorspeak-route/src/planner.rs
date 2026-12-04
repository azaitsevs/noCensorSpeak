use crate::config::{is_valid_hex32, NetworkProfile, ParticipantRelayMode};
use crate::pv5::encode_base64url_nopad;
use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InviteRelayHint {
    pub public_key: Option<String>,
    pub tcp_endpoint: Option<String>,
    pub tls_pin_sha256: Option<String>,
    /// Raw opaque binary guestTicket bytes (1..=96 bytes), NEVER lossy UTF-8 decoded!
    pub guest_ticket: Option<Vec<u8>>,
    pub is_host_role: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCandidateSource {
    Invite,
    Config,
    Host,
    Participant,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayCandidateKind {
    Peer,
    External,
}

#[derive(Clone, PartialEq, Eq)]
pub struct RelayCandidate {
    pub source: RelayCandidateSource,
    pub kind: RelayCandidateKind,
    pub alias: String,
    pub public_key: Option<String>,
    pub tcp_endpoint: Option<String>,
    pub tls_pin_sha256: Option<String>,
    /// Raw opaque binary guestTicket bytes (1..=96 bytes), NEVER lossy UTF-8 decoded!
    pub guest_ticket: Option<Vec<u8>>,
    pub has_local_token: bool,
}

impl RelayCandidate {
    /// Lossless, reversible Base64URL (no-pad) representation for the IPC v2 NDJSON boundary.
    pub fn guest_ticket_base64url(&self) -> Option<String> {
        self.guest_ticket
            .as_deref()
            .filter(|b| !b.is_empty())
            .map(encode_base64url_nopad)
    }
}

impl std::fmt::Debug for RelayCandidate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayCandidate")
            .field("source", &self.source)
            .field("kind", &self.kind)
            .field("alias", &self.alias)
            .field("has_public_key", &self.public_key.is_some())
            .field("tcp_endpoint", &self.tcp_endpoint)
            .field("has_guest_ticket", &self.guest_ticket.is_some())
            .field("has_local_token", &self.has_local_token)
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalTlsPolicy {
    PinSha256,
    CaAndSni,
}

#[derive(Clone, PartialEq, Eq)]
pub struct BoundTcpAuth {
    pub alias: String,
    pub token: String,
    pub tls_pin_sha256: Option<String>,
    pub tls_policy: LocalTlsPolicy,
}

fn norm_key(opt: &Option<String>) -> Option<String> {
    opt.as_deref()
        .filter(|s| is_valid_hex32(s))
        .map(|s| s.to_ascii_lowercase())
}

fn norm_ep(opt: &Option<String>) -> Option<String> {
    opt.as_deref()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| s.len() >= 3)
}

fn has_local_udp_token(profile: &NetworkProfile, norm_pk: &str) -> bool {
    profile.external_relays.iter().any(|entry| {
        entry.enabled
            && entry.token.as_deref().is_some_and(|t| !t.is_empty())
            && norm_key(&entry.public_key).as_deref() == Some(norm_pk)
    })
}

/// Builds strict relayThrough allowlist. Disabled local records (enabled == false) are excluded.
pub fn build_relay_allowlist(
    invite_relays: &[InviteRelayHint],
    profile: &NetworkProfile,
    participant_relays: &[InviteRelayHint],
    is_reconnect: bool,
) -> HashSet<String> {
    let mut allowed = HashSet::new();

    for r in invite_relays {
        if let Some(k) = norm_key(&r.public_key) {
            allowed.insert(k);
        }
    }

    for r in &profile.external_relays {
        if !r.enabled {
            continue;
        }
        if let Some(k) = norm_key(&r.public_key) {
            allowed.insert(k);
        }
    }

    if profile.participant_relay != ParticipantRelayMode::Off && is_reconnect {
        for r in participant_relays {
            if let Some(k) = norm_key(&r.public_key) {
                allowed.insert(k);
            }
        }
    }

    allowed
}

/// Strictly binds a local TCP auth token AND its authoritative TLS verification policy
/// (`PinSha256` vs `CaAndSni`) to a SINGLE enabled local externalRelay entry.
/// Matching name or publicKey on a different endpoint NEVER receives the local token,
/// and an invite's `tls_pin_sha256` must NEVER override a local entry's `CaAndSni` policy.
pub fn resolve_bound_tcp_token(
    profile: &NetworkProfile,
    tcp_endpoint: &str,
    public_key: Option<&str>,
    tls_verified: bool,
) -> Option<BoundTcpAuth> {
    if !tls_verified {
        return None;
    }
    let target_ep = tcp_endpoint.trim().to_ascii_lowercase();
    let target_pk = public_key.map(|s| s.to_ascii_lowercase());

    for entry in &profile.external_relays {
        if !entry.enabled {
            continue;
        }
        let Some(ref token) = entry.token else {
            continue;
        };
        if token.is_empty() {
            continue;
        }
        let Some(entry_ep) = norm_ep(&entry.tcp_endpoint) else {
            continue;
        };
        if entry_ep != target_ep {
            continue;
        }
        let entry_pk = norm_key(&entry.public_key);
        if entry_pk.is_some() && entry_pk != target_pk {
            continue;
        }

        let pin = norm_key(&entry.tls_pin_sha256);
        let tls_policy = if pin.is_some() {
            LocalTlsPolicy::PinSha256
        } else {
            LocalTlsPolicy::CaAndSni
        };

        return Some(BoundTcpAuth {
            alias: entry.name.clone(),
            token: token.clone(),
            tls_pin_sha256: pin,
            tls_policy,
        });
    }
    None
}

/// Ordered candidate list: 1. Invite relays -> 2. Enabled externalRelays by priority -> 3. Participant relays (reconnect only).
/// Preserves access to local UDP credentials (`has_local_token = true`) when an invite relay
/// also exists in enabled local `profile.external_relays`.
pub fn build_relay_candidates(
    invite_relays: &[InviteRelayHint],
    profile: &NetworkProfile,
    participant_relays: &[InviteRelayHint],
    is_reconnect: bool,
) -> Vec<RelayCandidate> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();

    let mut push_unique = |cand: RelayCandidate| {
        if cand.public_key.is_none() && cand.tcp_endpoint.is_none() {
            return;
        }
        let dedup = format!(
            "{}|{}",
            cand.public_key.as_deref().unwrap_or(""),
            cand.tcp_endpoint.as_deref().unwrap_or("")
        );
        if seen.insert(dedup) {
            out.push(cand);
        }
    };

    for (idx, r) in invite_relays.iter().enumerate() {
        let pk = norm_key(&r.public_key);
        let merged_local_token = pk
            .as_deref()
            .is_some_and(|k| has_local_udp_token(profile, k));

        push_unique(RelayCandidate {
            source: if r.is_host_role {
                RelayCandidateSource::Host
            } else {
                RelayCandidateSource::Invite
            },
            kind: if r.is_host_role {
                RelayCandidateKind::Peer
            } else {
                RelayCandidateKind::External
            },
            alias: format!("invite-{idx}"),
            public_key: pk,
            tcp_endpoint: norm_ep(&r.tcp_endpoint),
            tls_pin_sha256: norm_key(&r.tls_pin_sha256),
            guest_ticket: r.guest_ticket.clone(),
            has_local_token: merged_local_token,
        });
    }

    let mut local: Vec<(usize, &crate::config::ExternalRelay)> = profile
        .external_relays
        .iter()
        .enumerate()
        .filter(|(_, r)| r.enabled)
        .collect();
    local.sort_by_key(|(idx, r)| (r.priority, *idx));

    for (_, r) in local {
        push_unique(RelayCandidate {
            source: RelayCandidateSource::Config,
            kind: RelayCandidateKind::External,
            alias: r.name.clone(),
            public_key: norm_key(&r.public_key),
            tcp_endpoint: norm_ep(&r.tcp_endpoint),
            tls_pin_sha256: norm_key(&r.tls_pin_sha256),
            guest_ticket: None,
            has_local_token: r.token.as_deref().is_some_and(|t| !t.is_empty()),
        });
    }

    if profile.participant_relay != ParticipantRelayMode::Off && is_reconnect {
        for (idx, r) in participant_relays.iter().enumerate() {
            push_unique(RelayCandidate {
                source: RelayCandidateSource::Participant,
                kind: RelayCandidateKind::Peer,
                alias: format!("peer-{idx}"),
                public_key: norm_key(&r.public_key),
                tcp_endpoint: norm_ep(&r.tcp_endpoint),
                tls_pin_sha256: None,
                guest_ticket: None,
                has_local_token: false,
            });
        }
    }

    out
}

/// Builds candidate list directly from a decoded PV5 invite, preserving raw binary `guest_ticket`
/// bytes losslessly and attaching them ONLY to `relays[guest_ticket_relay_index]`.
pub fn build_relay_candidates_from_invite(
    invite: &crate::pv5::Pv5Invite,
    profile: &NetworkProfile,
    participant_relays: &[InviteRelayHint],
    is_reconnect: bool,
) -> Vec<RelayCandidate> {
    let hints: Vec<InviteRelayHint> = invite
        .relays
        .iter()
        .enumerate()
        .map(|(idx, r)| {
            let bound_ticket = match (&invite.guest_ticket, invite.guest_ticket_relay_index) {
                (Some(tkt), Some(target_idx)) if usize::from(target_idx) == idx => {
                    Some(tkt.clone())
                }
                _ => None,
            };
            InviteRelayHint {
                public_key: r
                    .public_key
                    .map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                tcp_endpoint: r.tcp_endpoint.clone(),
                tls_pin_sha256: r
                    .tls_pin_sha256
                    .map(|k| k.iter().map(|b| format!("{b:02x}")).collect::<String>()),
                guest_ticket: bound_ticket,
                is_host_role: r.is_host_role,
            }
        })
        .collect();

    build_relay_candidates(&hints, profile, participant_relays, is_reconnect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CapabilityProfile, ExternalRelay};
    use crate::pv5::{LocalIp, Pv5Invite, Pv5RelayHint};
    use std::net::Ipv4Addr;

    #[test]
    fn disabled_local_relay_is_excluded_from_allowlist_and_candidates() {
        let mut profile = NetworkProfile::default();
        let disabled_key = "11".repeat(32);
        let enabled_key = "22".repeat(32);
        profile.external_relays.push(ExternalRelay {
            name: "disabled-one".into(),
            public_key: Some(disabled_key.clone()),
            tcp_endpoint: Some("off.example.net:443".into()),
            token: Some("tok1".into()),
            priority: 1,
            tls_pin_sha256: None,
            enabled: false,
        });
        profile.external_relays.push(ExternalRelay {
            name: "enabled-one".into(),
            public_key: Some(enabled_key.clone()),
            tcp_endpoint: Some("on.example.net:443".into()),
            token: Some("tok2".into()),
            priority: 5,
            tls_pin_sha256: None,
            enabled: true,
        });

        let allow = build_relay_allowlist(&[], &profile, &[], false);
        assert!(!allow.contains(&disabled_key));
        assert!(allow.contains(&enabled_key));

        let cands = build_relay_candidates(&[], &profile, &[], false);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].alias, "enabled-one");
    }

    #[test]
    fn tcp_token_never_redirects_to_different_endpoint() {
        let mut profile = NetworkProfile::default();
        let pk = "33".repeat(32);
        profile.external_relays.push(ExternalRelay {
            name: "trusted".into(),
            public_key: Some(pk.clone()),
            tcp_endpoint: Some("trusted.example.net:443".into()),
            token: Some("SECRET_LOCAL_TOKEN".into()),
            priority: 10,
            tls_pin_sha256: None,
            enabled: true,
        });

        // Different endpoint with SAME publicKey -> must return None!
        assert!(resolve_bound_tcp_token(&profile, "evil.example.net:443", Some(&pk), true).is_none());
        // Unverified TLS -> must return None!
        assert!(resolve_bound_tcp_token(&profile, "trusted.example.net:443", Some(&pk), false).is_none());
        // Exact verified endpoint + key -> allowed with CaAndSni policy
        let bound = resolve_bound_tcp_token(&profile, "trusted.example.net:443", Some(&pk), true).unwrap();
        assert_eq!(bound.tls_policy, LocalTlsPolicy::CaAndSni);
        assert!(bound.tls_pin_sha256.is_none());
    }

    #[test]
    fn binary_non_utf8_guest_ticket_is_preserved_losslessly_and_base64url_encoded() {
        let raw_ticket: Vec<u8> = vec![
            0x01, 0x00, 0x80, 0xfe, 0xff, 0xc3, 0x28, 0xa0, 0xa1, 0xe2, 0x28, 0xa1,
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x81, 0x92, 0xa3, 0xb4, 0xc5,
            0xd6, 0xe7, 0xf8, 0x09, 0x1a, 0x2b,
            0xde, 0xad, 0xbe, 0xef, 0x00, 0xff, 0x80, 0x7f,
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88,
            0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01,
            0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09,
        ];
        assert_eq!(raw_ticket.len(), 62);

        let invite = Pv5Invite {
            local_ip: LocalIp::V4(Ipv4Addr::new(10, 0, 0, 5)),
            local_port: 51820,
            room_id: [0x11; 16],
            join_secret: [0x22; 32],
            cert_fingerprint: [0x33; 32],
            host_dht_public_key: [0x44; 32],
            capabilities: CapabilityProfile::default(),
            relays: vec![
                Pv5RelayHint {
                    public_key: None,
                    tcp_endpoint: Some("relay1.example.net:443".into()),
                    tls_pin_sha256: Some([0xaa; 32]),
                    is_host_role: false,
                },
                Pv5RelayHint {
                    public_key: None,
                    tcp_endpoint: Some("relay2.example.net:443".into()),
                    tls_pin_sha256: Some([0xbb; 32]),
                    is_host_role: false,
                },
            ],
            guest_ticket: Some(raw_ticket.clone()),
            guest_ticket_relay_index: Some(1),
        };

        let cands = build_relay_candidates_from_invite(&invite, &NetworkProfile::default(), &[], false);
        assert_eq!(cands.len(), 2);
        assert!(cands[0].guest_ticket.is_none());
        assert_eq!(cands[1].guest_ticket.as_deref(), Some(raw_ticket.as_slice()));
        let b64 = cands[1].guest_ticket_base64url().unwrap();
        assert!(!b64.contains('='));
        assert!(!b64.contains('+'));
        assert!(!b64.contains('/'));
        assert_eq!(b64.len(), 83); // 62 bytes -> 83 base64url chars
    }

    #[test]
    fn invite_relay_matching_local_enabled_entry_preserves_local_udp_token_flag() {
        let pk = "55".repeat(32);
        let mut profile = NetworkProfile::default();
        profile.external_relays.push(ExternalRelay {
            name: "my-udp-relay".into(),
            public_key: Some(pk.clone()),
            tcp_endpoint: None,
            token: Some("udp-local-secret".into()),
            priority: 1,
            tls_pin_sha256: None,
            enabled: true,
        });

        let hints = vec![InviteRelayHint {
            public_key: Some(pk.clone()),
            tcp_endpoint: None,
            tls_pin_sha256: None,
            guest_ticket: None,
            is_host_role: false,
        }];

        let cands = build_relay_candidates(&hints, &profile, &[], false);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].public_key.as_deref(), Some(pk.as_str()));
        assert!(cands[0].has_local_token);
    }
}
