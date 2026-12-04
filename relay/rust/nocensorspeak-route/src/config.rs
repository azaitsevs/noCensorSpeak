use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TransportPolicy {
    Auto,
    ForceRelay,
    TcpOnly,
}

impl Default for TransportPolicy {
    fn default() -> Self {
        Self::Auto
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ParticipantRelayMode {
    Off,
    Auto,
    On,
}

impl Default for ParticipantRelayMode {
    fn default() -> Self {
        Self::Off
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NatType {
    Unknown,
    Open,
    Cone,
    Symmetric,
    Blocked,
}

impl Default for NatType {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ipv6State {
    Unknown,
    Supported,
    Unsupported,
}

impl Default for Ipv6State {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ReachabilityState {
    Unknown,
    Reachable,
    Unreachable,
}

impl Default for ReachabilityState {
    fn default() -> Self {
        Self::Unknown
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CapabilityProfile {
    #[serde(default)]
    pub nat_type: NatType,
    #[serde(default)]
    pub ipv6: Ipv6State,
    #[serde(default)]
    pub udp_port_reachable: ReachabilityState,
    #[serde(default)]
    pub tcp443_reachable: ReachabilityState,
}

fn default_true() -> bool {
    true
}

fn default_probe_timeout_ms() -> u64 {
    2500
}

fn default_total_budget_ms() -> u64 {
    32000
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ExternalRelay {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub priority: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_pin_sha256: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

/// Redacted Debug implementation guarantees tokens and full keys never leak into logs.
impl std::fmt::Debug for ExternalRelay {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalRelay")
            .field("name", &self.name)
            .field("has_public_key", &self.public_key.is_some())
            .field("tcp_endpoint", &self.tcp_endpoint)
            .field("has_token", &self.token.is_some())
            .field("priority", &self.priority)
            .field("enabled", &self.enabled)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkProfile {
    pub version: u32,
    pub transport_policy: TransportPolicy,
    pub dht_bootstrap: Vec<String>,
    pub participant_relay: ParticipantRelayMode,
    pub relay_start_delay_ms: u64,
    pub direct_timeout_ms: u64,
    pub relay_timeout_ms: u64,
    pub retry_count: u8,
    pub upgrade_interval_ms: u64,
    pub voice_max_latency_ms: u64,
    #[serde(default = "default_probe_timeout_ms")]
    pub probe_timeout_ms: u64,
    #[serde(default = "default_total_budget_ms")]
    pub total_connect_budget_ms: u64,
    #[serde(default)]
    pub capabilities: CapabilityProfile,
    pub external_relays: Vec<ExternalRelay>,
}

impl Default for NetworkProfile {
    fn default() -> Self {
        Self {
            version: 1,
            transport_policy: TransportPolicy::Auto,
            dht_bootstrap: Vec::new(),
            participant_relay: ParticipantRelayMode::Off,
            relay_start_delay_ms: 3500,
            direct_timeout_ms: 18000,
            relay_timeout_ms: 10000,
            retry_count: 2,
            upgrade_interval_ms: 45000,
            voice_max_latency_ms: 150,
            probe_timeout_ms: 2500,
            total_connect_budget_ms: 32000,
            capabilities: CapabilityProfile::default(),
            external_relays: Vec::new(),
        }
    }
}

#[derive(Debug, Error)]
pub enum ProfileError {
    #[error("I/O error reading profile: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON parse error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Validation error: {0}")]
    Validation(String),
}

pub fn is_valid_hex32(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn is_valid_host_port(s: &str) -> bool {
    if s.len() < 3 || s.len() > 261 {
        return false;
    }
    let Some((host, port_str)) = s.rsplit_once(':') else {
        return false;
    };
    if host.is_empty() || port_str.is_empty() || port_str.starts_with('0') {
        return false;
    }
    let Ok(port) = port_str.parse::<u16>() else {
        return false;
    };
    if port == 0 {
        return false;
    }
    if host.starts_with('[') && host.ends_with(']') {
        let inner = &host[1..host.len() - 1];
        !inner.is_empty() && inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
    } else {
        host.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    }
}

impl NetworkProfile {
    pub fn from_json_str(json: &str) -> Result<Self, ProfileError> {
        let profile: Self = serde_json::from_str(json)?;
        profile.validate()?;
        Ok(profile)
    }

    pub fn load_from_path(path: impl AsRef<Path>) -> Result<Self, ProfileError> {
        let text = std::fs::read_to_string(path)?;
        Self::from_json_str(&text)
    }

    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.version != 1 {
            return Err(ProfileError::Validation("version must be 1".into()));
        }
        if !(3000..=60000).contains(&self.relay_start_delay_ms) {
            return Err(ProfileError::Validation(
                "relayStartDelayMs must be in 3000..=60000".into(),
            ));
        }
        if !(5000..=120000).contains(&self.direct_timeout_ms) {
            return Err(ProfileError::Validation(
                "directTimeoutMs must be in 5000..=120000".into(),
            ));
        }
        if self.direct_timeout_ms <= self.relay_start_delay_ms {
            return Err(ProfileError::Validation(
                "directTimeoutMs must be strictly greater than relayStartDelayMs".into(),
            ));
        }
        if !(3500..=60000).contains(&self.relay_timeout_ms) {
            return Err(ProfileError::Validation(
                "relayTimeoutMs must be in 3500..=60000".into(),
            ));
        }
        if self.retry_count > 10 {
            return Err(ProfileError::Validation("retryCount must be <= 10".into()));
        }
        if !(10000..=600000).contains(&self.upgrade_interval_ms) {
            return Err(ProfileError::Validation(
                "upgradeIntervalMs must be in 10000..=600000".into(),
            ));
        }
        if !(40..=500).contains(&self.voice_max_latency_ms) {
            return Err(ProfileError::Validation(
                "voiceMaxLatencyMs must be in 40..=500".into(),
            ));
        }
        if !(1000..=15000).contains(&self.probe_timeout_ms) {
            return Err(ProfileError::Validation(
                "probeTimeoutMs must be in 1000..=15000".into(),
            ));
        }
        if !(10000..=120000).contains(&self.total_connect_budget_ms) {
            return Err(ProfileError::Validation(
                "totalConnectBudgetMs must be in 10000..=120000".into(),
            ));
        }
        for (idx, entry) in self.dht_bootstrap.iter().enumerate() {
            if !is_valid_host_port(entry) {
                return Err(ProfileError::Validation(format!(
                    "dhtBootstrap[{idx}] invalid host:port"
                )));
            }
        }
        if self.external_relays.len() > 32 {
            return Err(ProfileError::Validation(
                "externalRelays max 32 entries".into(),
            ));
        }
        let mut names = HashSet::new();
        for (idx, relay) in self.external_relays.iter().enumerate() {
            if relay.name.is_empty()
                || relay.name.len() > 64
                || !relay
                    .name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b' '))
            {
                return Err(ProfileError::Validation(format!(
                    "externalRelays[{idx}].name invalid"
                )));
            }
            if !names.insert(relay.name.to_lowercase()) {
                return Err(ProfileError::Validation(format!(
                    "externalRelays[{idx}].name duplicate"
                )));
            }
            if relay.priority > 1000 {
                return Err(ProfileError::Validation(format!(
                    "externalRelays[{idx}].priority must be <= 1000"
                )));
            }
            if relay.public_key.is_none() && relay.tcp_endpoint.is_none() {
                return Err(ProfileError::Validation(format!(
                    "externalRelays[{idx}] requires publicKey or tcpEndpoint"
                )));
            }
            if let Some(ref pk) = relay.public_key {
                if !is_valid_hex32(pk) {
                    return Err(ProfileError::Validation(format!(
                        "externalRelays[{idx}].publicKey must be 64 hex chars"
                    )));
                }
            }
            if let Some(ref ep) = relay.tcp_endpoint {
                if !is_valid_host_port(ep) {
                    return Err(ProfileError::Validation(format!(
                        "externalRelays[{idx}].tcpEndpoint invalid host:port"
                    )));
                }
            }
            if let Some(ref pin) = relay.tls_pin_sha256 {
                if !is_valid_hex32(pin) {
                    return Err(ProfileError::Validation(format!(
                        "externalRelays[{idx}].tlsPinSha256 must be 64 hex chars"
                    )));
                }
            }
            if let Some(ref tok) = relay.token {
                if tok.len() > 512 {
                    return Err(ProfileError::Validation(format!(
                        "externalRelays[{idx}].token exceeds 512 chars"
                    )));
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_profile_validates_with_empty_external_relays() {
        let profile = NetworkProfile::default();
        assert!(profile.validate().is_ok());
        assert!(profile.external_relays.is_empty());
        assert_eq!(profile.participant_relay, ParticipantRelayMode::Off);
    }

    #[test]
    fn rejects_direct_timeout_not_greater_than_relay_delay() {
        let mut p = NetworkProfile::default();
        p.relay_start_delay_ms = 5000;
        p.direct_timeout_ms = 5000;
        assert!(p.validate().is_err());
    }

    #[test]
    fn debug_format_never_exposes_token_or_key() {
        let relay = ExternalRelay {
            name: "eu-1".into(),
            public_key: Some("aa".repeat(32)),
            tcp_endpoint: Some("relay.example.net:443".into()),
            token: Some("SUPER_SECRET_TOKEN_XYZ".into()),
            priority: 10,
            tls_pin_sha256: None,
            enabled: true,
        };
        let rendered = format!("{relay:?}");
        assert!(!rendered.contains("SUPER_SECRET_TOKEN_XYZ"));
        assert!(!rendered.contains(&"aa".repeat(32)));
    }

    #[test]
    fn serde_roundtrip_omits_none_optional_fields_for_js_validator_compatibility() {
        let raw = include_str!("../../../config/network-profile.external-relay.example.json");
        let parsed = NetworkProfile::from_json_str(raw).expect("example profile must parse");
        let serialized = serde_json::to_string(&parsed).expect("serialize profile");

        // Absent Option<String> fields MUST NOT serialize as `null` when passed over IPC to Node!
        assert!(!serialized.contains(":null"), "serialized profile must not contain null optional fields: {serialized}");

        let reparsed = NetworkProfile::from_json_str(&serialized).expect("round-trip must validate");
        assert_eq!(parsed, reparsed);
        assert_eq!(reparsed.external_relays.len(), 2);
        assert!(reparsed.external_relays[0].tls_pin_sha256.is_none());
        assert!(reparsed.external_relays[1].public_key.is_none());
    }
}
