use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RouteStatus {
    DirectConnecting,
    RelayConnecting,
    ConnectedDirect,
    ConnectedRelayPeer,
    ConnectedRelayExternal,
    Upgrading,
    ErrNoRoute,
    ErrRelayAuth,
    ErrRelayLimit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportChannelKind {
    Direct,
    UdpBlindRelay,
    TcpTls443,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteKind {
    Direct,
    RelayPeer,
    RelayExternal(TransportChannelKind),
    Upgrading,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteErrorCode {
    ErrNoRoute,
    ErrRelayAuth,
    ErrRelayLimit,
}

/// Adapter event hint that maps route status to a client event independently of the core types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoCensorSpeakEventHint {
    Connecting(&'static str),
    Reconnecting(&'static str),
    Route(RouteKind),
    Error(RouteErrorCode),
}

/// Explicitly separates underlying transport readiness from application-level room join (Control::Join).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionPhase {
    pub transport_status: RouteStatus,
    pub transport_ready: bool,
    pub room_joined: bool,
}

impl RouteStatus {
    pub fn as_code(self) -> &'static str {
        match self {
            Self::DirectConnecting => "DIRECT_CONNECTING",
            Self::RelayConnecting => "RELAY_CONNECTING",
            Self::ConnectedDirect => "CONNECTED_DIRECT",
            Self::ConnectedRelayPeer => "CONNECTED_RELAY_PEER",
            Self::ConnectedRelayExternal => "CONNECTED_RELAY_EXTERNAL",
            Self::Upgrading => "UPGRADING",
            Self::ErrNoRoute => "ERR_NO_ROUTE",
            Self::ErrRelayAuth => "ERR_RELAY_AUTH",
            Self::ErrRelayLimit => "ERR_RELAY_LIMIT",
        }
    }

    pub fn is_transport_ready(self) -> bool {
        matches!(
            self,
            Self::ConnectedDirect
                | Self::ConnectedRelayPeer
                | Self::ConnectedRelayExternal
                | Self::Upgrading
        )
    }

    pub fn to_nocensorspeak_event(
        self,
        is_reconnecting: bool,
        external_channel: TransportChannelKind,
    ) -> NoCensorSpeakEventHint {
        match self {
            Self::DirectConnecting => {
                if is_reconnecting {
                    NoCensorSpeakEventHint::Reconnecting("direct_connecting")
                } else {
                    NoCensorSpeakEventHint::Connecting("direct_connecting")
                }
            }
            Self::RelayConnecting => {
                if is_reconnecting {
                    NoCensorSpeakEventHint::Reconnecting("relay_connecting")
                } else {
                    NoCensorSpeakEventHint::Connecting("relay_connecting")
                }
            }
            Self::ConnectedDirect => NoCensorSpeakEventHint::Route(RouteKind::Direct),
            Self::ConnectedRelayPeer => NoCensorSpeakEventHint::Route(RouteKind::RelayPeer),
            Self::ConnectedRelayExternal => {
                NoCensorSpeakEventHint::Route(RouteKind::RelayExternal(external_channel))
            }
            Self::Upgrading => NoCensorSpeakEventHint::Route(RouteKind::Upgrading),
            Self::ErrNoRoute => NoCensorSpeakEventHint::Error(RouteErrorCode::ErrNoRoute),
            Self::ErrRelayAuth => NoCensorSpeakEventHint::Error(RouteErrorCode::ErrRelayAuth),
            Self::ErrRelayLimit => NoCensorSpeakEventHint::Error(RouteErrorCode::ErrRelayLimit),
        }
    }
}

impl fmt::Display for RouteStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_code())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_all_nine_statuses_cleanly() {
        let all = [
            RouteStatus::DirectConnecting,
            RouteStatus::RelayConnecting,
            RouteStatus::ConnectedDirect,
            RouteStatus::ConnectedRelayPeer,
            RouteStatus::ConnectedRelayExternal,
            RouteStatus::Upgrading,
            RouteStatus::ErrNoRoute,
            RouteStatus::ErrRelayAuth,
            RouteStatus::ErrRelayLimit,
        ];
        assert_eq!(all.len(), 9);
        for st in all {
            assert!(!st.as_code().is_empty());
            let _ = st.to_nocensorspeak_event(false, TransportChannelKind::UdpBlindRelay);
        }
        assert!(RouteStatus::ConnectedDirect.is_transport_ready());
        assert!(!RouteStatus::DirectConnecting.is_transport_ready());
        assert!(!RouteStatus::ErrNoRoute.is_transport_ready());
    }
}
