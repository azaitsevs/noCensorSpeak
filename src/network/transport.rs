use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};
use std::time::Duration;

use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn::{
    ClientConfig, Connection, Endpoint, EndpointConfig, ServerConfig, TokioRuntime, TransportConfig,
};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{self, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{CertificateError, DigitallySignedStruct, Error, SignatureScheme};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use subtle::ConstantTimeEq;

use crate::game_proxy::MAX_DATA_STREAMS;

use super::invite::checked_address;
use super::nat::public_address;

pub(super) const SERVER_NAME: &str = "nocensorspeak.local";
const ALPN: &[u8] = b"nocensorspeak-voice/1";
const CHAT_ALPN: &[u8] = b"nocensorspeak-voice/1+chat";

const HISTORY_ALPN: &[u8] = b"nocensorspeak-voice/1+history";

// Keep the original protocol available for voice-only peers.
const ROOM_PROTOCOLS: &[&[u8]] = &[HISTORY_ALPN, CHAT_ALPN, ALPN];

fn negotiated(connection: &Connection, protocol: &[u8]) -> bool {
    connection
        .handshake_data()
        .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
        .is_some_and(|data| data.protocol.as_deref() == Some(protocol))
}

pub(super) fn supports_history(connection: &Connection) -> bool {
    negotiated(connection, HISTORY_ALPN)
}

pub(super) fn supports_chat(connection: &Connection) -> bool {
    supports_history(connection) || negotiated(connection, CHAT_ALPN)
}

const TLS_SETUP: &str = "Не удалось настроить защищённое соединение";
const BIND_ERROR: &str = "Не удалось открыть UDP-порт";
const GAME_RECEIVE_WINDOW: u32 = 512 * 1024;
const GAME_SEND_WINDOW: u64 = 256 * 1024;
const IDLE_TIMEOUT_MS: u32 = 12_000;
#[cfg(windows)]
const RELAY_IDLE_TIMEOUT_MS: u32 = 130_000;
#[cfg(windows)]
pub(super) const TCP_ONLY_ADDRESS: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);

pub(super) fn server_config() -> Result<(ServerConfig, [u8; 32]), String> {
    server_config_with_idle_timeout(IDLE_TIMEOUT_MS, ROOM_PROTOCOLS)
}

#[cfg(windows)]
pub(super) fn relay_server_config() -> Result<(ServerConfig, [u8; 32]), String> {
    server_config_with_idle_timeout(RELAY_IDLE_TIMEOUT_MS, ROOM_PROTOCOLS)
}

fn server_config_with_idle_timeout(
    idle_timeout_ms: u32,
    protocols: &[&[u8]],
) -> Result<(ServerConfig, [u8; 32]), String> {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec![SERVER_NAME.to_owned()])
            .map_err(|_| "Не удалось создать сертификат комнаты")?;
    let fingerprint = Sha256::digest(cert.der().as_ref()).into();
    let key = PrivatePkcs8KeyDer::from(key_pair.serialize_der());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TLS_SETUP)?
        .with_no_client_auth()
        .with_single_cert(vec![cert.der().clone()], key.into())
        .map_err(|_| TLS_SETUP)?;
    tls.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    tls.max_early_data_size = 0;
    tls.send_tls13_tickets = 0;
    let mut config = ServerConfig::with_crypto(Arc::new(
        QuicServerConfig::try_from(tls).map_err(|_| TLS_SETUP)?,
    ));
    config
        .transport_config(transport(1, idle_timeout_ms))
        .max_incoming(32)
        .incoming_buffer_size(4096)
        .incoming_buffer_size_total(64 * 1024);
    Ok((config, fingerprint))
}

pub(super) fn client_config(
    fingerprint: [u8; 32],
    authentication_failed: Arc<AtomicBool>,
) -> Result<ClientConfig, String> {
    client_config_with_idle_timeout(
        fingerprint,
        authentication_failed,
        IDLE_TIMEOUT_MS,
        ROOM_PROTOCOLS,
    )
}

#[cfg(windows)]
pub(super) fn relay_client_config(
    fingerprint: [u8; 32],
    authentication_failed: Arc<AtomicBool>,
) -> Result<ClientConfig, String> {
    client_config_with_idle_timeout(
        fingerprint,
        authentication_failed,
        RELAY_IDLE_TIMEOUT_MS,
        ROOM_PROTOCOLS,
    )
}

fn client_config_with_idle_timeout(
    fingerprint: [u8; 32],
    authentication_failed: Arc<AtomicBool>,
    idle_timeout_ms: u32,
    protocols: &[&[u8]],
) -> Result<ClientConfig, String> {
    let provider = provider();
    let verifier = PinnedCertificate {
        fingerprint,
        provider: provider.clone(),
        authentication_failed,
    };
    let mut tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| TLS_SETUP)?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(verifier))
        .with_no_client_auth();
    tls.alpn_protocols = protocols.iter().map(|p| p.to_vec()).collect();
    tls.enable_early_data = false;
    tls.resumption = rustls::client::Resumption::disabled();
    let mut config = ClientConfig::new(Arc::new(
        QuicClientConfig::try_from(tls).map_err(|_| TLS_SETUP)?,
    ));
    config.transport_config(transport(0, idle_timeout_ms));
    Ok(config)
}

fn provider() -> Arc<CryptoProvider> {
    Arc::new(crypto::ring::default_provider())
}

pub(super) fn enable_game_streams(connection: &Connection, host: bool) {
    connection.set_receive_window(GAME_RECEIVE_WINDOW.into());
    connection.set_send_window(GAME_SEND_WINDOW);
    if host {
        // Game data streams, one game watcher and the room control stream.
        connection.set_max_concurrent_bi_streams((MAX_DATA_STREAMS as u32 + 2).into());
    }
}

fn transport(incoming_streams: u32, idle_timeout_ms: u32) -> Arc<TransportConfig> {
    let mut transport = TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(incoming_streams.into())
        .max_concurrent_uni_streams(0_u32.into())
        .stream_receive_window((64 * 1024_u32).into())
        // Keep the aggregate window small until the voice room admits the peer.
        .receive_window(4096_u32.into())
        .send_window(16 * 1024)
        .crypto_buffer_size(8 * 1024)
        .datagram_receive_buffer_size(Some(8 * 1024))
        .datagram_send_buffer_size(4 * 1024)
        .allow_spin(false)
        .keep_alive_interval(Some(Duration::from_secs(3)))
        .max_idle_timeout(Some(quinn::VarInt::from_u32(idle_timeout_ms).into()));
    Arc::new(transport)
}

#[derive(Debug)]
struct PinnedCertificate {
    fingerprint: [u8; 32],
    provider: Arc<CryptoProvider>,
    authentication_failed: Arc<AtomicBool>,
}

impl ServerCertVerifier for PinnedCertificate {
    fn verify_server_cert(
        &self,
        certificate: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let actual = Sha256::digest(certificate.as_ref());
        if bool::from(actual[..].ct_eq(&self.fingerprint)) {
            return Ok(ServerCertVerified::assertion());
        }
        self.authentication_failed.store(true, Ordering::Relaxed);
        Err(Error::InvalidCertificate(
            CertificateError::ApplicationVerificationFailure,
        ))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        let result = crypto::verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        );
        if result.is_err() {
            self.authentication_failed.store(true, Ordering::Relaxed);
        }
        result
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub(super) struct HostEndpoint {
    pub(super) endpoint: Endpoint,
    pub(super) advertised: SocketAddr,
    pub(super) public_addresses: Vec<SocketAddr>,
    pub(super) supports_ipv4: bool,
}

pub(super) fn host_endpoint(
    config: ServerConfig,
    port: u16,
    external: Option<SocketAddr>,
    prefer_public: bool,
    loopback_only: bool,
) -> Result<HostEndpoint, String> {
    let interfaces: Vec<_> = if external.is_none() && !loopback_only {
        if_addrs::get_if_addrs()
            .unwrap_or_default()
            .into_iter()
            .filter(|interface| !interface.is_loopback())
            .map(|interface| (interface.is_oper_up(), interface.ip().to_canonical()))
            .collect()
    } else {
        Vec::new()
    };
    let prefer_ipv6 = prefer_public
        && active_public_ip(&interfaces, false).is_none()
        && active_public_ip(&interfaces, true).is_some();
    let bind = |port| {
        if loopback_only {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).map(|socket| (socket, false))
        } else {
            bind_host(port, external, prefer_ipv6)
        }
    };
    let mut bound = bind(port);
    if port != 0
        && external.is_none()
        && bound
            .as_ref()
            .is_err_and(|err| err.kind() == io::ErrorKind::AddrInUse)
    {
        bound = bind(0);
    }
    let (socket, dual) = bound.map_err(|_| BIND_ERROR)?;
    socket.set_nonblocking(true).map_err(|_| BIND_ERROR)?;
    let local = socket.local_addr().map_err(|_| BIND_ERROR)?;
    let (advertised, public_addresses) = match external {
        Some(address) if dual || address.is_ipv6() == local.is_ipv6() => (address, Vec::new()),
        Some(_) => return Err(BIND_ERROR.into()),
        None => select_addresses(local, dual, &interfaces, prefer_public),
    };
    let endpoint = Endpoint::new(
        EndpointConfig::default(),
        Some(config),
        socket,
        Arc::new(TokioRuntime),
    )
    .map_err(|_| BIND_ERROR)?;
    Ok(HostEndpoint {
        endpoint,
        advertised,
        public_addresses,
        supports_ipv4: dual || local.is_ipv4(),
    })
}

pub(super) fn client_endpoint(address: SocketAddr) -> Result<Endpoint, String> {
    let local = if address.is_ipv4() {
        SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0)
    } else {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    };
    Endpoint::client(local).map_err(|_| "Не удалось открыть сетевое соединение".into())
}

fn bind_host(
    port: u16,
    external: Option<SocketAddr>,
    prefer_ipv6: bool,
) -> io::Result<(UdpSocket, bool)> {
    let v6_address = SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), port);
    let bind_ipv6 = |only_v6| -> io::Result<(UdpSocket, bool)> {
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP))?;
        if socket.only_v6().ok() != Some(only_v6) {
            socket.set_only_v6(only_v6)?;
        }
        socket.bind(&v6_address.into())?;
        Ok((socket.into(), !only_v6))
    };
    let bind_single = |ipv6| {
        if ipv6 {
            bind_ipv6(true)
        } else {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, port)).map(|socket| (socket, false))
        }
    };
    match bind_ipv6(false) {
        Ok(bound) => Ok(bound),
        Err(error) if external.is_none() && error.kind() == io::ErrorKind::AddrInUse => Err(error),
        Err(_) => match external {
            Some(address) => bind_single(address.is_ipv6()),
            None => bind_single(prefer_ipv6).or_else(|error| {
                bind_single(!prefer_ipv6).map_err(|fallback| {
                    if fallback.kind() == io::ErrorKind::AddrInUse {
                        fallback
                    } else {
                        error
                    }
                })
            }),
        },
    }
}

pub(super) fn public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => public_address(ip),
        IpAddr::V6(ip) => {
            let [first, second, third, ..] = ip.segments();
            // Use global unicast space, excluding special-purpose, obsolete, and documentation blocks.
            (0x2000..=0x3fff).contains(&first)
                && !matches!(
                    (first, second, third),
                    (0x2001, 0..=0x01ff | 0x0db8, _)
                        | (0x2002 | 0x3ffe, _, _)
                        | (0x2620, 0x004f, 0x8000)
                        | (0x3fff, 0..=0x0fff, _)
                )
        }
    }
}

fn active_public_ip(interfaces: &[(bool, IpAddr)], ipv6: bool) -> Option<IpAddr> {
    interfaces
        .iter()
        .find_map(|&(active, ip)| (active && ip.is_ipv6() == ipv6 && public_ip(ip)).then_some(ip))
}

fn select_addresses(
    local: SocketAddr,
    dual: bool,
    interfaces: &[(bool, IpAddr)],
    prefer_public: bool,
) -> (SocketAddr, Vec<SocketAddr>) {
    let supports_family = |ipv6| dual || ipv6 == local.is_ipv6();
    let public_addresses: Vec<_> = [false, true]
        .into_iter()
        .filter(|&ipv6| prefer_public && supports_family(ipv6))
        .filter_map(|ipv6| active_public_ip(interfaces, ipv6))
        .map(|ip| SocketAddr::new(ip, local.port()))
        .collect();
    if let Some(&advertised) = public_addresses.first() {
        return (advertised, public_addresses);
    }

    let advertised = interfaces
        .iter()
        .filter(|&&(active, ip)| {
            supports_family(ip.is_ipv6()) && (active || !prefer_public || !public_ip(ip))
        })
        .filter_map(|&(active, ip)| {
            Some((active, checked_address(SocketAddr::new(ip, local.port()))?))
        })
        .min_by_key(|(active, address)| {
            let private = match address.ip() {
                IpAddr::V4(ip) => ip.is_private(),
                IpAddr::V6(ip) => ip.is_unique_local(),
            };
            let preference = match address.ip() {
                IpAddr::V4(ip) if !ip.is_link_local() => 0,
                IpAddr::V6(_) => 1,
                IpAddr::V4(_) => 2,
            };
            (!active, !private, preference)
        })
        .map(|(_, address)| address)
        .unwrap_or_else(|| {
            let ip = if dual || local.is_ipv4() {
                IpAddr::V4(Ipv4Addr::LOCALHOST)
            } else {
                IpAddr::V6(Ipv6Addr::LOCALHOST)
            };
            SocketAddr::new(ip, local.port())
        });
    (advertised, public_addresses)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn chat_requires_both_peers_and_legacy_voice_still_connects() {
        let legacy: &[&[u8]] = &[ALPN];
        let live_only: &[&[u8]] = &[CHAT_ALPN, ALPN];
        for (host, guest, chat, history) in [
            (ROOM_PROTOCOLS, legacy, false, false),
            (legacy, ROOM_PROTOCOLS, false, false),
            (live_only, ROOM_PROTOCOLS, true, false),
            (ROOM_PROTOCOLS, live_only, true, false),
            (ROOM_PROTOCOLS, ROOM_PROTOCOLS, true, true),
        ] {
            let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
            let (server_config, pin) =
                server_config_with_idle_timeout(IDLE_TIMEOUT_MS, host).unwrap();
            let server = Endpoint::server(server_config, local).unwrap();
            let client = Endpoint::client(local).unwrap();
            let config = client_config_with_idle_timeout(
                pin,
                Arc::new(AtomicBool::new(false)),
                IDLE_TIMEOUT_MS,
                guest,
            )
            .unwrap();
            let dial = client
                .connect_with(config, server.local_addr().unwrap(), SERVER_NAME)
                .unwrap();
            let (a, b) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(dial, async { server.accept().await.unwrap().await })
            })
            .await
            .unwrap();
            for peer in [a.unwrap(), b.unwrap()] {
                assert_eq!(supports_chat(&peer), chat);
                assert_eq!(supports_history(&peer), history);
            }
        }
    }

    #[test]
    fn recognizes_direct_public_address_ranges() {
        for ip in [
            "93.184.216.34",
            "::ffff:93.184.216.34",
            "2001:200::1",
            "2606::1",
        ] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in [
            "100.64.1.2",
            "192.168.0.1",
            "::1",
            "::ffff:192.168.0.1",
            "64:ff9b::5db8:d822",
            "2001::1",
            "2001:2::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002::1",
            "2620:4f:8000::1",
            "3ffe::1",
            "3fff:fff::1",
            "fd12::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn selects_public_routes_for_automatic_hosting_and_private_lan_for_local_hosting() {
        let interfaces = [
            (false, "93.184.216.32".parse().unwrap()),
            (true, "8.8.4.4".parse().unwrap()),
            (true, "10.0.0.1".parse().unwrap()),
            (true, "2606::1".parse().unwrap()),
            (true, "93.184.216.34".parse().unwrap()),
        ];
        let local = "[::]:40001".parse().unwrap();
        let (advertised, direct) = select_addresses(local, true, &interfaces, true);
        assert_eq!(advertised, "8.8.4.4:40001".parse().unwrap());
        assert_eq!(direct, [advertised, "[2606::1]:40001".parse().unwrap()]);

        let (advertised, direct) = select_addresses(local, true, &interfaces, false);
        assert_eq!(advertised, "10.0.0.1:40001".parse().unwrap());
        assert!(direct.is_empty());
    }

    #[test]
    fn automatic_advertising_respects_bound_socket_family() {
        let interfaces = [
            (true, "192.168.1.2".parse().unwrap()),
            (true, "2606::1".parse().unwrap()),
        ];
        let (advertised, direct) =
            select_addresses("[::]:40001".parse().unwrap(), false, &interfaces, true);
        assert_eq!(advertised, "[2606::1]:40001".parse().unwrap());
        assert_eq!(direct, [advertised]);

        let (advertised, direct) =
            select_addresses("0.0.0.0:40001".parse().unwrap(), false, &interfaces, true);
        assert_eq!(advertised, "192.168.1.2:40001".parse().unwrap());
        assert!(direct.is_empty());
    }

    #[test]
    fn automatic_advertising_ignores_inactive_public_interfaces() {
        let interfaces = [(false, "93.184.216.34".parse().unwrap())];
        let (advertised, direct) =
            select_addresses("[::]:40001".parse().unwrap(), true, &interfaces, true);
        assert_eq!(advertised, "127.0.0.1:40001".parse().unwrap());
        assert!(direct.is_empty());
    }
}
