use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use nocensorspeak_route::{
    ExternalRelay, NetworkProfile, RouteStatus, TransportChannelKind, TransportPolicy,
};
use sha2::{Digest, Sha256};
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::process::{ChildStdin, Command, Stdio};

fn pem(label: &str, der: &[u8]) -> String {
    let mut result = format!("-----BEGIN {label}-----\n");
    for chunk in STANDARD.encode(der).as_bytes().chunks(64) {
        result.push_str(std::str::from_utf8(chunk).unwrap());
        result.push('\n');
    }
    result.push_str(&format!("-----END {label}-----\n"));
    result
}

fn wait_for<T>(network: &Network, mut select: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(50);
    loop {
        let event = network
            .events
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .expect("network event timed out");
        if let Event::Closed(reason) = &event {
            panic!("network closed: {reason}");
        }
        if let Some(result) = select(event) {
            return result;
        }
    }
}

struct TestRelay {
    input: ChildStdin,
    output: Receiver<String>,
    config: ExternalRelay,
    _process: overlay::Process,
}

impl TestRelay {
    fn start() -> Self {
        let rcgen::CertifiedKey { cert, key_pair } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let tls_pin = format!("{:x}", Sha256::digest(cert.der().as_ref()));
        let token = STANDARD.encode(invite::random::<32>().unwrap());
        let mut process = overlay::Process(
            Command::new("tools/node-win-x64/node.exe")
                .arg("relay/tests/app-relay-fixture.cjs")
                .creation_flags(0x08000000)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let stdout = process.0.stdout.take().unwrap();
        let (tx, output) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        let mut input = process.0.stdin.take().unwrap();
        writeln!(
            input,
            "{}",
            serde_json::json!({
                "key": pem("PRIVATE KEY", &key_pair.serialize_der()),
                "cert": pem("CERTIFICATE", cert.der().as_ref()),
                "token": token,
            })
        )
        .unwrap();
        let port = output
            .recv_timeout(Duration::from_secs(8))
            .expect("relay address")
            .parse::<u16>()
            .unwrap();
        let config = ExternalRelay {
            name: "local test".into(),
            tcp_endpoint: Some(format!("127.0.0.1:{port}")),
            public_key: None,
            tls_pin_sha256: Some(tls_pin),
            token: Some(token),
            priority: 1,
            enabled: true,
        };
        Self {
            input,
            output,
            config,
            _process: process,
        }
    }

    fn command(&mut self, command: &str) -> String {
        writeln!(self.input, "{command}").unwrap();
        self.output
            .recv_timeout(Duration::from_secs(8))
            .expect("relay response")
    }
}

fn wait_for_tls_admission(guest: &Network) -> u64 {
    let mut tls_route = false;
    let id = wait_for(guest, |event| match event {
        Event::GuestRoute(
            RouteStatus::ConnectedRelayExternal,
            Some(TransportChannelKind::TcpTls443),
        ) => {
            tls_route = true;
            None
        }
        Event::Ready { own_id, .. } => Some(own_id),
        _ => None,
    });
    assert!(tls_route, "guest bypassed the TLS relay");
    id
}

#[test]
fn pv5_invitation_joins_with_ticket_and_keeps_game_stream_after_tls_drop() {
    let mut relay = TestRelay::start();
    let host_profile = NetworkProfile {
        transport_policy: TransportPolicy::TcpOnly,
        external_relays: vec![relay.config.clone()],
        ..NetworkProfile::default()
    };
    host_profile.validate().unwrap();
    relay_profile::TEST_PROFILE.set(Some(host_profile));
    let host = Network::host_without_mapping("Хост".into(), 0).unwrap();
    let (host_id, key) = wait_for(&host, |e| match e {
        Event::Ready {
            invite: Some(key),
            own_id,
        } => {
            assert!(
                key.starts_with("PV5:"),
                "restricted host published an unexpected invitation format"
            );
            Some((own_id, key))
        }
        _ => None,
    });
    let decoded = Invite::parse(&key).unwrap().pv5().unwrap();
    assert!(decoded.guest_ticket.is_some());
    assert!(!key.contains(relay.config.token.as_deref().unwrap()));
    relay_profile::TEST_PROFILE.set(Some(NetworkProfile {
        dht_bootstrap: vec!["127.0.0.1:9".into()],
        ..NetworkProfile::default()
    }));
    let guest = Network::join("Гость".into(), key).unwrap();
    relay_profile::TEST_PROFILE.set(None);
    let guest_id = wait_for_tls_admission(&guest);

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    host.share_game(Some(listener.local_addr().unwrap().port()));
    let GameStatus::Available(proxy) = game_status(&guest) else {
        panic!("missing game proxy");
    };
    let mut client = TcpStream::connect_timeout(&proxy.into(), TEST_WAIT).unwrap();
    client.set_read_timeout(Some(TEST_WAIT)).unwrap();
    client.write_all(b"1").unwrap();
    let mut server = accept_game_tcp(&listener);
    server.set_read_timeout(Some(TEST_WAIT)).unwrap();
    let mut byte = [0];
    server.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"1");
    let seconds = std::env::var("NOCENSORSPEAK_RELAY_TEST_SECONDS")
        .map(|value| value.parse::<u32>().unwrap())
        .unwrap_or(4);
    assert!((4..=86400).contains(&seconds));
    let peers = [(host, host_id), (guest, guest_id)];
    let drop_frame = seconds * 25;
    let mut exchanges = 0;
    opus_load(&peers, seconds, |seq| {
        if seq == drop_frame {
            assert_eq!(relay.command("drop"), "dropped");
        } else if seq % 50 == 0 {
            let message = seq.to_be_bytes();
            client.write_all(&message).unwrap();
            let mut reply = [0; 4];
            server.read_exact(&mut reply).unwrap();
            assert_eq!(reply, message);
            server.write_all(&reply).unwrap();
            client.read_exact(&mut reply).unwrap();
            assert_eq!(reply, message);
            exchanges += 1;
        }
    });
    assert_eq!(relay.command("pairs"), "2");
    server.write_all(b"2").unwrap();
    client.read_exact(&mut byte).unwrap();
    assert_eq!(byte, *b"2");
    println!("PV5: {exchanges} bidirectional exchanges on one game socket, one deliberate TLS drop and two relay pairings.");
    let [(host, _), (guest, _)] = peers;
    drop(host);
    expect_room_closed(&guest);
}

#[test]
fn auto_host_publishes_a_working_tcp_invite_when_dht_bootstrap_is_silent() {
    // Measure the network deadline after local startup, just as on the home screen.
    let _runtime = crate::overlay_runtime::prepare().unwrap();
    let mut relay = TestRelay::start();
    let blackhole = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    blackhole.set_nonblocking(true).unwrap();
    let mut external_relay = relay.config.clone();
    external_relay.public_key = Some("12".repeat(32));
    let profile = NetworkProfile {
        dht_bootstrap: vec![blackhole.local_addr().unwrap().to_string()],
        external_relays: vec![external_relay],
        ..NetworkProfile::default()
    };
    profile.validate().unwrap();
    relay_profile::TEST_PROFILE.set(Some(profile));
    let started = Instant::now();
    let host = Network::host_without_mapping("Хост".into(), 0).unwrap();
    let key = wait_for(&host, |event| match event {
        Event::InviteChanged { invite } => Some(invite),
        Event::Ready { invite, .. } => invite,
        _ => None,
    });
    let elapsed = started.elapsed();
    println!("TCP invitation with unresponsive DHT: {elapsed:?}");
    assert!(elapsed < Duration::from_secs(12), "host took {elapsed:?}");
    assert!(blackhole.recv_from(&mut [0; 2048]).unwrap().0 > 0);
    let invite = Invite::parse(&key)
        .unwrap()
        .pv5()
        .expect("expected PV5 invite");
    assert!(invite.guest_ticket.is_some());
    assert_eq!(invite.relays.len(), 1);
    assert_eq!(invite.relays[0].tcp_endpoint, relay.config.tcp_endpoint);
    assert!(invite.relays[0].public_key.is_none());

    // Both processes share a machine. Disable the guest's local shortcut to exercise TCP.
    relay_profile::TEST_PROFILE.set(Some(NetworkProfile {
        transport_policy: TransportPolicy::TcpOnly,
        ..NetworkProfile::default()
    }));
    let guest = Network::join("Гость".into(), key).unwrap();
    relay_profile::TEST_PROFILE.set(None);
    wait_for_tls_admission(&guest);
    assert_eq!(relay.command("pairs"), "1");
}
