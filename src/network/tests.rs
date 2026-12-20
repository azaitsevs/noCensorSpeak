use super::*;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, Shutdown, TcpListener, TcpStream, UdpSocket};

const TEST_WAIT: Duration = Duration::from_secs(5);

#[cfg(windows)]
mod relay_e2e;

fn until<T>(network: &Network, mut select: impl FnMut(Event) -> Option<T>) -> T {
    let deadline = Instant::now() + TEST_WAIT;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let event = network
            .events
            .recv_timeout(remaining)
            .expect("expected network event");
        if let Some(value) = select(event) {
            return value;
        }
    }
}

fn start_host(ip: IpAddr) -> (Network, u64, Invite) {
    let host = Network::host("Хост".to_owned(), 0, None).unwrap();
    let (id, key) = until(&host, |event| match event {
        Event::Ready {
            own_id,
            invite: Some(key),
        } => Some((own_id, key)),
        Event::Closed(error) => panic!("host failed to start: {error}"),
        _ => None,
    });
    let mut invite = Invite::parse(&key).unwrap();
    invite.address.set_ip(ip);
    (host, id, invite)
}

fn join(name: &str, invite: &Invite) -> (Network, u64) {
    let guest = Network::join(name.to_owned(), invite.encode()).unwrap();
    let id = until(&guest, |event| match event {
        Event::Ready {
            own_id,
            invite: None,
        } => Some(own_id),
        Event::Closed(error) => panic!("join failed: {error}"),
        _ => None,
    });
    (guest, id)
}

fn roster(network: &Network, predicate: impl Fn(&[Member]) -> bool) -> Vec<Member> {
    until(network, |event| match event {
        Event::Members(members) if predicate(&members) => Some(members),
        Event::RoomClosed => panic!("room closed before roster update"),
        _ => None,
    })
}

fn closed(network: &Network) -> String {
    until(network, |event| match event {
        Event::Closed(error) => Some(error),
        Event::Ready { .. } => panic!("unexpected admission"),
        Event::RoomClosed => panic!("unexpected graceful room closure"),
        _ => None,
    })
}

fn expect_room_closed(network: &Network) {
    until(network, |event| match event {
        Event::RoomClosed => Some(()),
        Event::Reconnecting => panic!("graceful room closure should stop reconnecting"),
        Event::Closed(error) => panic!("expected graceful room closure, got {error}"),
        _ => None,
    });
    assert!(matches!(
        network.events.recv_timeout(TEST_WAIT),
        Err(mpsc::RecvTimeoutError::Disconnected)
    ));
}

#[test]
fn real_quic_relay_roster_and_host_shutdown() {
    let (host, host_id, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let (first, first_id) = join("Слушатель", &invite);
    let (second, second_id) = join("Слушатель", &invite);
    let host_roster = roster(&host, |members| members.len() == 3);
    assert_eq!(
        host_roster.iter().map(|m| m.id).collect::<Vec<_>>(),
        [host_id, first_id, second_id]
    );
    roster(&first, |members| members.len() == 3);
    roster(&second, |members| members.len() == 3);

    first.send_voice(42, vec![3, 8, 13]);
    for recipient in [&host, &second] {
        let packet = until(recipient, |event| match event {
            Event::Voice { id, seq, data } => Some((id, seq, data)),
            _ => None,
        });
        assert_eq!(packet, (first_id, 42, vec![3, 8, 13]));
    }

    first.set_state(true, true);
    for recipient in [&host, &first, &second] {
        roster(recipient, |members| {
            members
                .iter()
                .any(|member| member.id == first_id && member.muted && member.deaf)
        });
    }

    first.send_voice(43, vec![1]);
    host.send_voice(11, vec![8]);
    let packet = until(&second, |event| match event {
        Event::Voice { id, seq, data } => Some((id, seq, data)),
        _ => None,
    });
    assert_eq!(packet, (host_id, 11, vec![8]));
    while let Ok(event) = first.events.recv_timeout(Duration::from_millis(100)) {
        assert!(!matches!(event, Event::Voice { .. }));
    }

    drop(first);
    roster(&host, |members| members.len() == 2);
    roster(&second, |members| members.len() == 2);
    second.send_voice(12, vec![9]);
    let source = until(&host, |event| match event {
        Event::Voice { id, seq: 12, .. } => Some(id),
        Event::RoomClosed => panic!("leaving as a guest closed the host"),
        _ => None,
    });
    assert_eq!(source, second_id);
    drop(host);
    expect_room_closed(&second);
}

#[test]
fn graceful_host_shutdown_reaches_every_guest_and_invalidates_the_old_invite() {
    let (host, creator_id, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let (first, first_id) = join("Первый", &invite);
    let (second, second_id) = join("Второй", &invite);
    for guest in [&first, &second] {
        let members = roster(guest, |members| members.len() == 3);
        assert_eq!(
            members.iter().map(|member| member.id).collect::<Vec<_>>(),
            [creator_id, first_id, second_id],
        );
    }
    drop(host);
    for guest in [&first, &second] {
        expect_room_closed(guest);
    }

    let replacement = Network::host(
        "Новая комната".into(),
        invite.address.port(),
        Some(invite.address),
    )
    .unwrap();
    until(&replacement, |event| match event {
        Event::Ready {
            invite: Some(_), ..
        } => Some(()),
        Event::Closed(error) => panic!("replacement room on same address failed: {error}"),
        _ => None,
    });
    let stale = Network::join("Гость".into(), invite.encode()).unwrap();
    assert_eq!(closed(&stale), "Не удалось подтвердить подлинность комнаты");
}

#[test]
fn shares_one_loopback_game_over_quic_and_revokes_it_without_losing_voice() {
    let (game_addr, game_tcp, game_udp) = crate::game_proxy::bind_local_sockets(0).unwrap();
    game_tcp.set_nonblocking(true).unwrap();
    game_udp.set_read_timeout(Some(TEST_WAIT)).unwrap();
    let (host, _, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let (guest, guest_id) = join("Игрок", &invite);
    roster(&guest, |members| members.len() == 2);

    host.share_game(Some(invite.address.port()));
    assert!(matches!(game_status(&host), GameStatus::Error(_)));
    assert!(!guest
        .events
        .try_iter()
        .any(|event| matches!(event, Event::Game(GameStatus::Available(_)))));

    host.share_game(Some(game_addr.port()));
    assert_eq!(game_status(&host), GameStatus::Sharing(game_addr.port()));
    let GameStatus::Available(proxy) = game_status(&guest) else {
        panic!("expected a local address for the game");
    };
    assert_eq!(*proxy.ip(), Ipv4Addr::LOCALHOST);
    assert_ne!(
        proxy.port(),
        game_addr.port(),
        "occupied port should fall back"
    );

    let mut guest_tcp = TcpStream::connect_timeout(&proxy.into(), TEST_WAIT).unwrap();
    guest_tcp.set_read_timeout(Some(TEST_WAIT)).unwrap();
    guest_tcp.write_all(b"game").unwrap();
    let mut host_tcp = accept_game_tcp(&game_tcp);
    let mut packet = vec![0; 65_507];
    host_tcp.read_exact(&mut packet[..4]).unwrap();
    assert_eq!(&packet[..4], b"game");
    host_tcp.write_all(b"play").unwrap();
    guest_tcp.read_exact(&mut packet[..4]).unwrap();
    assert_eq!(&packet[..4], b"play");

    let mut half_close = TcpStream::connect_timeout(&proxy.into(), TEST_WAIT).unwrap();
    half_close.set_read_timeout(Some(TEST_WAIT)).unwrap();
    half_close.write_all(b"ping").unwrap();
    half_close.shutdown(Shutdown::Write).unwrap();
    let mut responder = accept_game_tcp(&game_tcp);
    let mut request = Vec::new();
    responder.read_to_end(&mut request).unwrap();
    assert_eq!(request, b"ping");
    responder.write_all(b"pong").unwrap();
    responder.shutdown(Shutdown::Write).unwrap();
    let mut response = Vec::new();
    half_close.read_to_end(&mut response).unwrap();
    assert_eq!(response, b"pong");

    let guest_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    guest_udp.set_read_timeout(Some(TEST_WAIT)).unwrap();
    let payload = vec![42; packet.len()];
    guest_udp.send_to(&payload, proxy).unwrap();
    let (size, first_source) = game_udp.recv_from(&mut packet).unwrap();
    assert_eq!(&packet[..size], &payload);
    assert!(first_source.ip().is_loopback());
    game_udp.send_to(b"world", first_source).unwrap();
    let (size, source) = guest_udp.recv_from(&mut packet).unwrap();
    assert_eq!(source, proxy.into());
    assert_eq!(&packet[..size], b"world");

    let second_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    second_udp.set_read_timeout(Some(TEST_WAIT)).unwrap();
    second_udp.send_to(&[], proxy).unwrap();
    let (size, second_source) = game_udp.recv_from(&mut packet).unwrap();
    assert_eq!(size, 0);
    assert_ne!(second_source, first_source);
    game_udp.send_to(b"client 2", second_source).unwrap();
    let (size, reply_source) = second_udp.recv_from(&mut packet).unwrap();
    assert_eq!(reply_source, proxy.into());
    assert_eq!(&packet[..size], b"client 2");

    host.share_game(None);
    assert_eq!(game_status(&host), GameStatus::Off);
    assert_eq!(game_status(&guest), GameStatus::Off);
    for stream in [&mut host_tcp, &mut guest_tcp] {
        match stream.read(&mut packet) {
            Ok(0) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted
                ) => {}
            result => panic!("proxied TCP stream survived unsharing: {result:?}"),
        }
    }
    let _ = guest_udp.send_to(b"closed", proxy);
    game_udp
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    assert!(game_udp.recv_from(&mut packet).is_err());

    guest.send_voice(2, vec![3, 5, 8]);
    let voice = until(&host, |event| match event {
        Event::Voice { id, seq, data } => Some((id, seq, data)),
        _ => None,
    });
    assert_eq!(voice, (guest_id, 2, vec![3, 5, 8]));
}

fn game_status(network: &Network) -> GameStatus {
    until(network, |event| match event {
        Event::Game(status) => Some(status),
        Event::Closed(error) => panic!("room closed during game proxy test: {error}"),
        _ => None,
    })
}

fn accept_game_tcp(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + TEST_WAIT;
    loop {
        match listener.accept() {
            Ok((socket, address)) => {
                assert!(address.ip().is_loopback());
                socket.set_nonblocking(false).unwrap();
                socket.set_read_timeout(Some(TEST_WAIT)).unwrap();
                return socket;
            }
            Err(error)
                if error.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("proxy did not reach the shared TCP port: {error}"),
        }
    }
}

#[test]
fn rejects_bad_credentials_and_certificate() {
    let (_host, _, mut invite) = start_host(Ipv4Addr::LOCALHOST.into());
    invite.secret[0] ^= 1;
    let bad_secret = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    assert_eq!(closed(&bad_secret), "Доступ к комнате отклонён");
    invite.secret[0] ^= 1;
    invite.fingerprint[0] ^= 1;
    let bad_certificate = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    assert_eq!(
        closed(&bad_certificate),
        "Не удалось подтвердить подлинность комнаты"
    );
}

#[test]
fn connection_progress_only_requests_admission_after_authenticating_the_host() {
    let (_host, _, mut invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let guest = Network::join("Гость".into(), invite.encode()).unwrap();
    let mut stages = Vec::new();
    until(&guest, |event| match event {
        Event::Connecting(stage) => {
            stages.push(stage);
            None
        }
        Event::Ready { .. } => Some(()),
        Event::Closed(error) => panic!("could not join room: {error}"),
        _ => None,
    });
    assert_eq!(
        stages,
        [
            "Устанавливаем защищённое соединение по локальной сети…",
            "Запрашиваем вход в комнату…"
        ],
    );

    stages.clear();
    invite.fingerprint[0] ^= 1;
    let guest = Network::join("Гость".into(), invite.encode()).unwrap();
    let message = until(&guest, |event| match event {
        Event::Connecting(stage) => {
            stages.push(stage);
            None
        }
        Event::Closed(error) => Some(error),
        Event::Ready { .. } => panic!("admitted with the wrong certificate"),
        _ => None,
    });
    assert_eq!(
        stages,
        ["Устанавливаем защищённое соединение по локальной сети…"]
    );
    assert_eq!(message, "Не удалось подтвердить подлинность комнаты");
}

#[test]
fn room_capacity_counts_host_and_frees_disconnected_slot() {
    let (host, _, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let mut guests = Vec::new();
    for _ in 1..MAX_MEMBERS {
        guests.push(join("Гость", &invite).0);
    }
    roster(&host, |members| members.len() == MAX_MEMBERS);
    let extra = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    assert_eq!(closed(&extra), "Достигнут лимит участников");

    drop(guests.pop());
    roster(&host, |members| members.len() == MAX_MEMBERS - 1);
    guests.push(join("Гость", &invite).0);
    roster(&host, |members| members.len() == MAX_MEMBERS);
}

#[test]
fn accepts_ipv6_loopback_when_available() {
    if std::net::UdpSocket::bind((Ipv6Addr::LOCALHOST, 0)).is_err() {
        return;
    }
    let (_host, _, invite) = start_host(Ipv6Addr::LOCALHOST.into());
    let (guest, _) = join("Гость", &invite);
    roster(&guest, |members| members.len() == 2);
}

#[test]
fn dropping_pending_client_cancels_handshake() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(TEST_WAIT)).unwrap();
    let invite = Invite::new(socket.local_addr().unwrap(), [7; 32]).unwrap();
    let guest = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    socket.recv_from(&mut [0; 2048]).unwrap();
    let started = Instant::now();
    drop(guest);
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn reconnects_to_same_pinned_room_after_connection_loss() {
    let (config, fingerprint) = transport::server_config().unwrap();
    let host = transport::host_endpoint(config, 0, None, false, false).unwrap();
    let endpoint = host.endpoint;
    let mut address = host.advertised;
    address.set_ip(Ipv4Addr::LOCALHOST.into());
    let invite = Invite::new(address, fingerprint).unwrap();
    let guest = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    let (ready, first_ready) = tokio::sync::oneshot::channel();
    let (finished, second_ready) = tokio::sync::oneshot::channel();
    let (closed, closure_seen) = tokio::sync::oneshot::channel();
    let reader = std::thread::spawn(move || {
        assert_eq!(until(&guest, ready_id), 10);
        guest.set_state(true, false);
        ready.send(()).unwrap();
        until(&guest, |event| {
            matches!(event, Event::Reconnecting).then_some(())
        });
        assert_eq!(until(&guest, ready_id), 11);
        finished.send(()).unwrap();
        expect_room_closed(&guest);
        closed.send(()).unwrap();
    });

    tokio::time::timeout(TEST_WAIT, async {
        let (first, _send, _recv) = acknowledge(&endpoint, &invite, 10, false).await;
        first_ready.await.unwrap();
        first.close(protocol::LEFT, b"");
        let (second, _send, _recv) = acknowledge(&endpoint, &invite, 11, true).await;
        second_ready.await.unwrap();
        second.close(protocol::ROOM_CLOSED, b"");
        closure_seen.await.unwrap();
    })
    .await
    .unwrap();
    reader.join().unwrap();
}

#[tokio::test]
async fn a_pinned_control_close_while_rejoining_ends_the_previous_room() {
    let (config, fingerprint) = transport::server_config().unwrap();
    let endpoint = quinn::Endpoint::server(config, (Ipv4Addr::LOCALHOST, 0).into()).unwrap();
    let invite = Invite::new(endpoint.local_addr().unwrap(), fingerprint).unwrap();
    let guest = Network::join("Гость".to_owned(), invite.encode()).unwrap();
    let (ready, first_ready) = tokio::sync::oneshot::channel();
    let (finished, observed_close) = tokio::sync::oneshot::channel();
    let reader = std::thread::spawn(move || {
        assert_eq!(until(&guest, ready_id), 10);
        ready.send(()).unwrap();
        until(&guest, |event| match event {
            Event::Reconnecting => Some(()),
            Event::RoomClosed => panic!("a connection drop is not graceful room closure"),
            _ => None,
        });
        expect_room_closed(&guest);
        finished.send(()).unwrap();
    });

    tokio::time::timeout(TEST_WAIT, async {
        let (first, _send, _recv) = acknowledge(&endpoint, &invite, 10, false).await;
        first_ready.await.unwrap();
        first.close(protocol::LEFT, b"");
        let second = endpoint.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = second.accept_bi().await.unwrap();
        let Ok(protocol::Control::Join { room, secret, .. }) = protocol::read(&mut recv).await
        else {
            panic!("expected a reconnect using the same invite");
        };
        assert_eq!(room, invite.room);
        assert!(*secret == *invite.secret);
        protocol::write(&mut send, &protocol::Control::RoomClosed)
            .await
            .unwrap();
        observed_close.await.unwrap();
    })
    .await
    .unwrap();
    reader.join().unwrap();
}

fn ready_id(event: Event) -> Option<u64> {
    match event {
        Event::Ready {
            own_id,
            invite: None,
        } => Some(own_id),
        Event::Closed(error) => panic!("join failed: {error}"),
        _ => None,
    }
}

async fn acknowledge(
    endpoint: &quinn::Endpoint,
    invite: &Invite,
    id: u64,
    muted: bool,
) -> (quinn::Connection, quinn::SendStream, quinn::RecvStream) {
    let connection = endpoint.accept().await.unwrap().await.unwrap();
    let (mut send, mut recv) = connection.accept_bi().await.unwrap();
    let Ok(protocol::Control::Join {
        room,
        secret,
        name,
        state,
    }) = protocol::read(&mut recv).await
    else {
        panic!("expected the join frame");
    };
    assert_eq!(room, invite.room);
    assert!(*secret == *invite.secret);
    assert_eq!(state.muted, muted);
    protocol::write(&mut send, &protocol::Control::Accepted(id))
        .await
        .unwrap();
    let member = Member {
        id,
        name,
        muted: state.muted,
        deaf: state.deaf,
    };
    protocol::write(&mut send, &protocol::Control::Members(vec![member]))
        .await
        .unwrap();
    (connection, send, recv)
}

#[test]
fn invite_parser_rejects_invalid_format_and_version() {
    assert_eq!(
        Invite::parse("wrong").err().unwrap(),
        "Неверный формат ключа"
    );
    assert_eq!(
        Invite::parse("PV2-AA").err().unwrap(),
        "Несовместимая версия приложения"
    );
    assert!(Invite::parse(&format!("PV1-{}", "A".repeat(140))).is_err());
    for ip in [
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        IpAddr::V6(Ipv6Addr::LOCALHOST),
    ] {
        let invite = Invite::new(SocketAddr::new(ip, 47000), [7; 32]).unwrap();
        let key = invite.encode();
        let parsed = Invite::parse(&key).unwrap();
        assert_eq!(parsed.address, invite.address);
        assert_eq!(parsed.room, invite.room);
        assert_eq!(*parsed.secret, *invite.secret);
        assert_eq!(parsed.fingerprint, invite.fingerprint);
        assert!(Invite::parse(&format!("{key}=")).is_err());
        let next = Invite::new(invite.address, invite.fingerprint).unwrap();
        assert_ne!(invite.encode(), next.encode());
    }
}

#[test]
fn automatic_route_renews_changes_invite_and_falls_back() {
    // This address is carried only as mock response data. QUIC joins in this
    // test use the actual loopback endpoint after the LAN fallback.
    let public_ip = Ipv4Addr::new(93, 184, 216, 34);
    let (gateway, router) = mock_router(move |socket| {
        answer_address(&socket, public_ip);
        let local_port = answer_mapping(&socket, 0, 50100);
        answer_address(&socket, public_ip);
        assert_eq!(answer_mapping(&socket, 50100, 50101), local_port);
        answer_address(&socket, Ipv4Addr::new(100, 64, 1, 10));
        let (message, _) = router_packet(&socket);
        assert_eq!(message, delete_request(local_port));
    });
    let host = auto_host(gateway);
    let initial = host_invite(&host);
    assert_eq!(initial.address, SocketAddr::new(public_ip.into(), 50100));
    assert!(mapped(&host));

    let next = alternate_invite(&host);
    assert_eq!(next.address, SocketAddr::new(public_ip.into(), 50101));
    assert_eq!(next.room, initial.room);
    assert!(mapped(&host));

    let mut local = alternate_invite(&host);
    assert_ne!(local.address.ip(), IpAddr::V4(public_ip));
    assert_eq!(local.room, initial.room);
    assert!(!mapped(&host));
    local.address.set_ip(Ipv4Addr::LOCALHOST.into());
    let (guest, _) = join("Гость", &local);
    roster(&guest, |members| members.len() == 2);
    router.join().unwrap();
}

#[test]
fn dropping_automatic_host_removes_mapping() {
    let (gateway, router) = mock_router(|socket| {
        answer_address(&socket, Ipv4Addr::new(93, 184, 216, 34));
        let local_port = answer_mapping(&socket, 0, 50100);
        let (message, _) = router_packet(&socket);
        assert_eq!(message, delete_request(local_port));
    });
    let host = auto_host(gateway);
    assert_eq!(host_invite(&host).address.port(), 50100);
    assert!(mapped(&host));
    drop(host);
    router.join().unwrap();
}

#[test]
fn automatic_route_falls_back_when_router_ignores_requests() {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(gateway) = socket.local_addr().unwrap() else {
        panic!("expected an IPv4 mock router");
    };
    let started = Instant::now();
    let mut host = auto_host(nat::Gateway::Test(gateway));
    until(&host, |event| match event {
        Event::Ready { invite, .. } => {
            assert!(invite.is_none(), "must not expose a provisional key");
            Some(())
        }
        Event::Closed(err) => panic!("host failed to start: {err}"),
        _ => None,
    });
    let opened = started.elapsed();
    assert!(host.send_chat("Ready before the router".into()));
    until(&host, |event| match event {
        Event::Chat(line) => Some(assert_eq!(line.text, "Ready before the router")),
        Event::InviteChanged { .. } => panic!("room blocked on address discovery"),
        _ => None,
    });
    assert_ne!(host_invite(&host).address.port(), 0);
    println!("Room open {opened:?}, fallback invite {:?}", started.elapsed());
    assert!(!mapped(&host));
    assert!(started.elapsed() < Duration::from_secs(3));
}

fn mock_router(
    respond: impl FnOnce(std::net::UdpSocket) + Send + 'static,
) -> (nat::Gateway, JoinHandle<()>) {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.set_read_timeout(Some(TEST_WAIT)).unwrap();
    let SocketAddr::V4(gateway) = socket.local_addr().unwrap() else {
        panic!("expected an IPv4 mock router");
    };
    (
        nat::Gateway::Test(gateway),
        std::thread::spawn(move || respond(socket)),
    )
}

fn router_packet(socket: &std::net::UdpSocket) -> (Vec<u8>, SocketAddr) {
    let mut buffer = [0; 64];
    let (size, source) = socket.recv_from(&mut buffer).unwrap();
    (buffer[..size].to_vec(), source)
}

fn answer_address(socket: &std::net::UdpSocket, ip: Ipv4Addr) {
    let (request, source) = router_packet(socket);
    assert_eq!(request, [0, 0]);
    let mut response = [0; 12];
    response[1] = 128;
    response[8..].copy_from_slice(&ip.octets());
    socket.send_to(&response, source).unwrap();
}

fn answer_mapping(socket: &std::net::UdpSocket, suggested: u16, external: u16) -> u16 {
    let (request, source) = router_packet(socket);
    assert_eq!(request.len(), 12);
    assert_eq!(request[..4], [0, 1, 0, 0]);
    let internal = u16::from_be_bytes(request[4..6].try_into().unwrap());
    assert_ne!(internal, 0);
    let expected = if suggested == 0 { internal } else { suggested };
    assert_eq!(request[6..8], expected.to_be_bytes());
    assert_ne!(request[8..12], [0; 4]);

    let mut response = [0; 16];
    response[1] = 129;
    response[8..10].copy_from_slice(&internal.to_be_bytes());
    response[10..12].copy_from_slice(&external.to_be_bytes());
    response[12..16].copy_from_slice(&2_u32.to_be_bytes());
    socket.send_to(&response, source).unwrap();
    internal
}

fn delete_request(local: u16) -> [u8; 12] {
    let mut request = [0; 12];
    request[1] = 1;
    request[4..6].copy_from_slice(&local.to_be_bytes());
    request
}

fn auto_host(gateway: nat::Gateway) -> Network {
    Network::start(Session::Host {
        name: "Хост".to_owned(),
        port: 0,
        routing: HostRouting::Auto(gateway),
    })
    .unwrap()
}

fn host_invite(host: &Network) -> Invite {
    until(host, |event| match event {
        Event::InviteChanged { invite } => Some(Invite::parse(&invite).unwrap()),
        Event::Ready {
            invite: Some(key), ..
        } => Some(Invite::parse(&key).unwrap()),
        Event::Closed(error) => panic!("host failed to start: {error}"),
        _ => None,
    })
}

fn alternate_invite(host: &Network) -> Invite {
    until(host, |event| match event {
        Event::InviteChanged { invite } => Some(Invite::parse(&invite).unwrap()),
        _ => None,
    })
}

fn mapped(host: &Network) -> bool {
    until(host, |event| match event {
        Event::Route(route) => Some(route == DirectRoute::RouterMapping),
        _ => None,
    })
}

const SAMPLE_RATE: usize = 48_000;
const FRAME_SAMPLES: usize = 960;
const PACKET_PERIOD: Duration = Duration::from_millis(20);
const TIMING_HISTORY: usize = 256;

#[test]
fn eight_participant_opus_load() {
    let seconds = std::env::var("NOCENSORSPEAK_LOAD_SECONDS")
        .map(|seconds| {
            seconds
                .parse::<u32>()
                .expect("seconds must be a whole number")
        })
        .unwrap_or(3);
    assert!((1..=86_400).contains(&seconds));

    let (host, host_id, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let peers: Vec<_> = std::iter::once((host, host_id))
        .chain((1..MAX_MEMBERS).map(|_| join("Гость", &invite)))
        .collect();
    for (network, _) in &peers {
        roster(network, |members| members.len() == MAX_MEMBERS);
    }

    opus_load(&peers, seconds, |_| {});
}

fn opus_load(peers: &[(Network, u64)], seconds: u32, mut on_frame: impl FnMut(u32)) {
    let mut encoders: Vec<_> = (0..peers.len())
        .map(|_| {
            let mut encoder = opus::Encoder::new(
                SAMPLE_RATE as u32,
                opus::Channels::Mono,
                opus::Application::Voip,
            )
            .unwrap();
            encoder.set_bitrate(opus::Bitrate::Bits(24_000)).unwrap();
            encoder.set_complexity(5).unwrap();
            encoder
        })
        .collect();
    let mut measure = LoadMeasurements::new(peers);
    let mut next_frame = Instant::now();
    let frames = seconds * 50;
    let mut input = [0.0; FRAME_SAMPLES];
    let mut encoded = [0; MAX_AUDIO];

    for seq in 0..frames {
        measure.drain_until(peers, next_frame);
        on_frame(seq);
        for (index, ((peer, _), encoder)) in peers.iter().zip(&mut encoders).enumerate() {
            let frequency = 270.0 + 65.0 * index as f32;
            let phase_step = std::f32::consts::TAU * frequency / SAMPLE_RATE as f32;
            for (sample_index, sample) in input.iter_mut().enumerate() {
                let cycle = (u64::from(seq) * FRAME_SAMPLES as u64 + sample_index as u64)
                    % SAMPLE_RATE as u64;
                *sample = 0.2 * (cycle as f32 * phase_step).sin();
            }
            let length = encoder.encode_float(&input, &mut encoded).unwrap();
            measure.sent[index][seq as usize % TIMING_HISTORY] = Some((seq, Instant::now()));
            peer.send_voice(seq, encoded[..length].to_vec());
        }
        next_frame += PACKET_PERIOD;
        if Instant::now().saturating_duration_since(next_frame) > PACKET_PERIOD {
            next_frame = Instant::now() + PACKET_PERIOD;
        }
    }
    measure.drain_until(peers, Instant::now() + Duration::from_millis(350));
    measure.report_and_verify(seconds, frames);
}

struct OpusPath {
    decoder: opus::Decoder,
    packets: u64,
    audible: bool,
}

struct LoadMeasurements {
    sources: std::collections::HashMap<u64, usize>,
    paths: std::collections::HashMap<(u64, u64), OpusPath>,
    sent: Vec<[Option<(u32, Instant)>; TIMING_HISTORY]>,
    histogram_ms: [u64; 501],
    observed: u64,
    elapsed_total: Duration,
    elapsed_max: Duration,
}

impl LoadMeasurements {
    fn new(peers: &[(Network, u64)]) -> Self {
        let mut paths = std::collections::HashMap::new();
        for (_, listener) in peers {
            for (_, sender) in peers.iter().filter(|(_, sender)| sender != listener) {
                paths.insert(
                    (*listener, *sender),
                    OpusPath {
                        decoder: opus::Decoder::new(SAMPLE_RATE as u32, opus::Channels::Mono)
                            .unwrap(),
                        packets: 0,
                        audible: false,
                    },
                );
            }
        }
        Self {
            sources: peers
                .iter()
                .enumerate()
                .map(|(index, (_, id))| (*id, index))
                .collect(),
            paths,
            sent: vec![[None; TIMING_HISTORY]; peers.len()],
            histogram_ms: [0; 501],
            observed: 0,
            elapsed_total: Duration::ZERO,
            elapsed_max: Duration::ZERO,
        }
    }

    fn drain_until(&mut self, peers: &[(Network, u64)], deadline: Instant) {
        loop {
            for (peer, listener) in peers {
                for event in peer.events.try_iter().take(256) {
                    match event {
                        Event::Voice { id, seq, data } => self.receive(*listener, id, seq, &data),
                        Event::Closed(error) => panic!("room closed during load test: {error}"),
                        Event::Reconnecting => panic!("unexpected reconnect during loopback load"),
                        Event::RoomClosed | Event::Ready { .. } => {
                            panic!("unexpected room session change during load")
                        }
                        Event::Quality { rtt_ms } => assert!(rtt_ms < 12_000),
                        _ => {}
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return;
            }
            std::thread::sleep(remaining.min(Duration::from_millis(1)));
        }
    }

    fn receive(&mut self, listener: u64, sender: u64, seq: u32, data: &[u8]) {
        let arrival = Instant::now();
        let path = self
            .paths
            .get_mut(&(listener, sender))
            .expect("unexpected voice path");
        let Some((generation, sent)) =
            self.sent[self.sources[&sender]][seq as usize % TIMING_HISTORY]
        else {
            panic!("received an unsent sequence");
        };
        assert_eq!(generation, seq);
        let elapsed = arrival.saturating_duration_since(sent);
        let bucket = elapsed.as_millis().min(500) as usize;
        self.histogram_ms[bucket] += 1;
        self.elapsed_total += elapsed;
        self.elapsed_max = self.elapsed_max.max(elapsed);
        self.observed += 1;

        let mut samples = [0.0; FRAME_SAMPLES];
        let count = path
            .decoder
            .decode_float(data, &mut samples, false)
            .unwrap();
        assert_eq!(count, FRAME_SAMPLES);
        let power = samples.iter().map(|sample| sample * sample).sum::<f32>() / count as f32;
        path.audible |= power > 0.000_1;
        path.packets += 1;
    }

    fn report_and_verify(&self, seconds: u32, frames: u32) {
        let expected = u64::from(frames) * self.paths.len() as u64;
        let least_packets = self.paths.values().map(|path| path.packets).min().unwrap();
        let audible_paths = self.paths.values().filter(|path| path.audible).count();
        let mean_ms = self.elapsed_total.as_secs_f64() * 1000.0 / self.observed.max(1) as f64;
        let mut cumulative = 0;
        let p95 = self
            .histogram_ms
            .iter()
            .position(|count| {
                cumulative += count;
                cumulative >= (self.observed * 95).div_ceil(100)
            })
            .unwrap_or(500);
        println!(
            "Opus loopback load ({seconds} s): {} / {expected} deliveries, {least_packets} / {frames} on least-delivered path, {audible_paths} / {} audible paths.",
            self.observed,
            self.paths.len(),
        );
        println!(
            "Transport-only timing (send_voice to Voice, includes polling): mean {mean_ms:.2} ms, p95 in {p95} ms bucket (500+ in last), max {:.2} ms.",
            self.elapsed_max.as_secs_f64() * 1000.0,
        );
        assert_eq!(audible_paths, self.paths.len());
        assert!(least_packets * 100 >= u64::from(frames) * 80);
    }
}

#[test]
fn chat_is_ordered_echoed_and_replayed_before_live_posts() {
    let (mut host, host_id, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let (mut first, first_id) = join("Гость", &invite);
    let (second, _) = join("Друг", &invite);
    roster(&host, |members| members.len() == 3);
    first.set_state(true, true);
    roster(&host, |members| {
        members.iter().any(|m| m.id == first_id && m.deaf)
    });
    assert!(!first.send_chat("  ".into()));
    assert!(!first.send_chat("a\nb".into()));
    assert!(!first.send_chat("a\u{202e}b".into()));
    assert!(!first.send_chat("A".repeat(257)));
    let posts = ["Привет!", "one two", "🦊".repeat(256).as_str()].map(str::to_owned);
    for text in &posts {
        assert!(first.send_chat(text.clone()));
    }
    let receive = |n: &Network| {
        until(n, |event| match event {
            Event::Chat(line) => Some(line),
            Event::Closed(e) => panic!("chat failed: {e}"),
            _ => None,
        })
    };
    for recipient in [&host, &first, &second] {
        for text in &posts {
            let got = receive(recipient);
            assert_eq!(got.id, first_id);
            assert_eq!(got.name, "Гость");
            assert_eq!(&got.text, text);
        }
    }
    let (late, _) = join("Later", &invite);
    assert!(host.send_chat("Hello".into()));
    let history = until(&late, |event| match event {
        Event::ChatHistory(lines) => Some(lines),
        Event::Chat(_) => panic!("live post overtook the snapshot"),
        Event::Closed(e) => panic!("history failed: {e}"),
        _ => None,
    });
    assert_eq!(history.len(), posts.len());
    for (line, text) in history.iter().zip(&posts) {
        assert_eq!(&line.text, text);
        assert_eq!(line.id, first_id);
        assert_eq!(line.name, "Гость");
    }
    for recipient in [&host, &first, &second, &late] {
        let got = receive(recipient);
        assert_eq!(got.id, host_id);
        assert_eq!(got.text, "Hello");
    }
}

#[test]
fn full_history_is_bounded_and_stays_with_its_room() {
    let (mut host, _, invite) = start_host(Ipv4Addr::LOCALHOST.into());
    for i in 0..(CHAT_HISTORY + 4) {
        // Feed the host without the interactive send throttle.
        let text = format!("{i:03}{}", "🦊".repeat(253));
        host.chat.blocking_send(text).unwrap();
        until(&host, |event| matches!(event, Event::Chat(_)).then_some(()));
    }
    let history = |guest: &Network| {
        until(guest, |event| match event {
            Event::ChatHistory(lines) => Some(lines),
            Event::Closed(e) => panic!("unexpected failure: {e}"),
            _ => None,
        })
    };
    let (late, _) = join("New", &invite);
    let lines = history(&late);
    assert_eq!(lines.len(), CHAT_HISTORY);
    assert!(lines.front().unwrap().text.starts_with("004"));
    assert!(lines.back().unwrap().text.starts_with("103"));
    assert!(host.send_chat("live".into()));
    until(&late, |event| {
        matches!(event, Event::Chat(line) if line.text == "live").then_some(())
    });
    drop(host);
    expect_room_closed(&late);
    let (_new_host, _, new_invite) = start_host(Ipv4Addr::LOCALHOST.into());
    let (fresh, _) = join("New", &new_invite);
    assert!(history(&fresh).is_empty());
}
