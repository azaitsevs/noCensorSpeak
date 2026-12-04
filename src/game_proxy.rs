use std::collections::HashMap;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use quinn::{Connection, RecvStream, SendStream, VarInt};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch, Semaphore};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::{self, Instant};

pub(crate) const MAX_DATA_STREAMS: usize = MAX_TCP_FLOWS + MAX_UDP_FLOWS;
const MAX_TCP_FLOWS: usize = 16;
const MAX_UDP_FLOWS: usize = 8;
const UDP_QUEUE: usize = 4;
const MAX_DATAGRAM: usize = 65_507;
const MIN_DATAGRAM_CHARGE: usize = 256;
const TCP_BUFFER: usize = 4096;
const NEGOTIATION: Duration = Duration::from_secs(3);
const OFFER_TIMEOUT: Duration = Duration::from_secs(7);
const WATCH_BACKOFF: Duration = Duration::from_millis(750);
const TCP_IDLE: Duration = Duration::from_secs(300);
const UDP_IDLE: Duration = Duration::from_secs(45);
const BYTES_PER_SECOND: u64 = 512 * 1024;
const GAME_PRIORITY: i32 = -10;
const STREAM_OPENS_PER_SECOND: usize = 64;
const GAME_ABORTED: VarInt = VarInt::from_u32(0x5353);
const MAGIC: [u8; 4] = *b"SSG1";
const HEADER: usize = 13;
const UPDATE: usize = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct GameOffer {
    pub(crate) port: u16,
    token: u64,
}

#[derive(Clone, Copy)]
enum Operation {
    Watch = 0,
    Tcp = 1,
    Udp = 2,
}

pub(crate) async fn serve_peer(
    connection: Connection,
    mut shared_port: watch::Receiver<Option<u16>>,
) {
    let budgets = Arc::new(Budgets::default());
    let (offers, _) = watch::channel(new_offer(*shared_port.borrow_and_update()));
    let tcp_slots = Arc::new(Semaphore::new(MAX_TCP_FLOWS));
    let udp_slots = Arc::new(Semaphore::new(MAX_UDP_FLOWS));
    let mut handshakes = JoinSet::new();
    let mut flows = JoinSet::new();
    let mut watchers = JoinSet::new();
    let mut stream_budget = STREAM_OPENS_PER_SECOND;
    let mut next_budget = Instant::now() + Duration::from_secs(1);
    loop {
        tokio::select! {
            _ = connection.closed() => break,
            changed = shared_port.changed() => {
                if changed.is_err() {
                    break;
                }
                flows.abort_all();
                offers.send_replace(new_offer(*shared_port.borrow_and_update()));
            }
            _ = time::sleep_until(next_budget), if stream_budget == 0 => {
                stream_budget = STREAM_OPENS_PER_SECOND;
                next_budget = Instant::now() + Duration::from_secs(1);
            }
            incoming = connection.accept_bi(), if stream_budget > 0 => {
                let Ok((send, recv)) = incoming else { break };
                if Instant::now() >= next_budget {
                    stream_budget = STREAM_OPENS_PER_SECOND;
                    next_budget = Instant::now() + Duration::from_secs(1);
                }
                stream_budget -= 1;
                let stream = GameStream::new(send, recv);
                if handshakes.len() + flows.len() <= MAX_DATA_STREAMS {
                    handshakes.spawn(read_handshake(stream));
                }
            }
            Some(Ok(Some((stream, operation, token)))) = handshakes.join_next(), if !handshakes.is_empty() => {
                match operation {
                    Operation::Watch if watchers.is_empty() && token == 0 => {
                        watchers.spawn(send_offers(stream, offers.subscribe()));
                    }
                    Operation::Tcp | Operation::Udp if flows.len() < MAX_DATA_STREAMS => {
                        let offer = *offers.borrow();
                        if let Some(offer) = offer.filter(|offer| offer.token == token) {
                            // An offer change invalidates this request even if the update branch
                            // has not run yet. The request never supplies any address or port.
                            if shared_port.has_changed().is_ok_and(|changed| !changed) {
                                let slots = if matches!(operation, Operation::Tcp) { &tcp_slots } else { &udp_slots };
                                if let Ok(permit) = Arc::clone(slots).try_acquire_owned() {
                                    let budgets = Arc::clone(&budgets);
                                    flows.spawn(async move {
                                        let _permit = permit;
                                        serve_flow(stream, operation, offer.port, budgets).await;
                                    });
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ = flows.join_next(), if !flows.is_empty() => {}
            _ = watchers.join_next(), if !watchers.is_empty() => {}
        }
    }
}

fn new_offer(port: Option<u16>) -> Option<GameOffer> {
    let port = port.filter(|port| *port != 0)?;
    let mut token = [0; 8];
    getrandom::getrandom(&mut token).ok()?;
    Some(GameOffer {
        port,
        token: u64::from_be_bytes(token),
    })
}

async fn send_offers(mut stream: GameStream, mut offers: watch::Receiver<Option<GameOffer>>) {
    loop {
        let offer = *offers.borrow_and_update();
        let mut update = [0; UPDATE];
        if let Some(offer) = offer {
            update[..2].copy_from_slice(&offer.port.to_be_bytes());
            update[2..].copy_from_slice(&offer.token.to_be_bytes());
        }
        if !matches!(
            time::timeout(NEGOTIATION, stream.send.write_all(&update)).await,
            Ok(Ok(()))
        ) {
            break;
        }
        // Watch requests are receive-only after their header. Closing either
        // direction (or sending unexpected data) releases the watcher slot.
        let mut byte = [0];
        tokio::select! {
            changed = offers.changed() => if changed.is_err() { break },
            _ = stream.recv.read(&mut byte) => break,
            _ = stream.send.stopped() => break,
        }
    }
}

pub(crate) async fn watch_share(connection: Connection, updates: watch::Sender<Option<GameOffer>>) {
    for _ in 0..3 {
        // Older hosts keep only the room's control stream available. Wait for
        // stream credit without starting a timer or sending any game traffic.
        let streams = tokio::select! {
            result = connection.open_bi() => result,
            _ = updates.closed() => return,
        };
        let Ok((send, recv)) = streams else { return };
        let mut stream = GameStream::new(send, recv);
        let negotiated = time::timeout(OFFER_TIMEOUT, async {
            stream.write_header(Operation::Watch, 0).await?;
            read_offer(&mut stream.recv).await
        });
        if let Ok(Ok(offer)) = negotiated.await {
            updates.send_replace(offer);
            receive_updates(&mut stream, &updates).await;
            updates.send_replace(None);
        }
        drop(stream);
        tokio::select! {
            _ = updates.closed() => return,
            _ = connection.closed() => return,
            _ = time::sleep(WATCH_BACKOFF) => {}
        }
    }
}

async fn receive_updates(stream: &mut GameStream, updates: &watch::Sender<Option<GameOffer>>) {
    loop {
        tokio::select! {
            offer = read_offer(&mut stream.recv) => match offer {
                Ok(offer) => { updates.send_replace(offer); }
                Err(_) => return,
            },
            _ = updates.closed() => return,
            _ = stream.send.stopped() => return,
        }
    }
}

async fn read_offer(recv: &mut RecvStream) -> io::Result<Option<GameOffer>> {
    let mut update = [0; UPDATE];
    recv.read_exact(&mut update)
        .await
        .map_err(io::Error::other)?;
    let port = u16::from_be_bytes(update[..2].try_into().unwrap());
    let token = u64::from_be_bytes(update[2..].try_into().unwrap());
    match (port, token) {
        (0, 0) => Ok(None),
        (0, _) => Err(io::ErrorKind::InvalidData.into()),
        _ => Ok(Some(GameOffer { port, token })),
    }
}

async fn read_handshake(mut stream: GameStream) -> Option<(GameStream, Operation, u64)> {
    let mut header = [0; HEADER];
    time::timeout(NEGOTIATION, stream.recv.read_exact(&mut header))
        .await
        .ok()?
        .ok()?;
    if header[..4] != MAGIC {
        return None;
    }
    let operation = match header[4] {
        0 => Operation::Watch,
        1 => Operation::Tcp,
        2 => Operation::Udp,
        _ => return None,
    };
    let token = u64::from_be_bytes(header[5..].try_into().unwrap());
    Some((stream, operation, token))
}

async fn open(connection: &Connection, operation: Operation, token: u64) -> io::Result<GameStream> {
    let (send, recv) = connection.open_bi().await.map_err(io::Error::other)?;
    let mut stream = GameStream::new(send, recv);
    stream
        .send
        .set_priority(GAME_PRIORITY)
        .map_err(io::Error::other)?;
    stream.write_header(operation, token).await?;
    Ok(stream)
}

struct GameStream {
    send: SendStream,
    recv: RecvStream,
    completed: bool,
}

impl GameStream {
    fn new(send: SendStream, recv: RecvStream) -> Self {
        Self {
            send,
            recv,
            completed: false,
        }
    }

    async fn write_header(&mut self, operation: Operation, token: u64) -> io::Result<()> {
        let mut header = [0; HEADER];
        header[..4].copy_from_slice(&MAGIC);
        header[4] = operation as u8;
        header[5..].copy_from_slice(&token.to_be_bytes());
        self.send.write_all(&header).await.map_err(io::Error::other)
    }
}

impl Drop for GameStream {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.send.reset(GAME_ABORTED);
            let _ = self.recv.stop(GAME_ABORTED);
        }
    }
}

pub(crate) struct GameGuest {
    address: SocketAddrV4,
    listener: JoinHandle<()>,
}

impl GameGuest {
    pub(crate) fn local_addr(&self) -> SocketAddrV4 {
        self.address
    }

    pub(crate) async fn closed(&mut self) {
        let _ = (&mut self.listener).await;
    }
}

impl Drop for GameGuest {
    fn drop(&mut self) {
        self.listener.abort();
    }
}

pub(crate) fn bind_guest(connection: Connection, offer: GameOffer) -> Result<GameGuest, String> {
    let (address, tcp, udp) = bind_local_sockets(offer.port)
        .and_then(|(address, tcp, udp)| {
            tcp.set_nonblocking(true)?;
            udp.set_nonblocking(true)?;
            Ok((address, TcpListener::from_std(tcp)?, UdpSocket::from_std(udp)?))
        })
        .map_err(|error| format!("Не удалось открыть локальный игровой порт: {error}"))?;
    let listener = tokio::spawn(run_guest(connection, offer, tcp, udp));
    Ok(GameGuest { address, listener })
}

pub(crate) fn bind_local_sockets(
    excluded_port: u16,
) -> io::Result<(SocketAddrV4, std::net::TcpListener, std::net::UdpSocket)> {
    let mut last_error = io::Error::from(io::ErrorKind::AddrInUse);
    for attempt in 0..16 {
        // Windows reserves different ranges for TCP and UDP. Asking for consecutive
        // system ports can keep landing inside the same reserved block.
        let candidate = if attempt == 0 {
            0
        } else {
            let mut bytes = [0; 2];
            getrandom::getrandom(&mut bytes).map_err(|error| io::Error::other(error.to_string()))?;
            49152 + u16::from_ne_bytes(bytes) % 16384
        };
        let bind = || -> io::Result<_> {
            let tcp = std::net::TcpListener::bind(loopback(candidate))?;
            let address = loopback(tcp.local_addr()?.port());
            if address.port() == excluded_port {
                return Err(io::ErrorKind::AddrInUse.into());
            }
            let udp = std::net::UdpSocket::bind(address)?;
            Ok((address, tcp, udp))
        };
        match bind() {
            Ok(pair) => return Ok(pair),
            Err(error) if error.kind() == io::ErrorKind::AddrInUse
                || (cfg!(windows) && error.raw_os_error() == Some(10013)) => last_error = error,
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

fn loopback(port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
}

async fn run_guest(connection: Connection, offer: GameOffer, tcp: TcpListener, udp: UdpSocket) {
    let udp = Arc::new(udp);
    let budgets = Arc::new(Budgets::default());
    let mut tcp_flows = JoinSet::new();
    let mut udp_flows = JoinSet::new();
    let mut clients: HashMap<SocketAddr, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut packet = vec![0; MAX_DATAGRAM];
    loop {
        tokio::select! {
            _ = connection.closed() => break,
            accepted = tcp.accept() => {
                let Ok((socket, _)) = accepted else { break };
                if tcp_flows.len() < MAX_TCP_FLOWS {
                    tcp_flows.spawn(start_guest_tcp(connection.clone(), offer, socket, Arc::clone(&budgets)));
                }
            }
            received = udp.recv_from(&mut packet) => {
                let (length, source) = match received {
                    Ok(value) => value,
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                };
                if let Some(client) = clients.get(&source) {
                    if let Ok(slot) = client.try_reserve() {
                        slot.send(packet[..length].to_vec());
                    }
                } else if clients.len() < MAX_UDP_FLOWS {
                    let (sender, receiver) = mpsc::channel(UDP_QUEUE);
                    let _ = sender.try_send(packet[..length].to_vec());
                    clients.insert(source, sender);
                    udp_flows.spawn(start_guest_udp(connection.clone(), offer, Arc::clone(&udp), source, receiver, Arc::clone(&budgets)));
                }
            }
            _ = tcp_flows.join_next(), if !tcp_flows.is_empty() => {}
            Some(Ok(source)) = udp_flows.join_next(), if !udp_flows.is_empty() => { clients.remove(&source); }
        }
    }
}

async fn serve_flow(stream: GameStream, operation: Operation, port: u16, budgets: Arc<Budgets>) {
    let _ = stream.send.set_priority(GAME_PRIORITY);
    match operation {
        Operation::Tcp => {
            if let Ok(Ok(socket)) =
                time::timeout(NEGOTIATION, TcpStream::connect(loopback(port))).await
            {
                run_tcp(stream, socket, &budgets).await;
            }
        }
        Operation::Udp => {
            if let Ok(socket) = UdpSocket::bind(loopback(0)).await {
                if socket.connect(loopback(port)).await.is_ok() {
                    run_udp(stream, UdpFlow::Host(socket), &budgets).await;
                }
            }
        }
        Operation::Watch => {}
    }
}

async fn start_guest_tcp(
    connection: Connection,
    offer: GameOffer,
    socket: TcpStream,
    budgets: Arc<Budgets>,
) {
    if let Ok(Ok(stream)) =
        time::timeout(NEGOTIATION, open(&connection, Operation::Tcp, offer.token)).await
    {
        run_tcp(stream, socket, &budgets).await;
    }
}

async fn start_guest_udp(
    connection: Connection,
    offer: GameOffer,
    socket: Arc<UdpSocket>,
    source: SocketAddr,
    queue: mpsc::Receiver<Vec<u8>>,
    budgets: Arc<Budgets>,
) -> SocketAddr {
    if let Ok(Ok(stream)) =
        time::timeout(NEGOTIATION, open(&connection, Operation::Udp, offer.token)).await
    {
        run_udp(
            stream,
            UdpFlow::Guest {
                socket,
                source,
                queue,
            },
            &budgets,
        )
        .await;
    }
    source
}

async fn run_tcp(mut stream: GameStream, mut socket: TcpStream, budgets: &Budgets) {
    let _ = socket.set_nodelay(true);
    let (mut from_game, mut to_game) = socket.split();
    let activity = Activity::new();
    let stopped = stream.send.stopped();
    let send = &mut stream.send;
    let recv = &mut stream.recv;
    let result = tokio::select! {
        _ = activity.expired(TCP_IDLE) => Err(io::ErrorKind::TimedOut.into()),
        result = async {
            tokio::try_join!(
                async {
                    let mut buffer = [0; TCP_BUFFER];
                    loop {
                        let size = from_game.read(&mut buffer).await?;
                        if size == 0 {
                            break;
                        }
                        budgets.outgoing.pace(size).await;
                        send.write_all(&buffer[..size]).await.map_err(io::Error::other)?;
                        activity.mark();
                    }
                    send.finish().map_err(io::Error::other)?;
                    match stopped.await.map_err(io::Error::other)? {
                        Some(_) => Err(io::ErrorKind::ConnectionReset.into()),
                        None => Ok(()),
                    }
                },
                async {
                    let mut buffer = [0; TCP_BUFFER];
                    while let Some(size) = recv.read(&mut buffer).await.map_err(io::Error::other)? {
                        budgets.incoming.pace(size).await;
                        to_game.write_all(&buffer[..size]).await?;
                        activity.mark();
                    }
                    to_game.shutdown().await
                },
            )
        } => result,
    };
    stream.completed = result.is_ok();
}

enum UdpFlow {
    Host(UdpSocket),
    Guest {
        socket: Arc<UdpSocket>,
        source: SocketAddr,
        queue: mpsc::Receiver<Vec<u8>>,
    },
}

async fn run_udp(mut stream: GameStream, mut flow: UdpFlow, budgets: &Budgets) {
    let (socket, source, mut queue) = match &mut flow {
        UdpFlow::Host(socket) => (&*socket, None, None),
        UdpFlow::Guest {
            socket,
            source,
            queue,
        } => (&**socket, Some(*source), Some(queue)),
    };
    let activity = Activity::new();
    let mut send_buffer = vec![0; MAX_DATAGRAM];
    let mut recv_buffer = vec![0; MAX_DATAGRAM];
    let send = &mut stream.send;
    let recv = &mut stream.recv;
    let outgoing = async {
        loop {
            if let Some(queue) = queue.as_deref_mut() {
                let Some(packet) = queue.recv().await else {
                    return Ok::<_, io::Error>(());
                };
                send_datagram(send, &packet, &budgets.outgoing).await?;
            } else {
                let size = socket.recv(&mut send_buffer).await?;
                send_datagram(send, &send_buffer[..size], &budgets.outgoing).await?;
            }
            activity.mark();
        }
    };
    let incoming = async {
        loop {
            let Ok(size) = read_datagram(recv, &mut recv_buffer, &budgets.incoming).await else {
                return;
            };
            let sent = if let Some(source) = source {
                socket.send_to(&recv_buffer[..size], source).await
            } else {
                socket.send(&recv_buffer[..size]).await
            };
            if sent.is_err() {
                return;
            }
            activity.mark();
        }
    };
    tokio::select! {
        _ = activity.expired(UDP_IDLE) => {}
        _ = outgoing => {}
        _ = incoming => {}
    }
}

async fn send_datagram(send: &mut SendStream, packet: &[u8], pace: &Pacer) -> io::Result<()> {
    pace.pace((packet.len() + 2).max(MIN_DATAGRAM_CHARGE)).await;
    send.write_all(&(packet.len() as u16).to_be_bytes())
        .await
        .map_err(io::Error::other)?;
    send.write_all(packet).await.map_err(io::Error::other)
}

async fn read_datagram(
    recv: &mut RecvStream,
    buffer: &mut [u8],
    pace: &Pacer,
) -> io::Result<usize> {
    let mut length = [0; 2];
    recv.read_exact(&mut length)
        .await
        .map_err(io::Error::other)?;
    let size = u16::from_be_bytes(length) as usize;
    let packet = buffer.get_mut(..size).ok_or(io::ErrorKind::InvalidData)?;
    pace.pace((size + 2).max(MIN_DATAGRAM_CHARGE)).await;
    recv.read_exact(packet).await.map_err(io::Error::other)?;
    Ok(size)
}

struct Activity(Mutex<Instant>);

impl Activity {
    fn new() -> Self {
        Self(Mutex::new(Instant::now()))
    }

    fn mark(&self) {
        *self.0.lock().unwrap() = Instant::now();
    }

    async fn expired(&self, idle: Duration) {
        loop {
            let deadline = *self.0.lock().unwrap() + idle;
            if deadline <= Instant::now() {
                return;
            }
            time::sleep_until(deadline).await;
        }
    }
}

#[derive(Default)]
struct Budgets {
    incoming: Pacer,
    outgoing: Pacer,
}

#[derive(Default)]
struct Pacer(Mutex<Option<Instant>>);

impl Pacer {
    async fn pace(&self, bytes: usize) {
        let start = {
            let mut next = self.0.lock().unwrap();
            let now = Instant::now();
            let start = next.map_or(now, |next| next.max(now));
            *next =
                Some(start + Duration::from_nanos(bytes as u64 * 1_000_000_000 / BYTES_PER_SECOND));
            start
        };
        if start > Instant::now() {
            time::sleep_until(start).await;
        }
    }
}
