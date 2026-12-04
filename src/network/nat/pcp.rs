use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{self, Instant};

use super::{public_address, Grant, DESIRED_SECONDS, REMOVAL_BUDGET};
use crate::network::invite::random;

const VERSION: u8 = 2;
const MAP: u8 = 1;
const UDP: u8 = 17;
const MAP_SIZE: usize = 60;
const MAX_MESSAGE_SIZE: usize = 1100;
const SETUP_BUDGET: Duration = Duration::from_millis(1200);
const MIN_RENEWAL_RETRY: Duration = Duration::from_secs(4);

pub(super) struct Client {
    socket: UdpSocket,
    local_ip: Ipv4Addr,
    local_port: u16,
    nonce: [u8; 12],
    attempted_mapping: bool,
}

impl Client {
    pub(super) fn new(socket: UdpSocket, local_port: u16) -> Option<Self> {
        // The connected control socket supplies the source IP used by the
        // route to the gateway. The mapped port belongs to the voice socket.
        let SocketAddr::V4(source) = socket.local_addr().ok()? else {
            return None;
        };
        if source.ip().is_unspecified() {
            return None;
        }
        Some(Self {
            socket,
            local_ip: *source.ip(),
            local_port,
            nonce: random().ok()?,
            attempted_mapping: false,
        })
    }

    pub(super) async fn map(&mut self, previous: Option<&Grant>) -> Option<Grant> {
        let suggested = previous.map_or_else(
            || SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.local_port),
            |grant| grant.address,
        );
        let request = self.request(suggested, DESIRED_SECONDS);
        let started = Instant::now();
        let deadline = previous.map_or(started + SETUP_BUDGET, |grant| grant.expires);
        self.attempted_mapping = true;

        while Instant::now() < deadline {
            // Keep startup short. During renewal, retry halfway to expiration
            // and leave at least four seconds between attempts (RFC 6887 §11.2.1).
            let wait = if previous.is_some() {
                let remaining = deadline.saturating_duration_since(Instant::now());
                (remaining / 2).max(MIN_RENEWAL_RETRY)
            } else {
                SETUP_BUDGET / 2
            };
            match self.exchange(&request, wait, deadline, false).await.ok()? {
                Some(Reply::Grant { address, seconds }) => {
                    let lifetime = Duration::from_secs(u64::from(seconds.min(DESIRED_SECONDS)));
                    let expires = started + lifetime;
                    let jitter = lifetime / 8 * u32::from(self.nonce[0]) / 255;
                    return (Instant::now() < expires).then_some(Grant {
                        address,
                        renew_by: started + lifetime / 2 + jitter,
                        expires,
                    });
                }
                Some(Reply::Finished) => return None,
                None => {}
            }
        }
        None
    }

    pub(super) async fn remove(&self) {
        if !self.attempted_mapping {
            return;
        }
        let request = self.request(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), 0);
        let deadline = Instant::now() + REMOVAL_BUDGET;
        for _ in 0..2 {
            let result = self
                .exchange(&request, REMOVAL_BUDGET / 2, deadline, true)
                .await;
            if !matches!(result, Ok(None)) {
                break;
            }
        }
    }

    fn request(&self, suggested: SocketAddrV4, seconds: u32) -> [u8; MAP_SIZE] {
        let mut request = [0; MAP_SIZE];
        request[..2].copy_from_slice(&[VERSION, MAP]);
        request[4..8].copy_from_slice(&seconds.to_be_bytes());
        request[8..24].copy_from_slice(&self.local_ip.to_ipv6_mapped().octets());
        request[24..36].copy_from_slice(&self.nonce);
        request[36] = UDP;
        request[40..42].copy_from_slice(&self.local_port.to_be_bytes());
        request[42..44].copy_from_slice(&suggested.port().to_be_bytes());
        request[44..60].copy_from_slice(&suggested.ip().to_ipv6_mapped().octets());
        request
    }

    async fn exchange(
        &self,
        request: &[u8; MAP_SIZE],
        wait: Duration,
        deadline: Instant,
        deleting: bool,
    ) -> io::Result<Option<Reply>> {
        if let Ok(sent) = time::timeout_at(deadline, self.socket.send(request)).await {
            sent?;
        } else {
            return Ok(None);
        }
        let until = (Instant::now() + wait).min(deadline);
        match time::timeout_at(until, self.receive(deleting)).await {
            Ok(reply) => reply.map(Some),
            Err(_) => Ok(None),
        }
    }

    async fn receive(&self, deleting: bool) -> io::Result<Reply> {
        // A connected UDP socket only delivers packets from our gateway.
        let mut packet = [0; MAX_MESSAGE_SIZE + 1];
        loop {
            let size = match self.socket.recv(&mut packet).await {
                Ok(size) => size,
                #[cfg(windows)]
                Err(error)
                    if error.raw_os_error()
                        == Some(windows_sys::Win32::Networking::WinSock::WSAEMSGSIZE) =>
                {
                    continue;
                }
                Err(error) => return Err(error),
            };
            if !(MAP_SIZE..=MAX_MESSAGE_SIZE).contains(&size)
                || size % 4 != 0
                || packet[..2] != [VERSION, 0x80 | MAP]
                || packet[24..36] != self.nonce
                || packet[36] != UDP
                || packet[40..42] != self.local_port.to_be_bytes()
                || !valid_options(&packet[MAP_SIZE..size])
            {
                continue;
            }
            if packet[3] != 0 {
                return Ok(Reply::Finished);
            }

            let seconds = u32::from_be_bytes([packet[4], packet[5], packet[6], packet[7]]);
            let port = u16::from_be_bytes([packet[42], packet[43]]);
            if deleting {
                if port == 0 {
                    return Ok(Reply::Finished);
                }
                continue;
            }
            if seconds == 0 || port == 0 {
                continue;
            }
            let mut address = [0; 16];
            address.copy_from_slice(&packet[44..60]);
            let Some(ip) = Ipv6Addr::from(address).to_ipv4_mapped() else {
                continue;
            };
            if !public_address(ip) {
                return Ok(Reply::Finished);
            }
            return Ok(Reply::Grant {
                address: SocketAddrV4::new(ip, port),
                seconds,
            });
        }
    }
}

enum Reply {
    Grant { address: SocketAddrV4, seconds: u32 },
    Finished,
}

fn valid_options(mut options: &[u8]) -> bool {
    const THIRD_PARTY: u8 = 1;
    while let Some(header) = options.get(..4) {
        if header[0] == THIRD_PARTY {
            return false;
        }
        let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let Some(remaining) = options.get(4 + size.next_multiple_of(4)..) else {
            return false;
        };
        options = remaining;
    }
    options.is_empty()
}

#[cfg(test)]
mod tests {
    use super::super::{Gateway, Lease};
    use super::*;
    use tokio::sync::watch;

    const LOCAL_PORT: u16 = 47000;
    const FIRST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 51000);
    const SECOND: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 35), 51001);

    #[tokio::test]
    async fn pcp_retries_then_renews_and_releases_the_same_mapping() {
        let (router, gateway) = mock_gateway().await;
        let server = tokio::spawn(async move {
            reject_nat_pmp(&router).await;
            let (create, peer) = map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            let (retry, retry_peer) =
                map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!((retry, retry_peer), (create, peer));

            let wrong_sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let wrong_grant = response(&create, SECOND, 2);
            wrong_sender.send_to(&wrong_grant, peer).await.unwrap();

            let mut wrong_nonce = wrong_grant;
            wrong_nonce[24] ^= 0xff;
            wrong_nonce[3] = 2;
            router.send_to(&wrong_nonce, peer).await.unwrap();
            let mut wrong_protocol = wrong_grant;
            wrong_protocol[36] = 6;
            router.send_to(&wrong_protocol, peer).await.unwrap();
            let mut wrong_port = wrong_grant;
            wrong_port[41] ^= 1;
            router.send_to(&wrong_port, peer).await.unwrap();
            let mut wrong_version = wrong_grant;
            wrong_version[0] = 3;
            router.send_to(&wrong_version, peer).await.unwrap();
            let mut ipv6 = wrong_grant;
            ipv6[44..60].copy_from_slice(&"2001:4860::1".parse::<Ipv6Addr>().unwrap().octets());
            router.send_to(&ipv6, peer).await.unwrap();
            router.send_to(&wrong_grant[..59], peer).await.unwrap();
            let mut malformed_option = wrong_grant.to_vec();
            malformed_option.extend_from_slice(&[128, 0, 0, 1]);
            router.send_to(&malformed_option, peer).await.unwrap();

            router
                .send_to(&response(&create, FIRST, 2), peer)
                .await
                .unwrap();
            let (renew, renew_peer) = map_request(&router, 120, FIRST.port(), *FIRST.ip()).await;
            assert_eq!(renew_peer, peer);
            assert_eq!(renew[24..36], create[24..36]);
            router
                .send_to(&response(&renew, SECOND, 2), peer)
                .await
                .unwrap();

            let (delete, delete_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            router
                .send_to(&response(&renew, SECOND, 2), peer)
                .await
                .unwrap();
            let (retry, retry_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!(delete_peer, peer);
            assert_eq!(delete[24..36], create[24..36]);
            assert_eq!((retry, retry_peer), (delete, peer));
            acknowledge_delete(&router, &retry, peer).await;
        });

        let (_lifetime, mut ended) = watch::channel(());
        let lease = Lease::setup(gateway, LOCAL_PORT, &mut ended).await.unwrap();
        assert_eq!(lease.address(), FIRST.into());
        let (changes, mut route) = watch::channel(Some(lease.address()));
        let (closing, closed) = watch::channel(false);
        let worker = tokio::spawn(lease.maintain(changes, closed));
        time::timeout(Duration::from_secs(5), route.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*route.borrow(), Some(SECOND.into()));
        closing.send_replace(true);
        worker.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn pcp_discards_and_releases_a_non_public_mapping() {
        let (router, gateway) = mock_gateway().await;
        let server = tokio::spawn(async move {
            reject_nat_pmp(&router).await;
            let (create, peer) = map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            let shared = SocketAddrV4::new(Ipv4Addr::new(100, 64, 1, 10), 51000);
            router
                .send_to(&response(&create, shared, 120), peer)
                .await
                .unwrap();
            let (delete, delete_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!(delete_peer, peer);
            assert_eq!(delete[24..36], create[24..36]);
            acknowledge_delete(&router, &delete, peer).await;
        });
        let (_lifetime, mut ended) = watch::channel(());
        assert!(Lease::setup(gateway, LOCAL_PORT, &mut ended)
            .await
            .is_none());
        server.await.unwrap();
    }

    #[tokio::test]
    async fn pcp_withdraws_an_expired_mapping_when_renewal_gets_no_reply() {
        let (router, gateway) = mock_gateway().await;
        let server = tokio::spawn(async move {
            reject_nat_pmp(&router).await;
            let (create, peer) = map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            router
                .send_to(&response(&create, FIRST, 1), peer)
                .await
                .unwrap();

            let (renew, renew_peer) = map_request(&router, 120, FIRST.port(), *FIRST.ip()).await;
            assert_eq!(renew_peer, peer);
            assert_eq!(renew[24..36], create[24..36]);

            let (delete, delete_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!(delete_peer, peer);
            assert_eq!(delete[24..36], create[24..36]);
            acknowledge_delete(&router, &delete, peer).await;
        });

        let (_lifetime, mut ended) = watch::channel(());
        let lease = Lease::setup(gateway, LOCAL_PORT, &mut ended).await.unwrap();
        assert_eq!(lease.address(), FIRST.into());
        let (changes, mut route) = watch::channel(Some(lease.address()));
        let (_closing, closed) = watch::channel(false);
        let worker = tokio::spawn(lease.maintain(changes, closed));
        time::timeout(Duration::from_secs(5), route.changed())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(*route.borrow(), None);
        worker.await.unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn unsupported_pcp_gateway_keeps_fallback_bounded() {
        let (router, gateway) = mock_gateway().await;
        let server = tokio::spawn(async move {
            reject_nat_pmp(&router).await;
            let (create, peer) = map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            let (retry, retry_peer) =
                map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!((retry, retry_peer), (create, peer));
            let (delete, delete_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!(delete_peer, peer);
            assert_eq!(delete[24..36], create[24..36]);
        });
        let (_lifetime, mut ended) = watch::channel(());
        let started = Instant::now();
        assert!(Lease::setup(gateway, LOCAL_PORT, &mut ended)
            .await
            .is_none());
        assert!(started.elapsed() < Duration::from_secs(3));
        server.await.unwrap();
    }

    #[tokio::test]
    async fn stopping_during_pcp_setup_releases_a_possible_mapping() {
        let (router, gateway) = mock_gateway().await;
        let (lifetime, mut ended) = watch::channel(());
        let server = tokio::spawn(async move {
            reject_nat_pmp(&router).await;
            let (create, peer) = map_request(&router, 120, LOCAL_PORT, Ipv4Addr::UNSPECIFIED).await;
            drop(lifetime);
            let (delete, delete_peer) = map_request(&router, 0, 0, Ipv4Addr::UNSPECIFIED).await;
            assert_eq!(delete_peer, peer);
            assert_eq!(delete[24..36], create[24..36]);
            acknowledge_delete(&router, &delete, peer).await;
        });
        assert!(Lease::setup(gateway, LOCAL_PORT, &mut ended)
            .await
            .is_none());
        server.await.unwrap();
    }

    async fn mock_gateway() -> (UdpSocket, Gateway) {
        let router = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let SocketAddr::V4(gateway) = router.local_addr().unwrap() else {
            panic!("expected an IPv4 mock gateway");
        };
        (router, Gateway::Test(gateway))
    }

    async fn reject_nat_pmp(router: &UdpSocket) {
        let mut request = [0; 60];
        let (size, peer) = receive_request(router, &mut request).await;
        assert_eq!(&request[..size], [0, 0]);
        let unsupported = [0, 128, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        router.send_to(&unsupported, peer).await.unwrap();
    }

    async fn map_request(
        router: &UdpSocket,
        seconds: u32,
        suggested_port: u16,
        suggested_ip: Ipv4Addr,
    ) -> ([u8; 60], SocketAddr) {
        let mut request = [0; 61];
        let (size, peer) = receive_request(router, &mut request).await;
        assert_eq!(size, 60);
        assert_eq!(request[..4], [2, 1, 0, 0]);
        assert_eq!(request[4..8], seconds.to_be_bytes());
        assert_eq!(
            request[8..24],
            Ipv4Addr::LOCALHOST.to_ipv6_mapped().octets()
        );
        assert_eq!(request[36..40], [17, 0, 0, 0]);
        assert_eq!(request[40..42], LOCAL_PORT.to_be_bytes());
        assert_eq!(request[42..44], suggested_port.to_be_bytes());
        assert_eq!(request[44..60], suggested_ip.to_ipv6_mapped().octets());
        (request[..60].try_into().unwrap(), peer)
    }

    async fn receive_request(router: &UdpSocket, request: &mut [u8]) -> (usize, SocketAddr) {
        time::timeout(Duration::from_secs(5), router.recv_from(request))
            .await
            .expect("mapping client stopped sending requests")
            .unwrap()
    }

    fn response(request: &[u8; 60], external: SocketAddrV4, seconds: u32) -> [u8; 60] {
        let mut response = *request;
        response[1] |= 0x80;
        response[4..8].copy_from_slice(&seconds.to_be_bytes());
        response[8..24].fill(0);
        response[42..44].copy_from_slice(&external.port().to_be_bytes());
        response[44..60].copy_from_slice(&external.ip().to_ipv6_mapped().octets());
        response
    }

    async fn acknowledge_delete(router: &UdpSocket, request: &[u8; 60], peer: SocketAddr) {
        let zero = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        router
            .send_to(&response(request, zero, 0), peer)
            .await
            .unwrap();
    }
}
