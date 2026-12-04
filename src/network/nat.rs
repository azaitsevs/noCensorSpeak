mod pcp;

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::sync::watch;
use tokio::time::{self, Instant};

const GATEWAY_PORT: u16 = 5351;
const EXTERNAL_ADDRESS: u8 = 0;
const UDP_MAPPING: u8 = 1;
const DESIRED_SECONDS: u32 = 120;
const NEGOTIATION_BUDGET: Duration = Duration::from_millis(1300);
const REMOVAL_BUDGET: Duration = Duration::from_millis(100);

pub(super) enum Gateway {
    Default,
    #[cfg(test)]
    Test(SocketAddrV4),
}

impl Gateway {
    fn address(self) -> Option<SocketAddrV4> {
        match self {
            Self::Default => {
                let gateway = default_gateway()?;
                if gateway.is_private() || gateway.is_link_local() || shared_network(gateway) {
                    Some(SocketAddrV4::new(gateway, GATEWAY_PORT))
                } else {
                    None
                }
            }
            #[cfg(test)]
            Self::Test(address) => Some(address),
        }
    }
}

pub(super) struct Lease {
    client: Client,
    grant: Grant,
}

impl Lease {
    pub(super) async fn setup(
        gateway: Gateway,
        port: u16,
        ended: &mut watch::Receiver<()>,
    ) -> Option<Self> {
        if port == 0 {
            return None;
        }
        let address = gateway.address()?;
        let deadline = Instant::now() + NEGOTIATION_BUDGET;
        let mut nat_pmp = tokio::select! {
            biased;
            _ = ended.changed() => return None,
            result = time::timeout_at(deadline, NatPmp::connect(address, port)) => result.ok()?.ok()?,
        };
        let (grant, cancelled) = tokio::select! {
            biased;
            _ = ended.changed() => (None, true),
            result = time::timeout_at(deadline, nat_pmp.map(port)) => (result.ok().flatten(), false),
        };
        if let Some(grant) = grant {
            return Some(Self {
                client: Client::NatPmp(nat_pmp),
                grant,
            });
        }
        nat_pmp.remove().await;
        if cancelled {
            return None;
        }

        let mut pcp = pcp::Client::new(nat_pmp.socket, port)?;
        let grant = tokio::select! {
            biased;
            _ = ended.changed() => None,
            grant = pcp.map(None) => grant,
        };
        if let Some(grant) = grant {
            return Some(Self {
                client: Client::Pcp(pcp),
                grant,
            });
        }
        pcp.remove().await;
        None
    }

    pub(super) fn address(&self) -> SocketAddr {
        self.grant.address.into()
    }

    pub(super) async fn maintain(
        mut self,
        changes: watch::Sender<Option<SocketAddr>>,
        mut ended: watch::Receiver<bool>,
    ) {
        loop {
            tokio::select! {
                _ = ended.changed() => break,
                _ = time::sleep_until(self.grant.renew_by) => {}
            }
            let renewal = tokio::select! {
                biased;
                _ = ended.changed() => break,
                result = self.client.renew(&self.grant) => result,
            };
            let Some(next) = renewal else {
                changes.send_replace(None);
                break;
            };
            if next.address != self.grant.address {
                changes.send_replace(Some(next.address.into()));
            }
            self.grant = next;
        }
        self.client.remove().await;
    }
}

struct Grant {
    address: SocketAddrV4,
    renew_by: Instant,
    expires: Instant,
}

enum Client {
    NatPmp(NatPmp),
    Pcp(pcp::Client),
}

impl Client {
    async fn renew(&mut self, grant: &Grant) -> Option<Grant> {
        match self {
            Self::NatPmp(client) => {
                let deadline = grant.expires.min(Instant::now() + NEGOTIATION_BUDGET);
                time::timeout_at(deadline, client.map(grant.address.port()))
                    .await
                    .ok()?
            }
            Self::Pcp(client) => client.map(Some(grant)).await,
        }
    }

    async fn remove(&self) {
        match self {
            Self::NatPmp(client) => client.remove().await,
            Self::Pcp(client) => client.remove().await,
        }
    }
}

struct NatPmp {
    socket: UdpSocket,
    local_port: u16,
    attempted_mapping: bool,
}

impl NatPmp {
    async fn connect(gateway: SocketAddrV4, local_port: u16) -> std::io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        socket.connect(gateway).await?;
        Ok(Self {
            socket,
            local_port,
            attempted_mapping: false,
        })
    }

    async fn map(&mut self, suggested_port: u16) -> Option<Grant> {
        let ip_response = self.request(&[0, EXTERNAL_ADDRESS], 12, None).await?;
        let external_ip = Ipv4Addr::new(
            ip_response[8],
            ip_response[9],
            ip_response[10],
            ip_response[11],
        );
        if !public_address(external_ip) {
            return None;
        }

        self.attempted_mapping = true;
        // Use the request time as a conservative bound on when the lease started.
        let started = Instant::now();
        let request = udp_request(self.local_port, suggested_port, DESIRED_SECONDS);
        let response = self.request(&request, 16, Some(self.local_port)).await?;
        let port = u16::from_be_bytes([response[10], response[11]]);
        let seconds = u32::from_be_bytes([response[12], response[13], response[14], response[15]]);
        if port == 0 || seconds == 0 {
            return None;
        }

        let duration = Duration::from_secs(u64::from(seconds.min(DESIRED_SECONDS)));
        Some(Grant {
            address: SocketAddrV4::new(external_ip, port),
            renew_by: started + duration / 2,
            expires: started + duration,
        })
    }

    async fn request(
        &self,
        message: &[u8],
        response_size: usize,
        local_port: Option<u16>,
    ) -> Option<[u8; 32]> {
        // RFC 6886 starts retries at 250 ms and doubles the delay. The caller
        // limits the entire exchange so unsupported gateways fall back promptly.
        for wait in [250, 500, 1000] {
            self.socket.send(message).await.ok()?;
            let received = time::timeout(Duration::from_millis(wait), async {
                let mut response = [0; 32];
                loop {
                    let size = self.socket.recv(&mut response).await.ok()?;
                    if size < 4 || response[..2] != [0, message[1] | 0x80] {
                        continue;
                    }
                    if response[2..4] != [0, 0] {
                        return None;
                    }
                    if size == response_size
                        && local_port.is_none_or(|port| port.to_be_bytes() == response[8..10])
                    {
                        return Some(response);
                    }
                }
            })
            .await;
            if let Ok(response) = received {
                return response;
            }
        }
        None
    }

    async fn remove(&self) {
        if self.attempted_mapping {
            let delete = udp_request(self.local_port, 0, 0);
            let _ = time::timeout(REMOVAL_BUDGET, self.socket.send(&delete)).await;
        }
    }
}

fn udp_request(local_port: u16, suggested_port: u16, lifetime: u32) -> [u8; 12] {
    let mut request = [0; 12];
    request[1] = UDP_MAPPING;
    request[4..6].copy_from_slice(&local_port.to_be_bytes());
    request[6..8].copy_from_slice(&suggested_port.to_be_bytes());
    request[8..12].copy_from_slice(&lifetime.to_be_bytes());
    request
}

fn shared_network(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [100, 64..=127, _, _])
}

pub(super) fn public_address(ip: Ipv4Addr) -> bool {
    !ip.is_private()
        && !ip.is_link_local()
        && !ip.is_loopback()
        && !ip.is_documentation()
        && !shared_network(ip)
        && !matches!(
            ip.octets(),
            [0 | 224..=255, _, _, _] | [192, 0, 0, _] | [192, 88, 99, _] | [198, 18 | 19, _, _]
        )
}

#[cfg(windows)]
fn default_gateway() -> Option<Ipv4Addr> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{GetBestRoute, MIB_IPFORWARDROW};

    let mut route = MIB_IPFORWARDROW::default();
    // GetBestRoute reads the OS routing table and does not contact the address.
    let destination = u32::from_ne_bytes([192, 0, 2, 1]);
    // SAFETY: route points to writable storage for the entire output structure.
    let result = unsafe { GetBestRoute(destination, 0, &mut route) };
    if result != 0 || route.dwForwardMask != 0 {
        return None;
    }
    Some(Ipv4Addr::from(route.dwForwardNextHop.to_ne_bytes()))
}

#[cfg(target_os = "linux")]
fn default_gateway() -> Option<Ipv4Addr> {
    parse_linux_routes(&std::fs::read_to_string("/proc/net/route").ok()?)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_routes(table: &str) -> Option<Ipv4Addr> {
    table
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut columns = line.split_whitespace();
            let _interface = columns.next()?;
            let destination = columns.next()?;
            let gateway = u32::from_str_radix(columns.next()?, 16).ok()?;
            let flags = u16::from_str_radix(columns.next()?, 16).ok()?;
            let metric: u32 = columns.nth(2)?.parse().ok()?;
            let mask = columns.next()?;
            if destination != "00000000" || mask != "00000000" || flags & 0x203 != 0x3 {
                return None;
            }
            Some((metric, Ipv4Addr::from(gateway.to_ne_bytes())))
        })
        .min_by_key(|(metric, _)| *metric)
        .map(|(_, gateway)| gateway)
}

#[cfg(not(any(windows, target_os = "linux")))]
fn default_gateway() -> Option<Ipv4Addr> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_public_router_responses() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.1.1",
            "172.16.0.1",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.19.0.1",
            "224.0.0.1",
            "240.0.0.0",
            "255.255.255.255",
        ] {
            assert!(!public_address(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_address(Ipv4Addr::new(93, 184, 216, 34)));
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn linux_selects_the_best_active_default_gateway() {
        let routes = concat!(
            "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT\n",
            "eth0 00000000 0100000A 0001 0 0 0 00000000 0 0 0\n",
            "eth0 00000000 0100A8C0 0003 0 0 90 00000000 0 0 0\n",
            "eth1 00000000 0200A8C0 0003 0 0 12 00000000 0 0 0\n",
            "eth2 00000000 0300A8C0 0203 0 0 5 00000000 0 0 0\n",
        );
        assert_eq!(
            parse_linux_routes(routes),
            Some(Ipv4Addr::new(192, 168, 0, 2))
        );
    }
}
