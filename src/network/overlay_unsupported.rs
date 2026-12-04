use std::net::SocketAddr;
use tokio::sync::watch;

pub(super) struct Bridge;
#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Starting,
    Ready,
    Unavailable,
    Stopped(String),
}
#[allow(dead_code)]
pub(super) enum GuestProgress {
    Searching,
    Connecting,
}
impl Bridge {
    pub(super) fn status(&self) -> watch::Receiver<Status> {
        watch::channel(Status::Unavailable).1
    }
}
const UNSUPPORTED: &str =
    "Поиск комнаты через интернет доступен в сборке noCensorSpeak для Windows.";
pub(super) async fn host(_: SocketAddr) -> Result<(Bridge, [u8; 32]), String> {
    Err(UNSUPPORTED.into())
}
pub(super) async fn guest(
    _: [u8; 32],
    _: SocketAddr,
    _: impl FnMut(GuestProgress),
) -> Result<(Bridge, SocketAddr), String> {
    Err(UNSUPPORTED.into())
}
