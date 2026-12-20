use super::overlay::{Process, Supervisor};
use crate::overlay_runtime;
use serde_json::Value;
use std::fmt::Write as _;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, SocketAddr};
use std::process::Stdio;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::thread;
use std::time::Duration;
use tokio::sync::{mpsc as channel, oneshot};
use zeroize::Zeroizing;

const STOPPED: &str = "Сетевой модуль noCensorSpeak завершил работу";
const START_ERROR: &str = "Не удалось запустить сетевой модуль noCensorSpeak";
const MAX_COMMAND: usize = 65536;
const MAX_REPORT: usize = 4096;

pub(super) struct Bridge {
    commands: channel::Sender<Zeroizing<Vec<u8>>>,
    reports: channel::Receiver<String>,
    _lifetime: mpsc::Sender<()>,
}

impl Bridge {
    pub(super) async fn host(address: SocketAddr) -> Result<Self, String> {
        Self::start(address, None).await
    }

    pub(super) async fn guest(address: SocketAddr, key: [u8; 32]) -> Result<Self, String> {
        Self::start(address, Some(key)).await
    }

    async fn start(address: SocketAddr, key: Option<[u8; 32]>) -> Result<Self, String> {
        if address.ip() != Ipv4Addr::LOCALHOST || address.port() == 0 {
            return Err(START_ERROR.into());
        }
        let (commands, mut input) = channel::channel::<Zeroizing<Vec<u8>>>(32);
        let (output, reports) = channel::channel(128);
        let (life, stop) = mpsc::channel();
        let (started, ready) = oneshot::channel();
        let guard = Supervisor::start();
        thread::Builder::new()
            .name("relay-bridge".into())
            .spawn(move || {
                let _guard = guard;
                let runtime = match overlay_runtime::prepare() {
                    Ok(runtime) => runtime,
                    Err(err) => {
                        let _ = started.send(Err(err));
                        return;
                    }
                };
                if started.is_closed() {
                    return;
                }
                let mut cmd = runtime.relay_command();
                cmd.arg(if key.is_some() { "guest" } else { "host" })
                    .arg(address.port().to_string());
                if let Some(key) = key {
                    let mut hex = String::with_capacity(64);
                    for byte in key {
                        write!(hex, "{byte:02x}").unwrap();
                    }
                    cmd.arg(hex);
                }
                let Ok(child) = cmd
                    .args(["--ipc-version", "2"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::null())
                    .spawn()
                else {
                    let _ = started.send(Err(START_ERROR.into()));
                    return;
                };
                let mut child = Process(child);
                let mut writer = child.0.stdin.take().unwrap();
                let mut reader = BufReader::new(child.0.stdout.take().unwrap());
                let tx = thread::Builder::new()
                    .name("relay-commands".into())
                    .spawn(move || {
                        while let Some(bytes) = input.blocking_recv() {
                            if writer.write_all(&bytes).is_err() {
                                break;
                            }
                        }
                    });
                let rx = thread::Builder::new()
                    .name("relay-events".into())
                    .spawn(move || loop {
                        let mut bytes = Vec::new();
                        let read = (&mut reader)
                            .take(MAX_REPORT as u64 + 1)
                            .read_until(b'\n', &mut bytes);
                        if read.is_err() || bytes.pop() != Some(b'\n') {
                            break;
                        }
                        let Ok(line) = String::from_utf8(bytes) else {
                            break;
                        };
                        if output.blocking_send(line).is_err() {
                            break;
                        }
                    });
                if tx.is_err() || rx.is_err() || started.send(Ok(())).is_err() {
                    return;
                }
                while stop.recv_timeout(Duration::from_millis(80)) == Err(RecvTimeoutError::Timeout)
                    && matches!(child.0.try_wait(), Ok(None))
                {}
                // Reap the child before releasing our lease on its runtime.
            })
            .map_err(|_| START_ERROR)?;
        let bridge = Self {
            commands,
            reports,
            _lifetime: life,
        };
        tokio::time::timeout(overlay_runtime::LOCAL_START_LIMIT, ready)
            .await
            .map_err(|_| START_ERROR)?
            .map_err(|_| START_ERROR)??;
        Ok(bridge)
    }

    pub(super) async fn send(&mut self, message: &Value) -> Result<(), String> {
        let mut bytes = Zeroizing::new(serde_json::to_vec(message).map_err(|_| START_ERROR)?);
        if bytes.len() > MAX_COMMAND {
            return Err("Команда сетевого модуля превышает 64 КиБ".into());
        }
        bytes.push(b'\n');
        self.commands
            .send(bytes)
            .await
            .map_err(|_| STOPPED.to_owned())
    }

    pub(super) async fn next_line(&mut self) -> Result<String, String> {
        self.reports.recv().await.ok_or_else(|| STOPPED.to_owned())
    }
}
