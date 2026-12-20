use std::fmt::Write as _;
use std::io::{self, Read};
use std::net::{Ipv4Addr, SocketAddr};
use std::os::windows::io::AsRawHandle;
use std::process::{Child, ChildStdout, Command, Stdio};
use std::ptr::null_mut;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, TryRecvError};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{mpsc as async_mpsc, oneshot, watch};
use windows_sys::Win32::System::Pipes::PeekNamedPipe;

use crate::overlay_runtime;

const START_TIMEOUT: Duration = Duration::from_secs(12);
const JOIN_TIMEOUT: Duration = Duration::from_secs(36);
const SHUTDOWN_TIMEOUT: Duration = Duration::from_millis(1200);
const POLL_INTERVAL: Duration = Duration::from_millis(25);
const EXIT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REPORT: usize = 68; // "KEY " and 32 hex-encoded bytes
const START_ERROR: &str = "Не удалось запустить поиск комнаты через интернет. Перезапустите noCensorSpeak и попробуйте снова.";
const SEARCH_ERROR: &str = "Комната не ответила на поиск через интернет. Уточните у создателя, открыта ли комната, и попробуйте снова.";
const DIRECT_ERROR: &str = "Комната ответила, но прямое соединение не установилось. Попробуйте подключиться из другой сети.";
const CLOSED_ERROR: &str = "Соединение с комнатой потеряно";
const PROTOCOL_ERROR: &str = "Неизвестный ответ сетевого модуля noCensorSpeak";

static SUPERVISORS: (Mutex<usize>, Condvar) = (Mutex::new(0), Condvar::new());

pub(super) struct Supervisor;

impl Supervisor {
    pub(super) fn start() -> Self {
        *SUPERVISORS.0.lock().unwrap() += 1;
        Self
    }
}

impl Drop for Supervisor {
    fn drop(&mut self) {
        *SUPERVISORS.0.lock().unwrap() -= 1;
        SUPERVISORS.1.notify_all();
    }
}

pub(crate) fn wait_for_shutdown() {
    // The app has already dropped its network sessions. Let the supervisors
    // finish reaping their own children and removing the extracted files.
    let running = SUPERVISORS.0.lock().unwrap();
    drop(
        SUPERVISORS
            .1
            .wait_timeout_while(running, EXIT_TIMEOUT, |count| *count != 0)
            .unwrap(),
    );
}

pub(super) struct Bridge {
    // Disconnecting this channel closes the child's stdin, even if this
    // bridge's async startup future was canceled.
    _lifetime: Sender<()>,
    status: watch::Receiver<Status>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Status {
    Starting,
    Ready,
    Unavailable,
    Stopped(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum GuestProgress {
    Searching,
    Connecting,
}

impl Bridge {
    pub(super) fn status(&self) -> watch::Receiver<Status> {
        self.status.clone()
    }

    async fn start(
        mode: Mode,
        bootstrap: Option<u16>,
        mut on_progress: impl FnMut(GuestProgress),
    ) -> Result<(Self, Startup), String> {
        let (lifetime, stop) = mpsc::channel();
        let (updates, status) = watch::channel(Status::Starting);
        let (startup, mut output) = oneshot::channel();
        let (spawned, local_ready) = oneshot::channel();
        let (progress, mut reports) = async_mpsc::channel(2);
        let bridge = Self {
            _lifetime: lifetime,
            status,
        };
        let supervisor = Supervisor::start();
        std::thread::Builder::new()
            .name("voice-overlay".into())
            .spawn(move || {
                let _supervisor = supervisor;
                let mut startup = Some(startup);
                let result = run(mode, bootstrap, stop, spawned, &mut startup, &updates, &progress);
                let reason = match result {
                    Ok(()) => String::new(),
                    Err(reason) => reason,
                };
                if let Some(startup) = startup {
                    let _ = startup.send(Err(reason.clone()));
                }
                updates.send_replace(Status::Stopped(reason));
            })
            .map_err(|_| START_ERROR.to_owned())?;

        // A dropped sender also wakes us. In that case output carries the
        // specific extraction or spawn error from the supervisor.
        if tokio::time::timeout(overlay_runtime::LOCAL_START_LIMIT, local_ready)
            .await
            .is_err()
        {
            return Err(START_ERROR.into());
        }
        let time = match mode {
            Mode::Guest(..) => JOIN_TIMEOUT,
            _ => START_TIMEOUT,
        };
        let mut last_progress = None;
        let value = tokio::time::timeout(time, async {
            loop {
                tokio::select! {
                    biased;
                    Some(stage) = reports.recv() => {
                        last_progress = Some(stage);
                        on_progress(stage);
                    }
                    result = &mut output => break result,
                }
            }
        })
        .await
        .map_err(|_| match last_progress {
            None => START_ERROR.to_owned(),
            Some(GuestProgress::Searching) => SEARCH_ERROR.to_owned(),
            Some(GuestProgress::Connecting) => DIRECT_ERROR.to_owned(),
        })?
        .map_err(|_| START_ERROR.to_owned())??;
        Ok((bridge, value))
    }
}

pub(super) async fn host(address: SocketAddr) -> Result<(Bridge, [u8; 32]), String> {
    start_host(address, None).await
}

pub(super) async fn guest(
    key: [u8; 32],
    address: SocketAddr,
    on_progress: impl FnMut(GuestProgress),
) -> Result<(Bridge, SocketAddr), String> {
    #[cfg(test)]
    let bootstrap = TEST_BOOTSTRAP.try_with(|port| *port).ok();
    #[cfg(not(test))]
    let bootstrap = None;
    start_guest(key, address, bootstrap, on_progress).await
}

async fn start_host(
    address: SocketAddr,
    bootstrap: Option<u16>,
) -> Result<(Bridge, [u8; 32]), String> {
    let (bridge, Startup::Key(key)) =
        Bridge::start(Mode::Host(loopback_port(address)?), bootstrap, |_| {}).await?
    else {
        return Err(PROTOCOL_ERROR.into());
    };
    Ok((bridge, key))
}

async fn start_guest(
    key: [u8; 32],
    address: SocketAddr,
    bootstrap: Option<u16>,
    on_progress: impl FnMut(GuestProgress),
) -> Result<(Bridge, SocketAddr), String> {
    let (bridge, Startup::Port(port)) = Bridge::start(
        Mode::Guest(loopback_port(address)?, key),
        bootstrap,
        on_progress,
    )
    .await?
    else {
        return Err(PROTOCOL_ERROR.into());
    };
    Ok((bridge, SocketAddr::from((Ipv4Addr::LOCALHOST, port))))
}

fn loopback_port(address: SocketAddr) -> Result<u16, String> {
    if address.ip() != Ipv4Addr::LOCALHOST || address.port() == 0 {
        return Err(START_ERROR.into());
    }
    Ok(address.port())
}

#[derive(Clone, Copy)]
enum Mode {
    Host(u16),
    Guest(u16, [u8; 32]),
    #[cfg(test)]
    Bootstrap,
}

impl Mode {
    fn arguments(self, command: &mut Command, bootstrap: Option<u16>) {
        match self {
            Self::Host(port) => command.arg("host").arg(port.to_string()),
            Self::Guest(port, key) => {
                let mut text = String::with_capacity(64);
                for byte in key {
                    let _ = write!(text, "{byte:02x}");
                }
                command.arg("guest").arg(port.to_string()).arg(text)
            }
            #[cfg(test)]
            Self::Bootstrap => command.arg("--test-bootstrap"),
        };
        if let Some(port) = bootstrap {
            command.arg(format!("--test-bootstrap={port}"));
        }
    }

    fn startup(self, line: &str) -> Option<Startup> {
        if matches!(self, Self::Host(_)) {
            let bytes = line.strip_prefix("KEY ")?.as_bytes();
            if bytes.len() != 64 {
                return None;
            }
            let mut key = [0; 32];
            for (byte, pair) in key.iter_mut().zip(bytes.chunks_exact(2)) {
                *byte = hex_digit(pair[0])? << 4 | hex_digit(pair[1])?;
            }
            Some(Startup::Key(key))
        } else {
            let digits = line.strip_prefix("PORT ")?;
            if digits.len() > 5 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return None;
            }
            let port = digits.parse().ok().filter(|port| *port != 0)?;
            Some(Startup::Port(port))
        }
    }
}

enum Startup {
    Key([u8; 32]),
    Port(u16),
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

type StartupSender = Option<oneshot::Sender<Result<Startup, String>>>;

fn run(
    mode: Mode,
    bootstrap: Option<u16>,
    stop: Receiver<()>,
    spawned: oneshot::Sender<()>,
    startup: &mut StartupSender,
    status: &watch::Sender<Status>,
    progress: &async_mpsc::Sender<GuestProgress>,
) -> Result<(), String> {
    let runtime = overlay_runtime::prepare()?;
    if stop.try_recv() != Err(TryRecvError::Empty) {
        return Ok(());
    }
    let mut command = runtime.command();
    mode.arguments(&mut command, bootstrap);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(if cfg!(test) {
            Stdio::inherit()
        } else {
            Stdio::null()
        })
        .spawn()
        .map(Process)
        .map_err(|error| format!("{START_ERROR} ({error})"))?;
    let stdout = child.0.stdout.take().ok_or(START_ERROR)?;
    if spawned.send(()).is_err() {
        return Ok(());
    }
    monitor(mode, &mut child.0, stdout, stop, startup, status, progress)
}

pub(super) struct Process(pub(super) Child);

impl Drop for Process {
    fn drop(&mut self) {
        // The child also observes EOF if Windows closes these handles when
        // noCensorSpeak exits. Give it time to withdraw a live DHT announcement.
        drop(self.0.stdin.take());
        let deadline = Instant::now() + SHUTDOWN_TIMEOUT;
        while matches!(self.0.try_wait(), Ok(None)) && Instant::now() < deadline {
            std::thread::sleep(POLL_INTERVAL);
        }
        if !matches!(self.0.try_wait(), Ok(Some(_))) && self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

fn monitor(
    mode: Mode,
    child: &mut Child,
    mut stdout: ChildStdout,
    stop: Receiver<()>,
    startup: &mut StartupSender,
    status: &watch::Sender<Status>,
    progress: &async_mpsc::Sender<GuestProgress>,
) -> Result<(), String> {
    let mut report = [0; MAX_REPORT];
    let mut used = 0;
    let mut chunk = [0; 256];
    loop {
        if stop.try_recv() != Err(TryRecvError::Empty) {
            return Ok(());
        }
        let ended = || {
            if startup.is_some() {
                START_ERROR
            } else {
                CLOSED_ERROR
            }
        };
        let available = pipe_bytes(&stdout).map_err(|error| pipe_error(ended(), error))?;
        if available == 0 {
            if !matches!(child.try_wait(), Ok(None)) {
                return Err(ended().into());
            }
            if stop.recv_timeout(POLL_INTERVAL) != Err(RecvTimeoutError::Timeout) {
                return Ok(());
            }
            continue;
        }

        let limit = available.min(chunk.len());
        let read = stdout
            .read(&mut chunk[..limit])
            .map_err(|error| pipe_error(ended(), error))?;
        if read == 0 {
            return Err(ended().into());
        }
        for &byte in &chunk[..read] {
            if byte == b'\n' {
                let line = std::str::from_utf8(&report[..used]).map_err(|_| PROTOCOL_ERROR)?;
                if !report_status(mode, line, startup, status, progress)? {
                    return Ok(());
                }
                used = 0;
            } else if let Some(next) = report.get_mut(used) {
                *next = byte;
                used += 1;
            } else {
                return Err(PROTOCOL_ERROR.into());
            }
        }
    }
}

fn pipe_error(reason: &str, error: io::Error) -> String {
    if cfg!(test) {
        format!("{reason} ({error})")
    } else {
        reason.to_owned()
    }
}

fn pipe_bytes(stdout: &ChildStdout) -> io::Result<usize> {
    let mut available = 0;
    // This worker owns the only reader and never requests more bytes than
    // are already available in the pipe.
    let result = unsafe {
        PeekNamedPipe(
            stdout.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    };
    if result == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available as usize)
}

fn report_status(
    mode: Mode,
    line: &str,
    startup: &mut StartupSender,
    status: &watch::Sender<Status>,
    progress: &async_mpsc::Sender<GuestProgress>,
) -> Result<bool, String> {
    match line {
        "ERROR SEARCH" => return Err(SEARCH_ERROR.into()),
        "ERROR DIRECT" => return Err(DIRECT_ERROR.into()),
        "ERROR CLOSED" => return Err(CLOSED_ERROR.into()),
        "ERROR START" => return Err(START_ERROR.into()),
        _ => {}
    }
    if startup.is_some() && matches!(mode, Mode::Guest(..)) {
        let stage = match line {
            "SEARCHING" => Some(GuestProgress::Searching),
            "PUNCHING" => Some(GuestProgress::Connecting),
            _ => None,
        };
        if let Some(stage) = stage {
            let _ = progress.try_send(stage);
            return Ok(true);
        }
    }
    if let Some(sender) = startup.take() {
        let Some(output) = mode.startup(line) else {
            *startup = Some(sender);
            return Err(PROTOCOL_ERROR.into());
        };
        if !matches!(mode, Mode::Host(_)) {
            status.send_replace(Status::Ready);
        }
        return Ok(sender.send(Ok(output)).is_ok());
    }
    if !matches!(mode, Mode::Host(_)) {
        return Err(PROTOCOL_ERROR.into());
    }
    let next = match line {
        "READY" => Status::Ready,
        "UNAVAILABLE" => Status::Unavailable,
        _ => return Err(PROTOCOL_ERROR.into()),
    };
    status.send_if_modified(|current| {
        if *current == next {
            return false;
        }
        *current = next;
        true
    });
    Ok(true)
}

#[cfg(test)]
tokio::task_local! {
    static TEST_BOOTSTRAP: u16;
}

#[cfg(test)]
pub(super) struct TestNetwork {
    _bridge: Bridge,
    bootstrap_port: u16,
}

#[cfg(test)]
impl TestNetwork {
    pub(super) async fn start() -> Result<Self, String> {
        let (bridge, Startup::Port(bootstrap_port)) =
            Bridge::start(Mode::Bootstrap, None, |_| {}).await?
        else {
            return Err(PROTOCOL_ERROR.into());
        };
        Ok(Self {
            _bridge: bridge,
            bootstrap_port,
        })
    }

    pub(super) async fn host(&self, address: SocketAddr) -> Result<(Bridge, [u8; 32]), String> {
        start_host(address, Some(self.bootstrap_port)).await
    }

    pub(super) async fn scope<F: std::future::Future>(&self, future: F) -> F::Output {
        TEST_BOOTSTRAP.scope(self.bootstrap_port, future).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn dropping_bridge_closes_its_pipe_and_publishes_stopped() {
        let (bridge, _) = Bridge::start(Mode::Bootstrap, None, |_| {}).await.unwrap();
        let mut status = bridge.status();
        assert_eq!(*status.borrow_and_update(), Status::Ready);

        drop(bridge);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !matches!(*status.borrow_and_update(), Status::Stopped(_)) {
                status.changed().await.unwrap();
            }
        })
        .await
        .expect("the worker should publish Stopped after reaping the bridge");
        assert_eq!(*status.borrow(), Status::Stopped(String::new()));
    }
}
