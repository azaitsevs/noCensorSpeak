use directories::BaseDirs;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

const WAIT: Duration = Duration::from_secs(5);
const POLL: Duration = Duration::from_millis(35);
const IO_TIMEOUT: Duration = Duration::from_millis(150);
const TOKEN_LEN: usize = 64;
const CLOSE_ACK: [u8; 1] = [1];

type Waker = Arc<dyn Fn() + Send + Sync>;

#[derive(Default)]
struct CloseState {
    requested: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

#[derive(Clone, Default)]
pub struct CloseSignal(Arc<CloseState>);

impl CloseSignal {
    pub fn is_requested(&self) -> bool {
        self.0.requested.load(Ordering::Acquire)
    }

    fn request(&self) {
        let waker = {
            let waker = self.0.waker.lock().unwrap();
            if self.0.requested.swap(true, Ordering::AcqRel) {
                return;
            }
            waker.clone()
        };
        if let Some(waker) = waker {
            waker();
        }
    }

    fn set_waker(&self, waker: Waker) {
        let requested = {
            let mut stored = self.0.waker.lock().unwrap();
            *stored = Some(waker.clone());
            self.is_requested()
        };
        if requested {
            waker();
        }
    }
}

struct Owner {
    path: PathBuf,
    address: SocketAddr,
    token: String,
}

impl Owner {
    fn read(path: PathBuf) -> Option<Self> {
        let name = path.file_name()?.to_str()?;
        let (port, token) = name
            .strip_prefix("v1-")?
            .strip_suffix(".lock")?
            .split_once('-')?;
        let port = port.parse::<u16>().ok().filter(|port| *port != 0)?;
        if token.len() != TOKEN_LEN || !token.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let token = token.to_owned();
        Some(Self {
            path,
            address: SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            token,
        })
    }

    fn is_live(&self) -> io::Result<bool> {
        let file = match OpenOptions::new().read(true).write(true).open(&self.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
            Err(error) => return Err(error),
        };
        match file.try_lock() {
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(error)) => Err(error),
            Ok(()) => {
                drop(file);
                match fs::remove_file(&self.path) {
                    Ok(()) => Ok(false),
                    Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
                    Err(error) => Err(error),
                }
            }
        }
    }

    fn send_close(&self, deadline: Instant) -> io::Result<()> {
        let timeout = io_timeout(deadline)?;
        let mut stream = TcpStream::connect_timeout(&self.address, timeout)?;
        stream.set_write_timeout(Some(io_timeout(deadline)?))?;
        stream.write_all(self.token.as_bytes())?;
        stream.set_read_timeout(Some(io_timeout(deadline)?))?;
        let mut reply = [0];
        stream.read_exact(&mut reply)?;
        if reply == CLOSE_ACK {
            Ok(())
        } else {
            Err(io::ErrorKind::InvalidData.into())
        }
    }
}

fn io_timeout(deadline: Instant) -> io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(io::ErrorKind::TimedOut.into());
    }
    Ok(remaining.min(IO_TIMEOUT))
}

enum Profile {
    Primary,
    Pending(Vec<Owner>),
    Isolated,
}

pub struct Instance {
    registry: PathBuf,
    owner: Owner,
    lock: Option<File>,
    profile: Profile,
    close: CloseSignal,
    stopping: Arc<AtomicBool>,
    listener: Option<JoinHandle<()>>,
}

impl Instance {
    pub fn acquire() -> Result<Self, String> {
        let base = BaseDirs::new().ok_or("Не удалось определить каталог данных пользователя.")?;
        let registry = base
            .data_local_dir()
            .join(crate::edition::name())
            .join("instances");
        Self::acquire_in(&registry)
    }

    pub(crate) fn acquire_in(registry: &Path) -> Result<Self, String> {
        create_registry(registry).map_err(registry_error)?;
        let close = CloseSignal::default();
        let _gate = lock_registry(registry, Instant::now() + WAIT, &close)?;
        let mut previous = Vec::new();
        for entry in fs::read_dir(registry).map_err(registry_error)? {
            let path = entry.map_err(registry_error)?.path();
            if let Some(owner) = Owner::read(path) {
                if owner.is_live().map_err(registry_error)? {
                    previous.push(owner);
                }
            }
        }

        let profile = if previous.is_empty() {
            Profile::Primary
        } else {
            Profile::Pending(previous)
        };
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).map_err(registry_error)?;
        let address = listener.local_addr().map_err(registry_error)?;
        let token = make_token()?;
        let path = registry.join(format!("v1-{}-{token}.lock", address.port()));
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(registry_error)?;
        lock.lock().map_err(registry_error)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let owner = Owner {
            path,
            address,
            token: token.clone(),
        };
        let thread_close = close.clone();
        let thread_stopping = stopping.clone();
        let listener = match thread::Builder::new()
            .name("instance-listener".into())
            .spawn(move || serve(listener, token, thread_close, thread_stopping))
        {
            Ok(listener) => listener,
            Err(error) => {
                drop(lock);
                let _ = fs::remove_file(&owner.path);
                return Err(registry_error(error));
            }
        };

        Ok(Self {
            registry: registry.to_owned(),
            owner,
            lock: Some(lock),
            profile,
            close,
            stopping,
            listener: Some(listener),
        })
    }

    pub fn has_previous(&self) -> bool {
        matches!(self.profile, Profile::Pending(_))
    }

    pub fn uses_primary_profile(&self) -> bool {
        matches!(self.profile, Profile::Primary)
    }

    pub fn continue_isolated(&mut self) {
        if self.has_previous() {
            self.profile = Profile::Isolated;
        }
    }

    pub fn set_close_waker(&self, waker: impl Fn() + Send + Sync + 'static) {
        self.close.set_waker(Arc::new(waker));
    }

    pub fn should_close(&self) -> bool {
        self.close.is_requested()
    }

    pub fn replace_previous(&mut self) -> Result<(), String> {
        let Profile::Pending(previous) = &self.profile else {
            return Ok(());
        };

        let deadline = Instant::now() + WAIT;
        // New registrations and other promotions wait until this handoff finishes.
        // The snapshot contains every instance that could have the primary profile.
        let _gate = lock_registry(&self.registry, deadline, &self.close)?;
        let mut waiting: Vec<_> = previous.iter().map(|owner| (owner, false)).collect();
        while !waiting.is_empty() {
            check_wait(deadline, &self.close)?;
            let mut index = 0;
            while index < waiting.len() {
                let (owner, sent) = &mut waiting[index];
                if !owner.is_live().map_err(registry_error)? {
                    waiting.swap_remove(index);
                    continue;
                }
                if !*sent && owner.send_close(deadline).is_ok() {
                    *sent = true;
                }
                index += 1;
            }
            if !waiting.is_empty() {
                wait_briefly(deadline);
            }
        }
        if self.should_close() {
            return Err(closing_error());
        }
        self.profile = Profile::Primary;
        Ok(())
    }
}

impl Drop for Instance {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        let _ = TcpStream::connect_timeout(&self.owner.address, IO_TIMEOUT);
        if let Some(listener) = self.listener.take() {
            let _ = listener.join();
        }
        // Leave the registration locked until shutdown has finished using the primary profile.
        // Cleanup of released records is serialized by the registry lock to avoid Windows
        // delete-pending races with another process probing the record.
        drop(self.lock.take());
        if let Ok(_gate) = try_lock_registry(&self.registry) {
            let _ = fs::remove_file(&self.owner.path);
        }
    }
}

fn serve(listener: TcpListener, token: String, close: CloseSignal, stopping: Arc<AtomicBool>) {
    for connection in listener.incoming() {
        if stopping.load(Ordering::Acquire) {
            break;
        }
        let Ok(mut connection) = connection else {
            break;
        };
        let mut request = [0; TOKEN_LEN];
        if read_token(&mut connection, &mut request).is_ok()
            && bool::from(request.ct_eq(token.as_bytes()))
        {
            close.request();
            if connection.set_write_timeout(Some(IO_TIMEOUT)).is_ok() {
                let _ = connection.write_all(&CLOSE_ACK);
            }
        }
    }
}

fn read_token(stream: &mut TcpStream, mut buffer: &mut [u8]) -> io::Result<()> {
    let deadline = Instant::now() + IO_TIMEOUT;
    while !buffer.is_empty() {
        stream.set_read_timeout(Some(io_timeout(deadline)?))?;
        let received = stream.read(buffer)?;
        if received == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buffer = &mut buffer[received..];
    }
    Ok(())
}

fn make_token() -> Result<String, String> {
    let mut bytes = [0; TOKEN_LEN / 2];
    getrandom::getrandom(&mut bytes)
        .map_err(|error| format!("Не удалось создать идентификатор запуска ({error})."))?;
    let mut token = String::with_capacity(TOKEN_LEN);
    for byte in bytes {
        write!(token, "{byte:02x}").expect("formatting to a string cannot fail");
    }
    Ok(token)
}

fn create_registry(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.recursive(true).create(path)
}

fn open_gate(registry: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(registry.join("registry.lock"))
}

fn try_lock_registry(registry: &Path) -> Result<File, TryLockError> {
    let file = open_gate(registry).map_err(TryLockError::Error)?;
    file.try_lock()?;
    Ok(file)
}

fn lock_registry(registry: &Path, deadline: Instant, close: &CloseSignal) -> Result<File, String> {
    let file = open_gate(registry).map_err(registry_error)?;
    loop {
        check_wait(deadline, close)?;
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => wait_briefly(deadline),
            Err(TryLockError::Error(error)) => return Err(registry_error(error)),
        }
    }
}

fn check_wait(deadline: Instant, close: &CloseSignal) -> Result<(), String> {
    if close.is_requested() {
        return Err(closing_error());
    }
    if Instant::now() >= deadline {
        return Err("Не удалось дождаться закрытия запущенных экземпляров noCensorSpeak.".into());
    }
    Ok(())
}

fn wait_briefly(deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    thread::sleep(remaining.min(POLL));
}

fn registry_error(error: io::Error) -> String {
    format!("Не удалось проверить запущенные экземпляры noCensorSpeak ({error}).")
}

fn closing_error() -> String {
    "Другой экземпляр noCensorSpeak запросил закрытие этого окна.".into()
}
