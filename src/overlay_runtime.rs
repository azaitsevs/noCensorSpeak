#[path = "../overlay/archive.rs"]
mod archive;

use std::ffi::{c_void, OsString};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, BufWriter, Read, Write};
use std::mem::{size_of, MaybeUninit};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::MetadataExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use directories::BaseDirs;
use flate2::read::GzDecoder;
use windows_sys::core::PWSTR;
use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenUser, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT};
use windows_sys::Win32::System::SystemInformation::{GetSystemDirectoryW, GetWindowsDirectoryW};
use windows_sys::Win32::System::Threading::{
    GetCurrentProcess, OpenProcessToken, CREATE_NO_WINDOW,
};

const BUNDLE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/voice-runtime.gz"));

// Local file preparation and process creation are not network round trips.
pub(crate) const LOCAL_START_LIMIT: Duration = Duration::from_secs(45);
static CURRENT: Mutex<Weak<Runtime>> = Mutex::new(Weak::new());

// The main thread keeps a strong lease for this process only. No child, socket,
// user state or extracted file is shared with another application instance.
pub(crate) fn warm_up() -> Option<JoinHandle<Result<Arc<Runtime>, String>>> {
    thread::Builder::new()
        .name("prepare-network".into())
        .spawn(prepare)
        .ok()
}

pub(super) struct Runtime {
    directory: PathBuf,
    system_root: OsString,
    system_directory: OsString,
}

impl Runtime {
    pub(super) fn command(&self) -> Command {
        self.entry("voice/bridge.cjs")
    }

    pub(super) fn relay_command(&self) -> Command {
        self.entry("relay/overlay/ipc-bridge.cjs")
    }

    fn entry(&self, script: &str) -> Command {
        let mut command = Command::new(self.directory.join("node.exe"));
        command
            .arg("--no-global-search-paths")
            .arg(self.directory.join(script))
            .current_dir(&self.directory)
            .env_clear()
            .env("SystemRoot", &self.system_root)
            .env("PATH", &self.system_directory)
            .env("TEMP", &self.directory)
            .env("TMP", &self.directory)
            .creation_flags(CREATE_NO_WINDOW);
        command
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.directory);
    }
}

pub(super) fn prepare() -> Result<Arc<Runtime>, String> {
    // Called only on worker threads. Concurrent bridge requests wait for the
    // first extraction. A failed extraction is discarded and can be retried.
    let mut current = CURRENT.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(runtime) = current.upgrade() {
        return Ok(runtime);
    }
    let runtime = (|| -> io::Result<Runtime> {
        let system_root = system_directory(GetWindowsDirectoryW)?;
        let system_directory = system_directory(GetSystemDirectoryW)?;
        let directory = private_directory()?;
        let runtime = Runtime {
            directory,
            system_root,
            system_directory,
        };
        unpack(GzDecoder::new(BUNDLE), &runtime.directory)?;
        Ok(runtime)
    })()
    .map_err(|error| format!("Не удалось подготовить встроенный сетевой модуль: {error}"))?;
    let runtime = Arc::new(runtime);
    *current = Arc::downgrade(&runtime);
    Ok(runtime)
}

fn unpack(mut input: impl Read, directory: &Path) -> io::Result<()> {
    if read_array::<8>(&mut input)? != *archive::MAGIC {
        return Err(invalid_bundle());
    }
    let count = u16::from_le_bytes(read_array(&mut input)?);
    if !(1..=archive::MAX_FILES).contains(&count) {
        return Err(invalid_bundle());
    }

    let mut remaining = archive::MAX_TOTAL_BYTES;
    for _ in 0..count {
        let path_length = u16::from_le_bytes(read_array(&mut input)?);
        let size = u64::from(u32::from_le_bytes(read_array(&mut input)?));
        if !(1..=archive::MAX_PATH).contains(&path_length) || size > remaining {
            return Err(invalid_bundle());
        }
        remaining -= size;
        let mut path = vec![0; usize::from(path_length)];
        input.read_exact(&mut path)?;
        let path = std::str::from_utf8(&path).map_err(|_| invalid_bundle())?;
        if !archive::valid_path(path) {
            return Err(invalid_bundle());
        }

        let destination = directory.join(path);
        if let Some(parent) = destination.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(destination)?;
        let mut file = BufWriter::with_capacity(size.min(256 * 1024) as usize, file);
        if io::copy(&mut (&mut input).take(size), &mut file)? != size {
            return Err(invalid_bundle());
        }
        file.flush()?;
    }

    // Read to the end so the decoder verifies the gzip trailer.
    if input.read(&mut [0])? != 0 {
        return Err(invalid_bundle());
    }
    Ok(())
}

fn read_array<const N: usize>(input: &mut impl Read) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

#[cfg(test)]
#[test]
fn warmup_and_simultaneous_bridges_share_one_complete_runtime() {
    let start = std::time::Instant::now();
    let first = warm_up().unwrap();
    let second = warm_up().unwrap();
    let a = first.join().unwrap().unwrap();
    let b = second.join().unwrap().unwrap();
    assert!(Arc::ptr_eq(&a, &b));
    for path in ["node.exe", "voice/bridge.cjs", "relay/overlay/ipc-bridge.cjs"] {
        assert!(a.directory.join(path).is_file());
    }
    let cold = start.elapsed();
    drop(a);
    let again = std::time::Instant::now();
    let next = prepare().unwrap();
    assert!(Arc::ptr_eq(&b, &next));
    println!("Local startup {cold:?}, reuse {:?}", again.elapsed());
}

fn invalid_bundle() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "повреждён пакет сетевого модуля",
    )
}

fn private_directory() -> io::Result<PathBuf> {
    // Use the user's known folder since the inherited temp directory can point anywhere.
    let base = BaseDirs::new().ok_or_else(|| io::Error::other("не найдена папка профиля"))?;
    let directory = base.data_local_dir().join("Temp");
    match fs::create_dir(&directory) {
        Ok(()) => (),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(error),
    }
    let metadata = fs::symlink_metadata(&directory)?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other("недоступна папка временных файлов"));
    }

    let user = user_sid()?;
    let sddl = format!("D:P(A;OICI;FA;;;{user})(A;OICI;FA;;;SY)");
    let sddl: Vec<_> = sddl.encode_utf16().chain([0]).collect();
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let descriptor = LocalAllocation(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let canonical_directory = directory.canonicalize()?;
    for _ in 0..4 {
        let mut random = [0; 16];
        getrandom::getrandom(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let mut name = String::from("nocensorspeak-voice-");
        for byte in random {
            write!(name, "{byte:02x}").unwrap();
        }
        let path = canonical_directory.join(&name);
        let wide: Vec<_> = path.as_os_str().encode_wide().chain([0]).collect();
        // The protected DACL is applied when the directory is created. Its children inherit it.
        if unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) } != 0 {
            return Ok(directory.join(name));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32) {
            return Err(error);
        }
    }
    Err(io::ErrorKind::AlreadyExists.into())
}

fn user_sid() -> io::Result<String> {
    let mut handle = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut length = 0;
    unsafe { GetTokenInformation(token.as_raw_handle(), TokenUser, null_mut(), 0, &mut length) };
    if length < size_of::<TOKEN_USER>() as u32 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer =
        vec![MaybeUninit::<usize>::uninit(); (length as usize).div_ceil(size_of::<usize>())];
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buffer.as_mut_ptr().cast(),
            length,
            &mut length,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let user = unsafe { &*buffer.as_ptr().cast::<TOKEN_USER>() };
    let mut sid = null_mut();
    if unsafe { ConvertSidToStringSidW(user.User.Sid, &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let _allocation = LocalAllocation(sid.cast());
    let count = (0..)
        .take_while(|&index| unsafe { *sid.add(index) != 0 })
        .count();
    String::from_utf16(unsafe { std::slice::from_raw_parts(sid, count) }).map_err(io::Error::other)
}

struct LocalAllocation(*mut c_void);

impl Drop for LocalAllocation {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

pub(crate) fn system_directory(
    read: unsafe extern "system" fn(PWSTR, u32) -> u32,
) -> io::Result<OsString> {
    let mut buffer = [0; 260];
    let length = unsafe { read(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    match length {
        0 => Err(io::Error::last_os_error()),
        n if n < buffer.len() => Ok(OsString::from_wide(&buffer[..n])),
        _ => Err(io::Error::other("слишком длинный путь к системным файлам")),
    }
}
