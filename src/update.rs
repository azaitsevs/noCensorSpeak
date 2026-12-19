//! Windows updates. Fetch public release metadata once, download only on request.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use windows_sys::Win32::System::{
    SystemInformation::GetSystemDirectoryW, Threading::CREATE_NO_WINDOW,
};

const LATEST: &str = "https://api.github.com/repos/azaitsevs/noCensorSpeak/releases/latest";
const DOWNLOAD: &str = "https://github.com/azaitsevs/noCensorSpeak/releases/download";
const MAX_SIZE: usize = 160 * 1024 * 1024;

#[derive(Deserialize)]
struct Release {
    draft: bool,
    prerelease: bool,
    tag_name: String,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    size: usize,
    digest: Option<String>,
    browser_download_url: String,
}

#[derive(Clone, Debug)]
pub(crate) struct Offer {
    pub tag: String,
    size: usize,
    hash: String,
    url: String,
}

fn version(raw: &str) -> Option<[u32; 3]> {
    let mut parts = raw.split('.');
    let mut result = [0; 3];
    for component in &mut result {
        let p = parts.next()?;
        if !p.bytes().all(|c| c.is_ascii_digit()) || (p.len() > 1 && p.starts_with('0')) {
            return None;
        }
        *component = p.parse().ok()?;
    }
    parts.next().is_none().then_some(result)
}
fn invalid() -> io::Error {
    io::Error::other("Release validation failed")
}

fn parse(bytes: &[u8], current: &str) -> io::Result<Option<Offer>> {
    let release: Release = serde_json::from_slice(bytes).map_err(|_| invalid())?;
    if release.draft || release.prerelease {
        return Ok(None);
    }
    let tag = release.tag_name;
    let next = tag
        .strip_prefix('v')
        .and_then(version)
        .ok_or_else(invalid)?;
    if next <= version(current).ok_or_else(invalid)? {
        return Ok(None);
    }
    let asset = release
        .assets
        .into_iter()
        .find(|a| a.name == "noCensorSpeak.exe")
        .ok_or_else(invalid)?;
    let url = format!("{DOWNLOAD}/{tag}/noCensorSpeak.exe");
    let hash = asset
        .digest
        .as_deref()
        .and_then(|d| d.strip_prefix("sha256:"))
        .ok_or_else(invalid)?;
    if asset.browser_download_url != url
        || !(1_000_000..=MAX_SIZE).contains(&asset.size)
        || hash.len() != 64
        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(invalid());
    }
    Ok(Some(Offer {
        tag,
        size: asset.size,
        hash: hash.to_ascii_lowercase(),
        url,
    }))
}

// Use Windows' own HTTPS client. Disable user curl configuration and never pass
// room/profile data, credentials, or command lines through a shell.
fn get(
    url: &str,
    limit: usize,
    timeout: &str,
    mut progress: impl FnMut(usize),
) -> io::Result<Vec<u8>> {
    let system = PathBuf::from(crate::overlay_runtime::system_directory(
        GetSystemDirectoryW,
    )?);
    let mut child = Command::new(system.join("curl.exe"))
        .current_dir(&system)
        .args([
            "-q",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--location",
            "--max-redirs",
            "5",
            "--connect-timeout",
            "10",
            "--max-time",
            timeout,
            "--max-filesize",
            &limit.to_string(),
            "-A",
            "noCensorSpeak-Update",
            "--url",
            url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let mut read = || -> io::Result<Vec<u8>> {
        let mut input = child.stdout.take().ok_or_else(invalid)?;
        let mut data = Vec::with_capacity(limit.min(4 * 1024 * 1024));
        let mut chunk = [0; 64 * 1024];
        loop {
            let count = input.read(&mut chunk)?;
            if count == 0 {
                break;
            }
            if data.len() + count > limit {
                return Err(invalid());
            }
            data.extend_from_slice(&chunk[..count]);
            progress(data.len());
        }
        Ok(data)
    };
    let data = read();
    if data.is_err() {
        let _ = child.kill();
    }
    if !child.wait()?.success() {
        return Err(invalid());
    }
    data
}

pub(crate) fn check() -> io::Result<Option<Offer>> {
    parse(
        &get(LATEST, 1_048_576, "24", |_| {})?,
        env!("CARGO_PKG_VERSION"),
    )
}
fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}
impl Offer {
    fn verify(&self, bytes: &[u8]) -> io::Result<()> {
        if bytes.len() != self.size || !bytes.starts_with(b"MZ") || digest(bytes) != self.hash {
            return Err(invalid());
        }
        Ok(())
    }
    pub(crate) fn download(&self, mut progress: impl FnMut(u8)) -> io::Result<Vec<u8>> {
        let bytes = get(&self.url, self.size, "600", |n| {
            progress((n * 100 / self.size) as u8)
        })?;
        self.verify(&bytes)?;
        Ok(bytes)
    }
}

struct Restart {
    app: PathBuf,
    backup: PathBuf,
}
static RESTART: OnceLock<Restart> = OnceLock::new();
pub(crate) fn restarting() -> bool {
    RESTART.get().is_some()
}

// All three files must stay on the same volume. Running images can be renamed
// on Windows. The previous binary is retained until the next successful update.
fn swap(app: &Path, backup: &Path, offer: &Offer, bytes: &[u8]) -> io::Result<()> {
    offer.verify(bytes)?;
    let mut random = [0; 16];
    getrandom::getrandom(&mut random).map_err(|_| invalid())?;
    let temp = app.with_file_name(format!("ncs-{:032x}.tmp", u128::from_le_bytes(random)));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temp)?;
    let replace = || -> io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        offer.verify(&fs::read(&temp)?)?;
        fs::rename(app, backup)?;
        if let Err(e) = fs::rename(&temp, app) {
            fs::rename(backup, app)?;
            return Err(e);
        }
        Ok(())
    };
    let result = replace();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

pub(crate) fn install(offer: &Offer, bytes: &[u8]) -> io::Result<()> {
    let app = std::env::current_exe()?;
    let parent = app.parent().ok_or_else(invalid)?;
    let local = directories::BaseDirs::new()
        .ok_or_else(invalid)?
        .data_local_dir()
        .join(crate::edition::name());
    let root = if app.components().next() == local.components().next() {
        local
    } else {
        parent.to_path_buf()
    };
    let dir = root.join("UpdateBackup");
    fs::create_dir_all(&dir)?;
    let backup = dir.join(format!(
        "{}.previous",
        digest(app.as_os_str().as_encoded_bytes())
    ));
    swap(&app, &backup, offer, bytes)?;
    RESTART.set(Restart { app, backup }).map_err(|_| invalid())
}

pub(crate) fn restart() -> io::Result<()> {
    if let Some(action) = RESTART.get() {
        if Command::new(&action.app).spawn().is_err() {
            fs::rename(&action.backup, &action.app)?;
            Command::new(&action.app).spawn()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_update_requires_exact_repo_asset_and_newer_numeric_tag() {
        let mut data = serde_json::json!({"tag_name":"v0.10.0","draft":false,"prerelease":false,
          "assets":[{"name":"noCensorSpeak.exe","digest":format!("sha256:{}","3".repeat(64)),
          "size":50000000,"browser_download_url":format!("{DOWNLOAD}/v0.10.0/noCensorSpeak.exe")}]});
        let parse_current =
            |x: &serde_json::Value, current: &str| parse(x.to_string().as_bytes(), current);
        assert!(parse_current(&data, "0.9.9").unwrap().is_some());
        assert!(parse_current(&data, "0.10.0").unwrap().is_none());
        assert!(parse_current(&data, "1.0.0").unwrap().is_none());
        data["prerelease"] = true.into();
        assert!(parse_current(&data, "0.9.9").unwrap().is_none());
        data["prerelease"] = false.into();
        data["assets"][0]["browser_download_url"] = "https://example.invalid/bad.exe".into();
        assert!(parse_current(&data, "0.9.9").is_err());
        data["tag_name"] = "v0.11.0/../bad".into();
        assert!(parse_current(&data, "0.9.9").is_err());
    }

    // Exercise the real transport and replacement on a disposable copy of the running
    // test binary. Never open a room or execute the downloaded asset in this test.
    #[test]
    #[ignore = "manual GitHub release test, downloads a full Windows executable"]
    fn github_update_on_disposable_running_copy() {
        let app = std::env::current_exe().unwrap();
        if app.file_name().unwrap() == "ncs-update-probe.exe" {
            let home = app.parent().unwrap();
            assert!(home
                .file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("ncs-release-probe-"));
            let backup = home.join("previous");
            assert!(!backup.exists());
            let bytes = get(LATEST, 1_048_576, "24", |_| {}).unwrap();
            let offer = parse(&bytes, "0.0.0").unwrap().unwrap();
            assert!(parse(&bytes, &offer.tag[1..]).unwrap().is_none());
            let data = offer.download(|_| {}).unwrap();
            swap(&app, &backup, &offer, &data).unwrap();
            offer.verify(&fs::read(&app).unwrap()).unwrap();
            println!("Verified {} {}", offer.tag, offer.hash);
            return;
        }
        let dir = std::env::temp_dir().join(format!("ncs-release-probe-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        let probe = dir.join("ncs-update-probe.exe");
        fs::copy(&app, &probe).unwrap();
        let result = Command::new(&probe)
            .args([
                "--exact",
                "update::tests::github_update_on_disposable_running_copy",
                "--ignored",
                "--nocapture",
            ])
            .status()
            .unwrap();
        assert!(result.success());
        let backup = dir.join("previous");
        assert_eq!(
            digest(&fs::read(backup.clone()).unwrap()),
            digest(&fs::read(app).unwrap())
        );
        fs::remove_file(probe).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(dir).unwrap();
    }
    #[test]
    fn invalid_download_cannot_replace_the_application() {
        let bytes = b"MZ good";
        let offer = Offer {
            size: bytes.len(),
            hash: digest(bytes),
            url: String::new(),
            tag: "test".into(),
        };
        let root = std::env::temp_dir().join(format!("ncs-update-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        let app = root.join("app.exe");
        let backup = root.join("old");
        fs::write(&app, b"old").unwrap();
        assert!(swap(&app, &backup, &offer, b"MZ evil").is_err());
        assert_eq!(fs::read(&app).unwrap(), b"old");
        assert!(!backup.exists());
        swap(&app, &backup, &offer, bytes).unwrap();
        assert_eq!(fs::read(&app).unwrap(), bytes);
        assert_eq!(fs::read(&backup).unwrap(), b"old");
        fs::remove_file(app).unwrap();
        fs::remove_file(backup).unwrap();
        fs::remove_dir(root).unwrap();
    }
}
