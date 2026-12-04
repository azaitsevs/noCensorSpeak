use nocensorspeak_route::config::NetworkProfile;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::process::Command;
use zeroize::Zeroizing;

#[cfg(test)]
thread_local! { pub(super) static TEST_PROFILE: std::cell::RefCell<Option<NetworkProfile>> = const { std::cell::RefCell::new(None) }; }

pub(super) fn load() -> Result<NetworkProfile, String> {
    #[cfg(test)]
    if let Some(profile) = TEST_PROFILE.with_borrow(Clone::clone) {
        return Ok(profile);
    }
    let path = crate::config::location()
        .map_err(|err| err.to_string())?
        .with_file_name("network-profile.json");
    read(&path)
}

fn read(path: &Path) -> Result<NetworkProfile, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(NetworkProfile::default()),
        Err(_) => return Err("Не удалось открыть network-profile.json".into()),
    };
    let mut text = Zeroizing::new(String::new());
    file.take(65537)
        .read_to_string(&mut text)
        .map_err(|_| "Не удалось прочитать network-profile.json")?;
    if text.len() > 65536 {
        return Err("Сетевой профиль превышает 64 КиБ".into());
    }
    NetworkProfile::from_json_str(text.trim_start_matches('\u{feff}'))
        .map_err(|_| "Ошибка в network-profile.json. Проверьте параметры сетевого профиля.".into())
}

pub(crate) fn open_in_editor() -> Result<(), String> {
    let path = crate::config::location()
        .map_err(|err| err.to_string())?
        .with_file_name("network-profile.json");
    ensure_template(&path).map_err(|_| {
        "Не удалось открыть файл сетевого профиля. Проверьте права доступа к папке noCensorSpeak."
    })?;
    let system = crate::overlay_runtime::system_directory(
        windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW,
    )
    .map_err(|_| "Не удалось найти системную папку Windows")?;
    Command::new(std::path::PathBuf::from(system).join("notepad.exe"))
        .arg(&path)
        .spawn()
        .map_err(|_| format!("Откройте файл {} в текстовом редакторе.", path.display()))?;
    Ok(())
}

fn ensure_template(path: &Path) -> io::Result<()> {
    if path.try_exists()? {
        return Ok(());
    }
    fs::create_dir_all(path.parent().ok_or(ErrorKind::InvalidInput)?)?;
    let example = nocensorspeak_route::ExternalRelay {
        name: "my-relay".into(),
        tcp_endpoint: Some("relay.example.net:443".into()),
        token: Some(String::new()),
        priority: 10,
        enabled: false,
        public_key: None,
        tls_pin_sha256: None,
    };
    let profile = NetworkProfile {
        external_relays: vec![example],
        ..NetworkProfile::default()
    };
    let bytes = serde_json::to_vec_pretty(&profile)?;
    // Hold an exclusive handle while creating the initial template. Existing profiles
    // are opened by the editor directly, including ones the user needs to repair.
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(path)
    {
        Ok(mut file) => file.write_all(&bytes),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn template_is_inactive_and_preserves_edits_including_invalid_json() {
        let path = std::env::temp_dir().join(format!(
            "nocensorspeak-relay-{:x}.json",
            u128::from_le_bytes(crate::network::invite::random().unwrap())
        ));
        assert_eq!(read(&path).unwrap(), NetworkProfile::default());
        ensure_template(&path).unwrap();
        let profile = read(&path).unwrap();
        assert!(profile.external_relays.iter().all(|relay| !relay.enabled));
        fs::write(&path, b"{").unwrap();
        ensure_template(&path).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"{");
        assert!(read(&path).is_err());
        fs::remove_file(path).unwrap();
    }
}
