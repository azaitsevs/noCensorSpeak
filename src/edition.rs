//! Optional local display name and icon. The stock EXE opens directly.
//! Only a dedicated profile under LocalAppData can opt in. Never take settings
//! from the working directory, Downloads, or a neighbour of a portable copy.
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

pub const DEFAULT: &str = "noCensorSpeak";
static NAME: LazyLock<Option<String>> = LazyLock::new(|| {
    if cfg!(test) {
        return None;
    }
    let base = directories::BaseDirs::new()?;
    profile(&std::env::current_exe().ok()?, base.data_local_dir())
});

fn read_small(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let meta = path.symlink_metadata().ok()?;
    if !meta.is_file() || meta.len() > limit {
        return None;
    }
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

fn profile(app: &Path, local: &Path) -> Option<String> {
    let client = app.parent()?;
    let folder = client.parent()?;
    let name = folder.file_name()?.to_str()?;
    if !valid(name)
        || folder.parent()? != local
        || client.file_name()? != "Client"
        || app.file_name()? != "noCensorSpeak.exe"
    {
        return None;
    }
    let data = read_small(&client.join("edition.txt"), 32)?;
    (std::str::from_utf8(&data).ok()?.trim() == name).then(|| name.to_owned())
}

fn valid(s: &str) -> bool {
    (6..=16).contains(&s.len())
        && s.ends_with("Speak")
        && s.bytes().all(|c| c.is_ascii_alphanumeric())
        && !s.eq_ignore_ascii_case(DEFAULT)
}

pub fn name() -> &'static str {
    NAME.as_deref().unwrap_or(DEFAULT)
}
pub fn managed() -> bool {
    NAME.is_some()
}

pub fn label(text: &str) -> std::borrow::Cow<'_, str> {
    if managed() && text.contains(DEFAULT) {
        text.replace(DEFAULT, name()).into()
    } else {
        text.into()
    }
}

pub fn logo(fallback: &'static [u8]) -> &'static [u8] {
    static LOGO: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
        if !managed() {
            return None;
        }
        let exe = std::env::current_exe().ok()?;
        let bytes = read_small(&exe.with_file_name("edition.png"), 18_000)?;
        if !bytes.starts_with(b"\x89PNG\r\n\x1a\n")
            || bytes.get(16..24)? != [0, 0, 0, 80, 0, 0, 0, 80]
        {
            return None;
        }
        eframe::icon_data::from_png_bytes(&bytes).ok()?;
        Some(bytes)
    });
    LOGO.as_deref().unwrap_or(fallback)
}

#[cfg(test)]
mod tests {
    #[test]
    fn profile_requires_a_matching_local_folder_marker_and_official_filename() {
        use std::fs;
        let mut nonce = [0; 8];
        getrandom::getrandom(&mut nonce).unwrap();
        let root = std::env::temp_dir().join(format!("ncs-profile-{:x}", u64::from_le_bytes(nonce)));
        let folder = root.join("DemoSpeak").join("Client");
        fs::create_dir_all(&folder).unwrap();
        let app = folder.join("noCensorSpeak.exe");
        let marker = folder.join("edition.txt");
        assert_eq!(super::profile(&app, &root), None);
        fs::write(&marker, "DemoSpeak\r\n").unwrap();
        assert_eq!(super::profile(&app, &root).as_deref(), Some("DemoSpeak"));
        assert_eq!(super::profile(&app, &root.join("Downloads")), None);
        assert_eq!(super::profile(&app.with_file_name("random.exe"), &root), None);
        for invalid in ["OtherSpeak", "../../DemoSpeak", "DemoSpeak                trailing"] {
            fs::write(&marker, invalid).unwrap();
            assert_eq!(super::profile(&app, &root), None);
        }
        fs::remove_file(marker).unwrap();
        fs::remove_dir(&folder).unwrap();
        fs::remove_dir(root.join("DemoSpeak")).unwrap();
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn edition_is_a_display_name_and_one_safe_directory_component() {
        assert!(super::valid("DemoSpeak"));
        for invalid in [
            "..",
            "noCensorSpeak",
            "../DemoSpeak",
            "Demo/Speak",
            "C:\\Speak",
            "A:Speak",
            "DemoSpeak.",
        ] {
            assert!(!super::valid(invalid));
        }
    }
}
