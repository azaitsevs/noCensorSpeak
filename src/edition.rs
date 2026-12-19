//! Optional local edition. A local launcher supplies a display name and icon.
//! No executable path, download URL or shell command is accepted from the host.
use std::sync::LazyLock;

pub const DEFAULT: &str = "noCensorSpeak";
static NAME: LazyLock<Option<String>> = LazyLock::new(|| {
    if cfg!(test) {
        return None;
    }
    std::env::var("NCS_LOCAL_EDITION").ok().filter(|s| valid(s))
});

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
    use base64::Engine;
    static LOGO: LazyLock<Option<Vec<u8>>> = LazyLock::new(|| {
        if !managed() {
            return None;
        }
        let encoded = std::env::var("NCS_LOCAL_LOGO").ok()?;
        if encoded.len() > 24000 {
            return None;
        }
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded)
            .ok()?;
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
