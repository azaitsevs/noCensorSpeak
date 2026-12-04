pub const MAGIC: &[u8; 8] = b"SSVOICE1";
pub const MAX_FILES: u16 = 512;
pub const MAX_PATH: u16 = 240;
pub const MAX_TOTAL_BYTES: u64 = 128 * 1024 * 1024;

pub fn valid_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= usize::from(MAX_PATH)
        && path.split('/').all(|part| {
            let stem = part.split('.').next().unwrap_or_default();
            let numbered_device = (stem.starts_with("com") || stem.starts_with("lpt"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit();
            !part.is_empty()
                && !part.starts_with('.')
                && !part.ends_with('.')
                && !matches!(stem, "aux" | "con" | "nul" | "prn")
                && !numbered_device
                && part.bytes().all(|byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'@' | b'.' | b'_' | b'-')
                })
        })
}
