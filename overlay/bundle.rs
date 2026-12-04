mod archive;

use std::env;
use std::fs::{self, File};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use flate2::{write::GzEncoder, Compression};
use sha2::{Digest, Sha256};

const NODE_SOURCE: &str = "tools/node-win-x64/node.exe";
// The Windows x64 executable from the Node.js v22.20.0 release manifest.
const NODE_SHA256: &str = "fdddbf4581e046b8102815d56208d6a248950bb554570b81519a8a5dacfee95d";
const BRIDGE_SOURCE: &str = "overlay/bridge.cjs";
const DEPENDENCIES: &str = "overlay/runtime-files.txt";

pub fn build() -> io::Result<()> {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap()).canonicalize()?;
    let output = PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("voice-runtime.gz");
    let manifest = read_source(&root, DEPENDENCIES)?;
    let manifest = std::str::from_utf8(&manifest).map_err(io::Error::other)?;
    let mut lines = manifest
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    let expected = lines
        .next()
        .ok_or_else(|| invalid("missing voice runtime manifest checksum"))?;
    let mut previous = "";
    let mut dependency_hash = Sha256::new();
    let mut entries = Vec::new();
    for relative in lines {
        if !archive::valid_path(relative) || relative <= previous {
            return Err(invalid(
                "voice runtime manifest paths must be valid and sorted",
            ));
        }
        previous = relative;
        let bytes = read_source(&root, &format!("relay/node_modules/{relative}"))?;
        dependency_hash.update(relative.as_bytes());
        dependency_hash.update([0]);
        dependency_hash.update((bytes.len() as u32).to_le_bytes());
        dependency_hash.update(&bytes);
        entries.push((format!("node_modules/{relative}"), bytes));
    }
    if format!("{:x}", dependency_hash.finalize()) != expected {
        return Err(invalid(
            "vendored voice dependencies differ from overlay/runtime-files.txt",
        ));
    }

    let node = read_source(&root, NODE_SOURCE)?;
    if format!("{:x}", Sha256::digest(&node)) != NODE_SHA256 {
        return Err(invalid(
            "expected the official Node.js v22.20.0 Windows x64 executable",
        ));
    }
    entries.push(("node.exe".into(), node));
    for file in [
        "config/validate-profile.cjs",
        "overlay/ipc-bridge.cjs",
        "overlay/allowlist.cjs",
        "overlay/session-framing.cjs",
        "overlay/relay-auth.cjs",
        "overlay/route-controller.cjs",
        "overlay/tcp-tunnel.cjs",
    ] {
        let path = format!("relay/{file}");
        entries.push((path.clone(), read_source(&root, &path)?));
    }
    entries.push((
        "voice/bridge.cjs".into(),
        read_source(&root, BRIDGE_SOURCE)?,
    ));

    let count = u16::try_from(entries.len()).map_err(io::Error::other)?;
    let total = entries
        .iter()
        .map(|(_, bytes)| bytes.len() as u64)
        .sum::<u64>();
    if count > archive::MAX_FILES || total > archive::MAX_TOTAL_BYTES {
        return Err(invalid("voice runtime bundle exceeds its size limit"));
    }
    let mut writer = GzEncoder::new(BufWriter::new(File::create(output)?), Compression::fast());
    writer.write_all(archive::MAGIC)?;
    writer.write_all(&count.to_le_bytes())?;
    for (path, bytes) in entries {
        if !archive::valid_path(&path) {
            return Err(invalid("invalid path in voice runtime bundle"));
        }
        writer.write_all(&(path.len() as u16).to_le_bytes())?;
        writer.write_all(&(bytes.len() as u32).to_le_bytes())?;
        writer.write_all(path.as_bytes())?;
        writer.write_all(&bytes)?;
    }
    writer.finish()?.flush()
}

fn read_source(root: &Path, relative: &str) -> io::Result<Vec<u8>> {
    println!("cargo:rerun-if-changed={relative}");
    let path = root.join(relative);
    let source_error =
        |error: io::Error| io::Error::new(error.kind(), format!("{relative}: {error}"));
    let canonical = path.canonicalize().map_err(source_error)?;
    let metadata = fs::metadata(&canonical).map_err(source_error)?;
    if !canonical.starts_with(root)
        || !metadata.is_file()
        || metadata.len() > archive::MAX_TOTAL_BYTES
    {
        return Err(invalid(format!("invalid voice runtime source: {relative}")));
    }
    fs::read(canonical).map_err(source_error)
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}
