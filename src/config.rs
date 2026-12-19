use crate::audio::AudioSettings;
use directories::BaseDirs;
use serde::{Deserialize, Serialize};
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub language: crate::i18n::Language,
    pub username: String,
    pub audio: AudioSettings,
    pub port: u16,
    pub auto_network: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            language: if crate::edition::managed() { crate::i18n::Language::Russian } else { crate::i18n::Language::default() },
            username: String::new(),
            audio: AudioSettings::default(),
            port: 47000,
            auto_network: true,
        }
    }
}

pub(crate) fn location() -> io::Result<PathBuf> {
    BaseDirs::new()
        .map(|d| d.config_dir().join(crate::edition::name()).join("config.toml"))
        .ok_or_else(|| io::Error::other("Не удалось найти папку настроек"))
}

impl Config {
    pub fn load() -> Result<Self, String> {
        let path = location().map_err(|e| e.to_string())?;
        Self::read_at(&path)
    }

    fn read_at(path: &Path) -> Result<Self, String> {
        match fs::read_to_string(path) {
            Ok(text) => {
                toml::from_str::<Self>(&text).map(|mut cfg| {
                    if crate::edition::managed() && !text.lines().any(|line| line.trim_start().starts_with("language")) {
                        cfg.language = crate::i18n::Language::Russian;
                    }
                    cfg
                }).map_err(|_| "Не удалось прочитать настройки профиля".into())
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Self::default()),
            Err(_) => Err("Не удалось открыть настройки профиля".into()),
        }
    }

    pub fn save(&self) -> io::Result<()> {
        self.save_at(&location()?)
    }

    fn save_at(&self, path: &Path) -> io::Result<()> {
        fs::create_dir_all(path.parent().unwrap())?;
        let tmp = path.with_extension("tmp");
        fs::write(
            &tmp,
            toml::to_string_pretty(self).map_err(io::Error::other)?,
        )?;
        fs::rename(tmp, path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn primary_profile_can_be_reopened_after_repeated_saves() {
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "nocensorspeak-config-{:x}",
            u128::from_le_bytes(nonce)
        ));
        let path = directory.join("config.toml");
        let mut cfg = Config::read_at(&path).unwrap();
        assert!(cfg.auto_network);
        assert_eq!(cfg.language, crate::i18n::Language::English);
        cfg.language = crate::i18n::Language::Spanish;
        cfg.auto_network = false;
        cfg.username = "Мария".into();
        cfg.audio.input_device = "Микрофон USB".into();
        cfg.audio.output_device = "Наушники".into();
        cfg.audio.microphone_volume = 120;
        cfg.save_at(&path).unwrap();
        cfg.audio.microphone_volume = 85;
        cfg.save_at(&path).unwrap();
        let loaded = Config::read_at(&path).unwrap();
        assert!(!loaded.auto_network);
        assert_eq!(loaded.language, cfg.language);
        assert_eq!(loaded.username, cfg.username);
        assert_eq!(loaded.audio, cfg.audio);
        let file: toml::Table = fs::read_to_string(&path).unwrap().parse().unwrap();
        assert_eq!(
            file.keys().map(String::as_str).collect::<Vec<_>>(),
            ["audio", "auto_network", "language", "port", "username"]
        );
        fs::remove_file(path).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}
