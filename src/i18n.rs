use serde::{Deserialize, Serialize};
#[cfg(test)]
mod tests;
use std::{cell::Cell, collections::HashMap, sync::LazyLock};

type Catalog = HashMap<String, String>;

// Each executable instance has one UI thread. Worker events stay in their
// original form and are translated on display, including after a language change.
thread_local! { static CURRENT: Cell<Language> = const { Cell::new(Language::English) }; }

macro_rules! languages {
    ($( $lang:ident => ($code:literal, $name:literal) ),+ $(,)?) => {
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
        pub enum Language {
            $( #[serde(rename = $code)] $lang, )+
            #[serde(rename = "ru")] Russian,
            #[default] #[serde(rename = "en", other)] English,
        }

        impl Language {
            pub const ALL: &[Self] = &[Self::English, $(Self::$lang,)+ Self::Russian];

            pub fn name(self) -> &'static str {
                match self { Self::English => "English", Self::Russian => "Русский", $(Self::$lang => $name,)+ }
            }

            fn catalog(self) -> Option<&'static Catalog> {
                match self {
                    Self::Russian => None,
                    Self::English => Some(catalog!("en")),
                    $(Self::$lang => Some(catalog!($code)),)+
                }
            }
        }
    };
}

macro_rules! catalog {
    ($code:literal) => {{
        static DATA: LazyLock<Catalog> = LazyLock::new(|| {
            // Some keys contain escaped newlines, so JSON must own the decoded strings.
            serde_json::from_str(include_str!(concat!(
                "../assets/locales/", $code, ".json"
            ))).expect("invalid embedded language catalog")
        });
        &DATA
    }};
}

languages! {
    Chinese => ("zh", "简体中文"),
    Hindi => ("hi", "हिन्दी"),
    Spanish => ("es", "Español"),
    Arabic => ("ar", "العربية"),
    French => ("fr", "Français"),
    Bengali => ("bn", "বাংলা"),
    Portuguese => ("pt", "Português"),
    Indonesian => ("id", "Bahasa Indonesia"),
    Urdu => ("ur", "اردو"),
}

pub fn use_language(language: Language) {
    CURRENT.set(language);
}

pub fn tr(source: &str) -> &str {
    CURRENT.get().catalog().and_then(|map| map.get(source).map(String::as_str)).unwrap_or(source)
}

pub fn insert(template: &str, marker: &str, value: &str) -> String {
    tr(template).replacen(marker, value, 1)
}

/// Translate structured diagnostics from existing workers at the UI boundary.
/// Substitute device names, file paths and OS messages verbatim.
pub fn message(source: &str) -> String {
    let translated = tr(source);
    if translated != source || CURRENT.get() == Language::Russian {
        return translated.to_owned();
    }
    if let Some((closed, creator)) = source.split_once("\nСоздатель комнаты — ") {
        return format!("{}\n{}", tr(closed), insert("Создатель комнаты — {name}", "{name}", creator));
    }
    for (template, marker) in [
        ("Воспроизведение: {error}", "{error}"),
        ("Микрофон: {error}", "{error}"),
        ("Инициализация Opus: {error}", "{error}"),
        ("Кодирование Opus: {error}", "{error}"),
        ("Не удалось открыть локальный игровой порт: {error}", "{error}"),
        ("Не удалось подготовить встроенный сетевой модуль: {error}", "{error}"),
        ("Не удалось проверить запущенные экземпляры noCensorSpeak ({error}).", "{error}"),
        ("Не удалось создать идентификатор запуска ({error}).", "{error}"),
        ("Неподдерживаемый аудиоформат: {format}", "{format}"),
        ("Откройте файл {} в текстовом редакторе.", "{}"),
        ("устройство «{name}» недоступно", "{name}"),
    ] {
        let (prefix, suffix) = template.split_once(marker).unwrap();
        if let Some(arg) = source.strip_prefix(prefix).and_then(|rest| rest.strip_suffix(suffix)) {
            if marker == "{error}" {
                return insert(template, marker, &message(arg));
            }
            return insert(template, marker, arg);
        }
    }
    if let Some((heading, detail)) = source.split_once(" (") {
        if tr(heading) != heading {
            return format!("{} ({detail}", tr(heading));
        }
    }
    source.to_owned()
}
