use super::{insert, message, tr, use_language, Language};

fn placeholders(mut text: &str) -> Vec<&str> {
    let mut markers = Vec::new();
    while let Some((before, after)) = text.split_once('{') {
        assert!(
            !before.contains('}'),
            "unexpected closing brace in {text:?}"
        );
        let (name, rest) = after.split_once('}').expect("unclosed placeholder");
        assert!(!name.contains('{'), "nested placeholder in {text:?}");
        markers.push(name);
        text = rest;
    }
    assert!(!text.contains('}'), "unexpected closing brace in {text:?}");
    markers.sort_unstable();
    markers
}

fn has_cyrillic(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch,
            '\u{0400}'..='\u{052f}' | '\u{2de0}'..='\u{2dff}' | '\u{a640}'..='\u{a69f}'
        )
    })
}

#[test]
fn all_ten_catalogs_match_english_and_preserve_placeholders() {
    let english = Language::English.catalog().unwrap();
    let mut catalogs = 0;
    for &language in Language::ALL {
        let Some(catalog) = language.catalog() else {
            assert_eq!(language, Language::Russian);
            continue;
        };
        catalogs += 1;
        assert_eq!(catalog.len(), english.len(), "{language:?} key count");
        for key in english.keys() {
            let value = catalog
                .get(key)
                .unwrap_or_else(|| panic!("{language:?} is missing {key:?}"));
            assert!(!value.trim().is_empty(), "{language:?} {key:?} is empty");
            assert!(!has_cyrillic(value), "{language:?} {key:?} has Cyrillic");
            assert_eq!(
                placeholders(value),
                placeholders(key),
                "{language:?} {key:?}"
            );
            let value_prefix = value.len() - value.trim_start().len();
            let key_prefix = key.len() - key.trim_start().len();
            assert_eq!(
                &value[..value_prefix],
                &key[..key_prefix],
                "{language:?} {key:?} leading whitespace",
            );
            assert_eq!(
                &value[value.trim_end().len()..],
                &key[key.trim_end().len()..],
                "{language:?} {key:?} trailing whitespace",
            );
        }
    }
    assert_eq!(catalogs, 10);
}

#[test]
fn license_headings_have_catalog_entries() {
    let english = Language::English.catalog().unwrap();
    assert!(english.contains_key("Лицензии сторонних компонентов"));
    let notices = include_str!("../../assets/ThirdPartyNotices.txt");
    for heading in notices
        .lines()
        .filter(|line| line.starts_with("noCensorSpeak · ") && has_cyrillic(line))
    {
        assert!(english.contains_key(heading), "missing {heading:?}");
    }
}

#[test]
fn default_and_unknown_language_use_english_while_russian_uses_source() {
    let source = "Голосовые комнаты";
    let unknown = "Неизвестное сообщение из Windows (os error 5)";
    assert_eq!(Language::default(), Language::English);
    let fallback = serde_json::from_str::<Language>(r#""unknown""#).unwrap();
    assert_eq!(fallback, Language::English);
    use_language(fallback);
    assert_eq!(tr(source), "Voice rooms");
    assert_eq!(message(unknown), unknown);

    use_language(Language::Russian);
    assert_eq!(tr(source), source);
    let nested = "Микрофон: Неподдерживаемый аудиоформат: F32";
    assert_eq!(message(nested), nested);
}

#[test]
fn audio_diagnostics_translate_nested_errors_and_keep_device_names() {
    let diagnostic = "Воспроизведение: устройство «Наушники {name}» недоступно";
    use_language(Language::English);
    assert_eq!(
        message("Микрофон: Неподдерживаемый аудиоформат: F32"),
        "Microphone: Unsupported audio format: F32",
    );
    assert_eq!(
        message(diagnostic),
        "Playback: device “Наушники {name}” unavailable",
    );
    use_language(Language::Chinese);
    assert_eq!(message(diagnostic), "播放出错：设备“Наушники {name}”不可用");
}

#[test]
fn network_diagnostics_translate_context_and_keep_runtime_details() {
    use_language(Language::English);
    assert_eq!(
        message(
            "Не удалось запустить сетевой модуль noCensorSpeak (Доступ запрещён. (os error 5))"
        ),
        "Couldn’t start the noCensorSpeak network module (Доступ запрещён. (os error 5))",
    );
    assert_eq!(
        message(
            "Не удалось подготовить встроенный сетевой модуль: повреждён пакет сетевого модуля"
        ),
        "Couldn’t prepare the built-in network module: network module package is corrupted",
    );
    assert_eq!(
        message(
            "Комната закрыта. Приглашение больше не действует.\nСоздатель комнаты — Ирина {name}"
        ),
        "The room is closed. This invitation is no longer valid.\nRoom host — Ирина {name}",
    );
    assert_eq!(
        insert("{name} · вы", "{name}", "Ирина {name}"),
        "Ирина {name} · you",
    );
}
