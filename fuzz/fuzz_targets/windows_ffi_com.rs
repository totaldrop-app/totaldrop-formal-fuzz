#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Windows FFI & Explorer COM boundary parsers fuzz harness (`AGENTS.md` Rule 2):
//! exercises `parse_lang_tags`, `format_message` `args_json`, `FfiNetworkConfig`,
//! `FfiActivityState`, and `parse_mui_multi_sz` UTF-16 `REG_MULTI_SZ` language
//! lists against arbitrary byte inputs with zero panics and strict metadata
//! sanitization invariants.

use libfuzzer_sys::fuzz_target;
use serde::Deserialize;
use totaldrop_l10n::Arg;
use totaldrop_windows_bridge::{
    BridgeNetworkConfig, WinUiWindowRouter, WindowsActivityState, WindowsLocalizer,
    explorer_send_verb,
};

const MAX_FORMAT_ARGS_JSON_BYTES: usize = 16_384;
const MAX_LANG_TAGS: usize = 64;

#[derive(Debug, Deserialize)]
struct FfiNetworkConfig {
    rendezvous_server: Option<String>,
    relay_server: Option<String>,
    stun_server: Option<String>,
    #[serde(default)]
    privacy_relay_only: bool,
    #[serde(default)]
    stronger_three_word_code: bool,
}

impl FfiNetworkConfig {
    fn into_bridge_config(self) -> BridgeNetworkConfig {
        let defaults = BridgeNetworkConfig::default();
        BridgeNetworkConfig {
            rendezvous_server: self.rendezvous_server.unwrap_or(defaults.rendezvous_server),
            relay_server: self.relay_server.unwrap_or(defaults.relay_server),
            stun_server: self.stun_server.unwrap_or(defaults.stun_server),
            privacy_relay_only: self.privacy_relay_only,
            stronger_three_word_code: self.stronger_three_word_code,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum FfiActivityState {
    Idle,
    PreparingSend,
    WaitingForPeer {
        #[serde(default)]
        code: String,
    },
    ConnectingReceive {
        #[serde(default)]
        code: String,
    },
    OfferPromptPending,
    Transferring {
        #[serde(default)]
        done_bytes: u64,
        #[serde(default)]
        total_bytes: u64,
    },
    ShowingTextNote,
}

impl FfiActivityState {
    fn into_bridge_state(self) -> WindowsActivityState {
        match self {
            Self::Idle => WindowsActivityState::Idle,
            Self::PreparingSend => WindowsActivityState::PreparingSend,
            Self::WaitingForPeer { code } => WindowsActivityState::WaitingForPeer { code },
            Self::ConnectingReceive { code } => WindowsActivityState::ConnectingReceive { code },
            Self::OfferPromptPending => WindowsActivityState::OfferPromptPending,
            Self::Transferring {
                done_bytes,
                total_bytes,
            } => WindowsActivityState::Transferring {
                done_bytes,
                total_bytes,
            },
            Self::ShowingTextNote => WindowsActivityState::ShowingTextNote,
        }
    }
}

const fn is_disallowed_ui_metadata_char(ch: char) -> bool {
    if ch.is_control() {
        return true;
    }
    let cp = ch as u32;
    matches!(
        cp,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x206F
            | 0xFDD0..=0xFDEF
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0000..=0xE007F
    ) || (cp & 0xFFFE) == 0xFFFE
}

fn sanitize_ui_metadata(raw: &str) -> String {
    raw.chars()
        .filter(|&ch| !is_disallowed_ui_metadata_char(ch))
        .collect::<String>()
        .trim()
        .to_owned()
}

fn sanitize_message_text_arg(s: &str) -> String {
    if let Some(inner) = s
        .strip_prefix('\u{2068}')
        .and_then(|rest| rest.strip_suffix('\u{2069}'))
    {
        totaldrop_windows_bridge::isolate_bidi(&totaldrop_l10n::reveal_controls(inner))
    } else {
        totaldrop_l10n::reveal_controls(s)
    }
}

enum BoundedArrayError {
    TooManyItems,
    InvalidJson,
}

/// Streaming bounded deserializer matching `totaldrop-windows-ffi`'s
/// `parse_bounded_string_array` so over-limit JSON arrays fail immediately
/// before allocating an unbounded `Vec<String>`.
fn parse_bounded_string_array(
    raw_json: &str,
    max_items: usize,
) -> Result<Vec<String>, BoundedArrayError> {
    use serde::de::{self, Deserializer, SeqAccess, Visitor};
    use std::fmt;

    struct BoundedStringVecVisitor {
        max_items: usize,
    }

    impl<'de> Visitor<'de> for BoundedStringVecVisitor {
        type Value = Vec<String>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            write!(
                formatter,
                "a JSON array of at most {} strings",
                self.max_items
            )
        }

        fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
        where
            A: SeqAccess<'de>,
        {
            let mut items =
                Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.max_items).min(256));
            while let Some(item) = seq.next_element::<String>()? {
                if items.len() >= self.max_items {
                    return Err(de::Error::custom(format!(
                        "__TD_TOO_MANY_ITEMS__:{}",
                        self.max_items
                    )));
                }
                items.push(item);
            }
            Ok(items)
        }
    }

    let mut de = serde_json::Deserializer::from_str(raw_json);
    match de.deserialize_seq(BoundedStringVecVisitor { max_items }) {
        Ok(items) => {
            if de.end().is_err() {
                return Err(BoundedArrayError::InvalidJson);
            }
            Ok(items)
        }
        Err(err) => {
            if err.to_string().contains("__TD_TOO_MANY_ITEMS__:") {
                Err(BoundedArrayError::TooManyItems)
            } else {
                Err(BoundedArrayError::InvalidJson)
            }
        }
    }
}

fn parse_lang_tags(raw: &str) -> Vec<String> {
    let trimmed = raw.trim().trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    if trimmed.starts_with('[')
        && let Ok(parsed) = parse_bounded_string_array(trimmed, MAX_LANG_TAGS)
    {
        return parsed
            .into_iter()
            .map(|tag| sanitize_ui_metadata(&tag))
            .filter(|tag| !tag.is_empty())
            .collect();
    }
    trimmed
        .split([',', ';'])
        .take(MAX_LANG_TAGS)
        .map(sanitize_ui_metadata)
        .filter(|tag| !tag.is_empty())
        .collect()
}

fn parse_mui_multi_sz(utf16_buf: &[u16]) -> Vec<String> {
    let mut tags = Vec::new();
    for segment in utf16_buf.split(|&unit| unit == 0) {
        if segment.is_empty() {
            break;
        }
        let decoded = String::from_utf16_lossy(segment);
        let trimmed = decoded.trim();
        if !trimmed.is_empty() {
            tags.push(trimmed.to_owned());
        }
    }
    tags
}

fuzz_target!(|data: &[u8]| {
    // 1. Explorer COM `parse_mui_multi_sz` on arbitrary UTF-16LE pairs.
    let utf16_units: Vec<u16> = data
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&pair| u16::from_le_bytes(pair))
        .collect();
    let mui_tags = parse_mui_multi_sz(&utf16_units);
    for tag in &mui_tags {
        assert!(!tag.is_empty());
        assert!(!tag.contains('\0'));
    }
    let verb = explorer_send_verb(&mui_tags);
    assert!(!verb.title.trim().is_empty());

    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    // 2. FFI `parse_lang_tags` (CSV, semicolon, bounded JSON array, BOM, Bidi/control stripping).
    let lang_tags = parse_lang_tags(s);
    assert!(lang_tags.len() <= MAX_LANG_TAGS);
    for tag in &lang_tags {
        assert!(!tag.is_empty());
        assert!(!tag.chars().any(is_disallowed_ui_metadata_char));
    }
    let region = sanitize_ui_metadata(s);
    let region_opt = (!region.is_empty()).then_some(region.as_str());
    let localizer = WindowsLocalizer::new(&lang_tags, region_opt);

    // 3. FFI `FfiNetworkConfig` JSON deserialization & URL policy check.
    if let Ok(cfg) = serde_json::from_str::<FfiNetworkConfig>(s) {
        let bridge_cfg = cfg.into_bridge_config();
        let _ = BridgeNetworkConfig::is_valid_rendezvous_url(&bridge_cfg.rendezvous_server);
        if !bridge_cfg.relay_server.is_empty() {
            let _ = BridgeNetworkConfig::is_valid_rendezvous_url(&bridge_cfg.relay_server);
        }
    }

    // 4. FFI `FfiActivityState` JSON deserialization -> `WinUiWindowRouter`.
    if let Ok(state) = serde_json::from_str::<FfiActivityState>(s) {
        let mut router = WinUiWindowRouter::new(
            1,
            WindowsLocalizer::new(&lang_tags, region_opt),
            "0.2.0-beta.5",
            true,
        );
        router.set_activity(state.into_bridge_state());
        let _ = router.drain_ndjson();
    }

    // 5. FFI `format_message` `args_json` bounded parser + sanitization.
    if s.len() <= MAX_FORMAT_ARGS_JSON_BYTES
        && let Ok(serde_json::Value::Object(map)) = serde_json::from_str::<serde_json::Value>(s)
    {
        enum OwnedArg {
            Text(String),
            Count(u64),
        }
        let mut owned: Vec<(String, OwnedArg)> = Vec::new();
        for (name, val) in &map {
            match val {
                serde_json::Value::String(text) => {
                    owned.push((
                        name.clone(),
                        OwnedArg::Text(sanitize_message_text_arg(text)),
                    ));
                }
                serde_json::Value::Number(num) => {
                    if let Some(count) = num.as_u64() {
                        owned.push((name.clone(), OwnedArg::Count(count)));
                    }
                }
                _ => {}
            }
        }
        let borrowed: Vec<(&str, Arg<'_>)> = owned
            .iter()
            .map(|(k, v)| match v {
                OwnedArg::Text(t) => (k.as_str(), Arg::Text(t.as_str())),
                OwnedArg::Count(c) => (k.as_str(), Arg::Count(*c)),
            })
            .collect();
        let _ = localizer.format_message("sendFileCount", &borrowed);
    }
});
