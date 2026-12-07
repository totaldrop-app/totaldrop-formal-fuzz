#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fuzz target for macOS transfer configuration, destination directory path,
//! and Send-text length/Bidi inspectors (`validate_transfer_config`,
//! `validate_destination_path`, `inspect_send_text`).

use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use totaldrop_macos_bridge::{
    MacLocalizationBundle, MacTransferConfig, inspect_send_text, validate_destination_path_lexical,
    validate_transfer_config,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let bundle =
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"));

    let mut parts = raw.splitn(4, '\u{1f}');
    let server = parts.next().unwrap_or_default().to_owned();
    let relay = parts.next().unwrap_or_default().to_owned();
    let stun = parts.next().unwrap_or_default().to_owned();
    let rest = parts.next().unwrap_or_default();

    for privacy_mode in [false, true] {
        let cfg = MacTransferConfig {
            server: server.clone(),
            relay: relay.clone(),
            stun: stun.clone(),
            privacy_mode,
            stronger_code: false,
        };
        let res = validate_transfer_config(&cfg, &bundle);
        if res.ok {
            assert!(res.field.is_none());
            if privacy_mode {
                assert!(!cfg.relay.trim().is_empty());
            }
        }
    }

    // Pure lexical validation only — never perform live host filesystem syscalls while fuzzing.
    let dest = validate_destination_path_lexical(rest, &bundle);
    if dest.ok {
        let norm = dest.normalized_path.as_deref().unwrap_or_default();
        assert!(norm.starts_with('/'));
        assert!(!norm.contains('\0'));
        assert!(!norm.chars().any(char::is_control));
        assert!(
            !Path::new(norm)
                .components()
                .any(|c| matches!(c, Component::ParentDir))
        );
    }

    let check = inspect_send_text(raw, &bundle);
    assert_eq!(check.ok, !raw.is_empty() && !check.too_long);
});
