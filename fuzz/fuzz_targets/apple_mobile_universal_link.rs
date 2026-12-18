#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Apple mobile Universal Link, custom URL scheme, VoiceOver code formatting,
//! and server URL validation invariants (`totaldrop-apple-mobile-bridge`).

use libfuzzer_sys::fuzz_target;
use totaldrop_apple_mobile_bridge::{
    AppleMobileL10n, MobileActivityState, MobileTransferConfig, UNIVERSAL_LINK_PREFIX,
    UniversalLinkRoute, format_voiceover_code, parse_universal_link,
};
use totaldrop_proto::TransferCode;

fuzz_target!(|data: &[u8]| {
    let l10n = AppleMobileL10n::from_apple_preferences(&["en-US".to_owned()], Some("en_US"));

    // 1. Synthesize valid codes from raw bytes and verify Universal Link & custom
    //    scheme round-trips under both Idle and Busy states.
    if data.len() >= 8 {
        let nameplate = (u32::from_le_bytes([data[0], data[1], data[2], data[3]]) % 999_999) + 1;
        let w1 = u16::from_le_bytes([data[4], data[5]]) & 0x07FF;
        let w2 = u16::from_le_bytes([data[6], data[7]]) & 0x07FF;
        let canonical = format!("{nameplate}-{w1}-{w2}");
        if let Ok(code) = TransferCode::parse(&canonical) {
            let eng = code.to_english();
            for candidate in [
                format!("{UNIVERSAL_LINK_PREFIX}{eng}"),
                format!("totaldrop://r/{eng}"),
                eng.clone(),
            ] {
                match parse_universal_link(&candidate, MobileActivityState::Idle, &l10n) {
                    UniversalLinkRoute::ConnectReceive {
                        display_code,
                        canonical_code,
                        universal_link,
                        voiceover_spoken_code,
                    } => {
                        assert_eq!(display_code, eng);
                        assert_eq!(canonical_code, code.canonical());
                        assert_eq!(universal_link, format!("{UNIVERSAL_LINK_PREFIX}{eng}"));
                        assert_eq!(voiceover_spoken_code, format_voiceover_code(&eng));
                        assert!(!voiceover_spoken_code.contains('-'));
                    }
                    other => panic!(
                        "expected ConnectReceive for valid link {candidate:?}, got {other:?}"
                    ),
                }

                match parse_universal_link(&candidate, MobileActivityState::ActiveSend, &l10n) {
                    UniversalLinkRoute::Busy { message } => assert!(!message.is_empty()),
                    other => panic!("expected Busy while active for {candidate:?}, got {other:?}"),
                }
            }
        }
    }

    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    // 2. Fuzz Universal Link parser directly and enforce exact equivalence with
    //    `TransferCode::from_link`.
    let expected = TransferCode::from_link(raw);
    match (
        parse_universal_link(raw, MobileActivityState::Idle, &l10n),
        expected,
    ) {
        (
            UniversalLinkRoute::ConnectReceive {
                display_code,
                canonical_code,
                universal_link,
                voiceover_spoken_code,
            },
            Some(code),
        ) => {
            assert_eq!(display_code, code.to_english());
            assert_eq!(canonical_code, code.canonical());
            assert_eq!(
                universal_link,
                format!("{UNIVERSAL_LINK_PREFIX}{display_code}")
            );
            assert!(display_code.is_ascii());
            assert!(universal_link.is_ascii());
            assert_eq!(voiceover_spoken_code, format_voiceover_code(&display_code));
        }
        (UniversalLinkRoute::Invalid, None) => {}
        (route, exp) => {
            panic!(
                "parse_universal_link diverged from TransferCode::from_link: {route:?} vs {exp:?}"
            );
        }
    }

    // 3. Fuzz VoiceOver code formatter (never panics, never leaves hyphen separators).
    let spoken = format_voiceover_code(raw);
    assert!(!spoken.contains('-'));

    // 4. Fuzz rendezvous base URL and relay URL validators independently:
    //    every accepted URL must be printable ASCII, idempotent, have a
    //    non-empty authority without `@` userinfo, and restrict `ws://` strictly
    //    to literal loopback (`localhost`, `127.0.0.1`, `[::1]`, matching
    //    `crates/totaldrop-core/src/rendezvous.rs:51`).
    if let Ok(normalized) = MobileTransferConfig::validate_rendezvous_url(raw) {
        assert_valid_ws_url(&normalized);
        assert!(!normalized.contains('?') && !normalized.contains('#'));
        assert_eq!(
            MobileTransferConfig::validate_rendezvous_url(&normalized),
            Ok(normalized)
        );
    }
    if let Ok(normalized) = MobileTransferConfig::validate_relay_url(raw) {
        assert_valid_ws_url(&normalized);
        assert_eq!(
            MobileTransferConfig::validate_relay_url(&normalized),
            Ok(normalized)
        );
    }

    if raw.len() <= 4_096 {
        for rejected in [
            format!("wss://user@{raw}"),
            format!("ws://localhost@{raw}"),
            format!("ws://127.0.0.1:4000@{raw}"),
            format!("wss:///{raw}"),
            format!("ws:///{raw}"),
            format!("ws://example.com/{raw}"),
            format!("http://{raw}"),
            format!("https://{raw}"),
            format!("WSS://{raw}"),
            format!("WS://127.0.0.1:4000/{raw}"),
        ] {
            assert!(
                MobileTransferConfig::validate_rendezvous_url(&rejected).is_err(),
                "validate_rendezvous_url failed to reject adversarial URL: {rejected:?}"
            );
            assert!(
                MobileTransferConfig::validate_relay_url(&rejected).is_err(),
                "validate_relay_url failed to reject adversarial URL: {rejected:?}"
            );
        }
    }
    for rejected in [
        "wss://",
        "ws://",
        "ws://:8080",
        "ws://127.0.0.2",
        "ws://localhost.evil.com",
        "wss://example.test/\u{202E}evil",
        "wss://example.test/a b",
    ] {
        assert!(MobileTransferConfig::validate_rendezvous_url(rejected).is_err());
        assert!(MobileTransferConfig::validate_relay_url(rejected).is_err());
    }
    for accepted in [
        "wss://rendezvous.totaldrop.app",
        "ws://localhost:4000",
        "ws://127.0.0.1:4000",
        "ws://[::1]:8080",
    ] {
        assert!(MobileTransferConfig::validate_rendezvous_url(accepted).is_ok());
        assert!(MobileTransferConfig::validate_relay_url(accepted).is_ok());
    }
});

fn assert_valid_ws_url(normalized: &str) {
    assert!(!normalized.is_empty());
    assert!(normalized.bytes().all(|b| (0x21..=0x7E).contains(&b)));
    let after_scheme = if let Some(rest) = normalized.strip_prefix("wss://") {
        rest
    } else if let Some(rest) = normalized.strip_prefix("ws://") {
        rest
    } else {
        panic!("unexpected scheme accepted: {normalized:?}");
    };
    let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
    assert!(
        !authority.is_empty(),
        "empty authority accepted: {normalized:?}"
    );
    assert!(
        !authority.contains('@'),
        "'@' userinfo accepted in authority: {normalized:?}"
    );
    if normalized.starts_with("ws://") {
        let host = if authority.starts_with('[') {
            authority
                .find(']')
                .map_or(authority, |end| &authority[..=end])
        } else {
            authority.split(':').next().unwrap_or("")
        };
        assert!(
            matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
            "non-loopback ws:// host {host:?} accepted in {normalized:?}"
        );
    }
}
