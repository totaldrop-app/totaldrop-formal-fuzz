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
    //    every accepted URL must be printable ASCII and idempotent, and
    //    rendezvous bases must reject query strings and fragments.
    if let Ok(normalized) = MobileTransferConfig::validate_rendezvous_url(raw) {
        assert!(!normalized.is_empty());
        assert!(normalized.bytes().all(|b| (0x21..=0x7E).contains(&b)));
        assert!(!normalized.contains('?') && !normalized.contains('#'));
        assert!(
            normalized.starts_with("wss://") || normalized.starts_with("ws://"),
            "unexpected scheme accepted: {normalized:?}"
        );
        assert_eq!(
            MobileTransferConfig::validate_rendezvous_url(&normalized),
            Ok(normalized)
        );
    }
    if let Ok(normalized) = MobileTransferConfig::validate_relay_url(raw) {
        assert!(!normalized.is_empty());
        assert!(normalized.bytes().all(|b| (0x21..=0x7E).contains(&b)));
        assert!(
            normalized.starts_with("wss://") || normalized.starts_with("ws://"),
            "unexpected scheme accepted: {normalized:?}"
        );
        assert_eq!(
            MobileTransferConfig::validate_relay_url(&normalized),
            Ok(normalized)
        );
    }
});
