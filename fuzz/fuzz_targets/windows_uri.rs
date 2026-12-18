#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Windows activation URI, interactive transfer code, and clipboard extraction
//! invariants: exact equivalence with `totaldrop_proto::TransferCode`, ASCII
//! canonical/display/URI outputs, bidirectional LTR isolation, single-pass
//! percent-decoding, and strict rejection of trailing queries/paths and double
//! percent-encoding.

use libfuzzer_sys::fuzz_target;
use totaldrop_proto::MAX_LINK_BYTES;
use totaldrop_windows_bridge::{UriValidationError, ValidatedCode, code_word_completions};

/// Fixed protocol/design test vectors written independently of production
/// normalization helpers so a shared bug cannot hide in both copies.
const FIXED_VALID_URI_VECTORS: &[(&str, &str)] = &[
    ("totaldrop://r/7-harbor-rocket", "7-harbor-rocket"),
    ("TOTALDROP://R/7-harbor-rocket", "7-harbor-rocket"),
    ("totaldrop:7-harbor-rocket", "7-harbor-rocket"),
    ("TotalDrop:7-harbor-rocket", "7-harbor-rocket"),
    ("https://totaldrop.app/r#7-harbor-rocket", "7-harbor-rocket"),
    ("HTTPS://TOTALDROP.APP/r#7-harbor-rocket", "7-harbor-rocket"),
    ("http://totaldrop.app/r#7-harbor-rocket", "7-harbor-rocket"),
    ("7-harbor-rocket", "7-harbor-rocket"),
    ("\u{2068}7-harbor-rocket\u{2069}", "7-harbor-rocket"),
    (
        "\u{202E}totaldrop://r/7-harbor-rocket\u{202C}",
        "7-harbor-rocket",
    ),
    ("totaldrop://r/7%2Dharbor%2Drocket", "7-harbor-rocket"),
];

const FIXED_INVALID_URI_VECTORS: &[&str] = &[
    "totaldrop://r/7-harbor-rocket?x=1",
    "totaldrop://r/7-harbor-rocket/extra",
    "totaldrop://r/7%252Dharbor%252Drocket",
    "https://evil.example/r#7-harbor-rocket",
    "https://totaldrop.app/r?code=7-harbor-rocket",
    "totaldrop://r/0-harbor-rocket",
    "totaldrop://r/7-harbor",
    "javascript:7-harbor-rocket",
];

fuzz_target!(|data: &[u8]| {
    // 0. Independent fixed vector oracle from protocol/design rules.
    for &(raw, expected_display) in FIXED_VALID_URI_VECTORS {
        let got = ValidatedCode::from_activation_uri(raw)
            .expect("protocol vector must validate via from_activation_uri");
        assert_eq!(got.display_english, expected_display);
        assert_eq!(ValidatedCode::from_user_input(raw), Ok(got.clone()));
        assert_eq!(ValidatedCode::from_clipboard_text(raw), Ok(got));
    }
    for &raw in FIXED_INVALID_URI_VECTORS {
        assert_eq!(
            ValidatedCode::from_activation_uri(raw),
            Err(UriValidationError::InvalidActivationLink),
            "invalid URI vector must fail closed: {raw:?}"
        );
    }
    assert_eq!(
        ValidatedCode::from_clipboard_text(
            "totaldrop://r/7-harbor-rocket totaldrop://r/8-harbor-rocket"
        ),
        Err(UriValidationError::NoCodeFoundInText)
    );

    // Deterministically synthesize a valid 2- or 3-word numeric transfer code
    // from arbitrary bytes so random fuzz inputs continuously exercise all
    // round-trip and single/double percent-escape invariants.
    if data.len() >= 8 {
        let raw_nameplate = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        let nameplate = if raw_nameplate == 0 { 1 } else { raw_nameplate };
        let w1 = u16::from_le_bytes([data[4], data[5]]) & 0x07FF;
        let w2 = u16::from_le_bytes([data[6], data[7]]) & 0x07FF;
        let synthesized = if (data[4] & 0x80) != 0 && data.len() >= 10 {
            let w3 = u16::from_le_bytes([data[8], data[9]]) & 0x07FF;
            format!("{nameplate}-{w1}-{w2}-{w3}")
        } else {
            format!("{nameplate}-{w1}-{w2}")
        };
        let validated = ValidatedCode::from_user_input(&synthesized)
            .expect("synthesized valid transfer code must parse");
        assert_eq!(validated.nameplate, nameplate);
        assert_validated_invariants(&validated);
    }

    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    check_input(s);
    check_code_word_completions(s);

    if s.len() <= MAX_LINK_BYTES + 32 {
        for wrapped in [
            format!("totaldrop://r/{s}"),
            format!("TOTALDROP://R/{s}"),
            format!("https://totaldrop.app/r#{s}"),
            format!("HTTPS://TOTALDROP.APP/r#{s}"),
            format!("totaldrop:{s}"),
            format!("TotalDrop:{s}"),
        ] {
            check_activation_uri(&wrapped);
        }
    }
});

fn check_code_word_completions(s: &str) {
    assert!(code_word_completions(s, 0).is_empty());
    let norm = s.trim().to_lowercase();
    let valid_prefix = !norm.is_empty() && norm.chars().all(|c| c.is_ascii_lowercase());
    for limit in [1usize, 4, 16] {
        let out = code_word_completions(s, limit);
        assert!(out.len() <= limit);
        if !valid_prefix {
            assert!(out.is_empty());
        } else {
            for word in &out {
                assert!(word.is_ascii());
                assert!(word.starts_with(&norm));
                assert_eq!(*word, word.to_ascii_lowercase());
            }
        }
    }
}

fn check_activation_uri(s: &str) {
    let uri_res = ValidatedCode::from_activation_uri(s);
    match &uri_res {
        Ok(validated) => {
            assert!(s.len() <= MAX_LINK_BYTES);
            assert_validated_invariants(validated);
            // Any strict activation URI must also be accepted by interactive input.
            assert_eq!(ValidatedCode::from_user_input(s), Ok(validated.clone()));
        }
        Err(err) => {
            assert!(!err.l10n_key().is_empty());
            assert!(!err.to_string().is_empty());
            if s.len() > MAX_LINK_BYTES {
                assert_eq!(
                    *err,
                    UriValidationError::LinkTooLong {
                        byte_len: s.len(),
                        limit: MAX_LINK_BYTES,
                    }
                );
            } else if s.trim().is_empty() {
                assert_eq!(*err, UriValidationError::Empty);
            }
        }
    }
}

fn check_input(s: &str) {
    check_activation_uri(s);

    match ValidatedCode::from_user_input(s) {
        Ok(validated) => assert_validated_invariants(&validated),
        Err(err) => {
            assert!(!err.l10n_key().is_empty());
            assert!(!err.to_string().is_empty());
            if s.trim().is_empty() {
                assert_eq!(err, UriValidationError::Empty);
            }
        }
    }

    let clip_res = ValidatedCode::from_clipboard_text(s);
    let trimmed = s.trim();
    assert_eq!(
        trimmed.is_empty(),
        clip_res == Err(UriValidationError::Empty)
    );
    match &clip_res {
        Ok(validated) => assert_validated_invariants(validated),
        Err(err) => {
            assert!(!err.l10n_key().is_empty());
            assert!(!err.to_string().is_empty());
            if trimmed.is_empty() {
                assert_eq!(*err, UriValidationError::Empty);
            } else {
                assert_eq!(*err, UriValidationError::NoCodeFoundInText);
            }
        }
    }
}

fn assert_validated_invariants(v: &ValidatedCode) {
    assert!(v.nameplate > 0);
    assert!(matches!(v.word_count, 2 | 3));
    assert_eq!(v.is_strong(), v.word_count == 3);
    assert!(v.canonical.is_ascii());
    assert!(v.display_english.is_ascii());
    assert!(v.protocol_uri.is_ascii());
    assert!(v.web_uri.is_ascii());
    assert_eq!(
        v.protocol_uri,
        format!("totaldrop://r/{}", v.display_english)
    );
    assert_eq!(
        v.web_uri,
        format!("https://totaldrop.app/r#{}", v.display_english)
    );
    assert_eq!(
        v.ltr_isolated,
        format!("\u{2068}{}\u{2069}", v.display_english)
    );

    // Round-trip stability across all three public entry points.
    assert_eq!(
        ValidatedCode::from_activation_uri(&v.protocol_uri),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_activation_uri(&v.web_uri),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_activation_uri(&v.display_english),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_activation_uri(&v.canonical),
        Ok(v.clone())
    );

    assert_eq!(
        ValidatedCode::from_user_input(&v.protocol_uri),
        Ok(v.clone())
    );
    assert_eq!(ValidatedCode::from_user_input(&v.web_uri), Ok(v.clone()));
    assert_eq!(
        ValidatedCode::from_user_input(&v.display_english),
        Ok(v.clone())
    );
    assert_eq!(ValidatedCode::from_user_input(&v.canonical), Ok(v.clone()));
    assert_eq!(
        ValidatedCode::from_user_input(&v.ltr_isolated),
        Ok(v.clone())
    );

    assert_eq!(
        ValidatedCode::from_clipboard_text(&v.protocol_uri),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_clipboard_text(&v.web_uri),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_clipboard_text(&v.ltr_isolated),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_clipboard_text(&format!("Open TotalDrop: ({}).", v.web_uri)),
        Ok(v.clone())
    );

    // Strict boundary and single-pass percent-decoding checks.
    assert_eq!(
        ValidatedCode::from_activation_uri(&format!("{}?x=1", v.protocol_uri)),
        Err(UriValidationError::InvalidActivationLink)
    );
    assert_eq!(
        ValidatedCode::from_activation_uri(&format!("{}/extra", v.protocol_uri)),
        Err(UriValidationError::InvalidActivationLink)
    );
    let once = percent_escape(&v.display_english);
    assert_eq!(
        ValidatedCode::from_activation_uri(&format!("totaldrop://r/{once}")),
        Ok(v.clone())
    );
    assert_eq!(
        ValidatedCode::from_activation_uri(&format!("totaldrop://r/{}", percent_escape(&once))),
        Err(UriValidationError::InvalidActivationLink)
    );
}

fn percent_escape(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}
