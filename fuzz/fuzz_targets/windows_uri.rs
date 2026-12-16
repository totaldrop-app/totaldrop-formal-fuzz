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
use totaldrop_proto::{MAX_LINK_BYTES, TransferCode, strip_invisible_format};
use totaldrop_windows_bridge::{UriValidationError, ValidatedCode, code_word_completions};

fuzz_target!(|data: &[u8]| {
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

fn strip_ascii_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

fn normalize_activation_prefix(raw: &str) -> String {
    let stripped = strip_invisible_format(raw);
    let trimmed = stripped.trim();

    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "https://totaldrop.app")
        && let Some(after_r) = rest.strip_prefix("/r#")
    {
        return format!("https://totaldrop.app/r#{after_r}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "http://totaldrop.app")
        && let Some(after_r) = rest.strip_prefix("/r#")
    {
        return format!("http://totaldrop.app/r#{after_r}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "totaldrop://r/") {
        return format!("totaldrop://r/{rest}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "totaldrop:") {
        return format!("totaldrop:{rest}");
    }

    trimmed.to_owned()
}

fn has_activation_scheme_prefix(trimmed: &str) -> bool {
    strip_ascii_prefix_ignore_case(trimmed, "totaldrop:").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "https://").is_some()
        || strip_ascii_prefix_ignore_case(trimmed, "http://").is_some()
}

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
    let normalized = normalize_activation_prefix(s);
    let proto_link = if s.len() <= MAX_LINK_BYTES && !normalized.is_empty() {
        TransferCode::from_link(&normalized).map(|c| ValidatedCode::from_proto(&c))
    } else {
        None
    };
    assert_eq!(uri_res.as_ref().ok().cloned(), proto_link);

    match &uri_res {
        Ok(validated) => assert_validated_invariants(validated),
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
            } else if normalized.is_empty() {
                assert_eq!(*err, UriValidationError::Empty);
            } else {
                assert_eq!(*err, UriValidationError::InvalidActivationLink);
            }
        }
    }
}

fn check_input(s: &str) {
    check_activation_uri(s);

    // 2. Interactive user input equivalence: `from_link(normalized)` or `parse(normalized)`.
    let user_res = ValidatedCode::from_user_input(s);
    let normalized = normalize_activation_prefix(s);
    let expected_user = if s.len() <= MAX_LINK_BYTES && !normalized.is_empty() {
        TransferCode::from_link(&normalized)
            .or_else(|| {
                if has_activation_scheme_prefix(&normalized) {
                    None
                } else {
                    TransferCode::parse(&normalized).ok()
                }
            })
            .map(|c| ValidatedCode::from_proto(&c))
    } else if !normalized.is_empty() && !has_activation_scheme_prefix(&normalized) {
        TransferCode::parse(&normalized)
            .ok()
            .map(|c| ValidatedCode::from_proto(&c))
    } else {
        None
    };
    assert_eq!(user_res.as_ref().ok().cloned(), expected_user);

    match &user_res {
        Ok(validated) => assert_validated_invariants(validated),
        Err(err) => {
            assert!(!err.l10n_key().is_empty());
            assert!(!err.to_string().is_empty());
            if normalized.is_empty() {
                assert_eq!(*err, UriValidationError::Empty);
            } else if has_activation_scheme_prefix(&normalized) {
                assert_eq!(*err, UriValidationError::InvalidActivationLink);
            } else {
                let code_err = TransferCode::parse(&normalized)
                    .expect_err("from_user_input error on non-link must fail TransferCode::parse");
                assert_eq!(*err, UriValidationError::from(code_err));
            }
        }
    }

    // 3. Clipboard extraction exact invariants (strict superset of `TransferCode::find`
    //    within the 256 KiB scan cap, with case-insensitive token-embedded link precedence).
    const MAX_CLIPBOARD_SCAN_BYTES: usize = 256 * 1024;
    let clip_res = ValidatedCode::from_clipboard_text(s);
    let trimmed = s.trim();
    assert_eq!(
        trimmed.is_empty(),
        clip_res == Err(UriValidationError::Empty)
    );

    let bounded = if trimmed.len() > MAX_CLIPBOARD_SCAN_BYTES {
        let mut end = MAX_CLIPBOARD_SCAN_BYTES;
        while end > 0 && !trimmed.is_char_boundary(end) {
            end -= 1;
        }
        &trimmed[..end]
    } else {
        trimmed
    };

    let norm_bounded = normalize_activation_prefix(bounded);
    let link_bounded = if bounded.len() <= MAX_LINK_BYTES && !norm_bounded.is_empty() {
        TransferCode::from_link(&norm_bounded).map(|c| ValidatedCode::from_proto(&c))
    } else {
        None
    };
    let found = TransferCode::find(bounded).map(|c| ValidatedCode::from_proto(&c));

    if let Some(expected) = &link_bounded {
        assert_eq!(clip_res.as_ref().ok(), Some(expected));
    }
    if found.is_some() {
        assert!(clip_res.is_ok());
    }

    match &clip_res {
        Ok(validated) => {
            assert_validated_invariants(validated);
            if link_bounded.is_none() && found.as_ref() != Some(validated) {
                let has_token_link = bounded.split_whitespace().any(|token| {
                    let clean = token.trim_matches(|c: char| {
                        matches!(
                            c,
                            '(' | ')' | '<' | '>' | '"' | '\'' | '[' | ']' | ',' | '.' | ';' | '!'
                        )
                    });
                    if clean.len() > MAX_LINK_BYTES {
                        return false;
                    }
                    let norm_tok = normalize_activation_prefix(clean);
                    (norm_tok.starts_with("https://totaldrop.app/r#")
                        || norm_tok.starts_with("http://totaldrop.app/r#")
                        || norm_tok.starts_with("totaldrop://r/"))
                        && TransferCode::from_link(&norm_tok)
                            .map(|c| ValidatedCode::from_proto(&c))
                            .as_ref()
                            == Some(validated)
                });
                assert!(
                    has_token_link,
                    "clipboard accepted {validated:?} without matching link or find for {s:?}"
                );
            }
        }
        Err(err) => {
            assert!(!err.l10n_key().is_empty());
            assert!(!err.to_string().is_empty());
            assert!(link_bounded.is_none());
            assert!(found.is_none());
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
