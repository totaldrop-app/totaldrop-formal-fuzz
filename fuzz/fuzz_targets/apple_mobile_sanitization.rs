#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Apple mobile untrusted string sanitization, outbound text limit inspection,
//! BIP-39 word autocomplete, and 35-language locale negotiation invariants.

use libfuzzer_sys::fuzz_target;
use totaldrop_apple_mobile_bridge::{
    AppleMobileL10n, DynamicTypeScale, MAX_INLINE_TEXT_CHARS, inspect_send_text, suggest_code_words,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };

    let l10n = AppleMobileL10n::from_apple_preferences(&[raw.to_owned()], Some(raw));
    assert!(!l10n.tag().is_empty());

    // 1. File-name sanitization must neutralize every C0/DEL control and Unicode
    //    Bidi formatting character so untrusted peer names cannot spoof extensions.
    let safe_name = l10n.sanitize_name(raw);
    for ch in safe_name.chars() {
        assert!(
            !is_dangerous_bidi_or_control(ch),
            "sanitize_name leaked dangerous scalar U+{:04X} in {safe_name:?}",
            u32::from(ch)
        );
    }

    // 2. Received-text sanitization must respect `MAX_INLINE_TEXT_CHARS` and strip
    //    or reveal dangerous controls while permitting '\n' and '\t'.
    let (display_text, _shortened, _had_hidden) = l10n.sanitize_received_text(raw);
    assert!(display_text.chars().count() <= MAX_INLINE_TEXT_CHARS);
    for ch in display_text.chars() {
        assert!(
            !is_dangerous_text_scalar(ch),
            "sanitize_received_text leaked dangerous scalar U+{:04X} in {display_text:?}",
            u32::from(ch)
        );
    }

    // 3. Outbound send-text inspection invariants.
    let inspection = inspect_send_text(raw, &l10n);
    assert_eq!(inspection.byte_len, raw.len() as u64);
    assert_eq!(inspection.is_empty, raw.is_empty());
    assert_eq!(
        inspection.too_long,
        inspection.byte_len > inspection.max_bytes
    );
    assert_eq!(inspection.too_long, inspection.too_long_message.is_some());
    assert!(inspection.preview.chars().count() <= MAX_INLINE_TEXT_CHARS);
    for ch in inspection.preview.chars() {
        assert!(
            !is_dangerous_text_scalar(ch),
            "inspect_send_text preview leaked dangerous scalar U+{:04X} in {:?}",
            u32::from(ch),
            inspection.preview
        );
    }

    // 4. BIP-39 word autocomplete invariants (bounded count, lowercase ASCII,
    //    every suggestion starts with `word_prefix`).
    let limit = usize::from(data.first().copied().unwrap_or(6));
    let suggestions = suggest_code_words(raw, limit);
    let expected_cap = limit.clamp(1, 20);
    assert!(suggestions.suggestions.len() <= expected_cap);
    for word in &suggestions.suggestions {
        assert!(word.is_ascii());
        assert!(word.bytes().all(|b| b.is_ascii_lowercase()));
        assert!(word.starts_with(&suggestions.word_prefix));
    }

    // 5. Dynamic Type helper never panics even on arbitrary lookup keys.
    let safe_str = l10n.dynamic_text(raw, DynamicTypeScale::Accessibility5);
    assert!(safe_str.unlimited_lines);
    assert!(safe_str.min_tap_height_pt >= 44);
});

fn is_dangerous_text_scalar(ch: char) -> bool {
    !matches!(ch, '\n' | '\t') && is_dangerous_bidi_or_control(ch)
}

fn is_dangerous_bidi_or_control(ch: char) -> bool {
    let code = u32::from(ch);
    code < 0x20
        || code == 0x7F
        || (0x80..=0x9F).contains(&code)
        || matches!(
            code,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        )
}
