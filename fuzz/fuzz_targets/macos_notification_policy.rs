#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fuzz target for macOS M3 privacy-hardened notification planning and
//! keep-awake / graceful quit lifecycle policy evaluation.

use libfuzzer_sys::fuzz_target;
use totaldrop_macos_bridge::{
    MacLocalizationBundle, MacNotificationEventKind, evaluate_lifecycle_policy,
    plan_macos_notification,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let bundle =
        MacLocalizationBundle::from_macos_preferences(&["ar-SA".to_owned()], Some("ar_SA"));

    let mut parts = raw.splitn(3, '\u{1f}');
    let kind_str = parts.next().unwrap_or_default();
    let headline = parts.next();
    let summary = parts.next();

    let kind = MacNotificationEventKind::parse(kind_str);

    // Foreground must NEVER deliver a notification.
    let fg = plan_macos_notification(kind, false, false, headline, summary, true, &bundle);
    assert!(!fg.should_deliver);

    // Background received text must NEVER leak arbitrary summary bytes.
    let secret = "UNIQUE_PLAINTEXT_CANARY_987654321";
    let bg_text = plan_macos_notification(
        MacNotificationEventKind::Done,
        false,
        true,
        Some(secret),
        Some(secret),
        false,
        &bundle,
    );
    assert!(bg_text.should_deliver);
    assert!(!bg_text.title.contains(secret));
    assert!(!bg_text.body.contains(secret));

    // Background file offer must neutralize Bidi controls and stay bounded.
    let bg_offer = plan_macos_notification(kind, false, false, headline, summary, false, &bundle);
    assert!(!bg_offer.body.contains('\u{202E}'));
    assert!(bg_offer.body.chars().count() <= 241);

    let policy = evaluate_lifecycle_policy(kind_str, &bundle);
    assert_eq!(policy.hold_wake_lock, policy.confirm_on_quit);
});
