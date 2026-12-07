#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fuzz target for macOS Universal Link, custom `totaldrop://` URI, and clipboard
//! transfer code parsers (`handle_macos_open_url`, `TransferCode::find`).

use libfuzzer_sys::fuzz_target;
use totaldrop_macos_bridge::{
    MacLinkOutcome, MacLocalizationBundle, WindowActivity, handle_macos_open_url,
};
use totaldrop_proto::TransferCode;

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let bundle =
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"));

    let _ = TransferCode::find(raw);

    for activity in [
        WindowActivity::Idle,
        WindowActivity::TransferRunning,
        WindowActivity::OfferPending,
        WindowActivity::ShowingReceivedText,
    ] {
        let outcome = handle_macos_open_url(raw, activity, &bundle);
        if let MacLinkOutcome::OpenReceive {
            display_code,
            universal_link,
            ..
        } = outcome
        {
            assert!(activity.can_accept_link());
            assert!(!display_code.is_empty());
            assert!(universal_link.starts_with("https://totaldrop.app/r#"));
            // Accepted universal link must round-trip identically when idle.
            let again = handle_macos_open_url(&universal_link, WindowActivity::Idle, &bundle);
            assert!(matches!(again, MacLinkOutcome::OpenReceive { .. }));
        }
    }
});
