#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fuzz target for macOS Finder `file://` URL decoding, APFS NFD-to-NFC
//! normalization, and case-insensitive collision filtering.

use std::collections::HashSet;

use libfuzzer_sys::fuzz_target;
use totaldrop_macos_bridge::{
    MacLocalizationBundle, WindowActivity, decode_macos_file_url, validate_finder_file_urls,
};

fuzz_target!(|data: &[u8]| {
    let Ok(raw) = std::str::from_utf8(data) else {
        return;
    };
    let bundle =
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"));
    let urls: Vec<String> = raw.split('\n').take(256).map(ToOwned::to_owned).collect();

    for url in &urls {
        let _ = decode_macos_file_url(url);
    }

    let batch = validate_finder_file_urls(&urls, WindowActivity::Idle, false, &bundle);
    assert!(!batch.busy);
    // Invariant: accepted top-level collision keys must always be unique.
    let mut seen = HashSet::new();
    for item in &batch.accepted {
        assert!(
            seen.insert(item.collision_key.clone()),
            "duplicate top-level collision key accepted"
        );
        assert!(!item.normalized_name.is_empty());
    }

    let busy = validate_finder_file_urls(&urls, WindowActivity::TransferRunning, false, &bundle);
    assert!(busy.busy);
    assert!(busy.accepted.is_empty());
});
