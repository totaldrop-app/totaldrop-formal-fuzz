#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Fuzz target for macOS M3 handoff envelope encoder & ingestion parser
//! (`encode_handoff_envelope`, `ingest_handoff_envelope`).

use libfuzzer_sys::fuzz_target;
use totaldrop_macos_bridge::{
    HANDOFF_TTL_SECS, MacHandoffKind, MacHandoffOutcome, MacLocalizationBundle, WindowActivity,
    encode_handoff_envelope, ingest_handoff_envelope,
};

fuzz_target!(|data: &[u8]| {
    if data.len() < 8 {
        return;
    }
    let now = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    let Ok(raw) = std::str::from_utf8(&data[8..]) else {
        return;
    };
    let bundle =
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"));

    // Arbitrary raw JSON ingestion must never panic and must respect busy windows.
    for activity in [WindowActivity::Idle, WindowActivity::TransferRunning] {
        let outcome = ingest_handoff_envelope(raw, activity, now, false, &bundle);
        if !activity.can_accept_share() {
            assert!(!matches!(
                outcome,
                MacHandoffOutcome::OpenSendFiles { .. } | MacHandoffOutcome::OpenSendText { .. }
            ));
        }
    }

    // Encoded envelopes must expire cleanly once now + HANDOFF_TTL_SECS + 1 passes.
    if let Ok(env) = encode_handoff_envelope(MacHandoffKind::Text, &[], Some(raw), None, 1_000_000)
    {
        let expired = ingest_handoff_envelope(
            &env,
            WindowActivity::Idle,
            1_000_000 + HANDOFF_TTL_SECS + 1,
            false,
            &bundle,
        );
        assert_eq!(expired, MacHandoffOutcome::Expired);
    }
});
