#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! iOS `BGProcessingTask` / `BGContinuedProcessingTask` checkpoint JSON parser
//! and serializer invariants (`totaldrop-apple-mobile-bridge`).

use libfuzzer_sys::fuzz_target;
use totaldrop_apple_mobile_bridge::handoff::{
    MAX_HANDOFF_JSON_BYTES, parse_background_checkpoint_json,
};
use totaldrop_apple_mobile_bridge::{
    AppleMobileL10n, BG_TRANSFER_TASK_ID, BackgroundDirection, BackgroundTransferCheckpoint,
};
use totaldrop_l10n::is_hidden;
use totaldrop_proto::chunk_count;

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz raw untrusted checkpoint JSON directly.
    if let Ok(raw_json) = std::str::from_utf8(data) {
        let res = parse_background_checkpoint_json(raw_json);
        if raw_json.len() > MAX_HANDOFF_JSON_BYTES {
            assert!(res.is_err(), "oversized checkpoint JSON must be rejected");
        }
        if let Ok(cp) = res {
            assert_checkpoint_invariants(&cp, false);
            let roundtrip = cp.to_json();
            if roundtrip.len() <= MAX_HANDOFF_JSON_BYTES {
                let reparsed = parse_background_checkpoint_json(&roundtrip)
                    .expect("serialized checkpoint must re-parse cleanly");
                assert_eq!(reparsed, cp);
            }
        }
    }

    // 2. Synthesize checkpoints from arbitrary bytes and enforce capture -> to_json
    //    -> parse round-trip invariants across edge values (0, u64::MAX, done > total).
    if data.len() >= 18 {
        let direction = if data[0] & 1 == 0 {
            BackgroundDirection::Sending
        } else {
            BackgroundDirection::Receiving
        };
        let expired_by_system = data[1] & 1 == 1;
        let done_bytes = u64::from_le_bytes([
            data[2], data[3], data[4], data[5], data[6], data[7], data[8], data[9],
        ]);
        let total_bytes = u64::from_le_bytes([
            data[10], data[11], data[12], data[13], data[14], data[15], data[16], data[17],
        ]);

        let l10n = AppleMobileL10n::from_apple_preferences(&["en-US".to_owned()], Some("en_US"));
        let cp = BackgroundTransferCheckpoint::capture(
            direction,
            done_bytes,
            total_bytes,
            expired_by_system,
            &l10n,
        );
        assert_checkpoint_invariants(&cp, true);

        // Whenever `total_bytes` fits inside the protocol transfer limit, `to_json`
        // must round-trip cleanly through `parse_background_checkpoint_json`.
        if chunk_count(cp.total_bytes).is_some() {
            let json = cp.to_json();
            let reparsed = parse_background_checkpoint_json(&json)
                .expect("captured checkpoint within protocol limits must round-trip");
            assert_eq!(reparsed, cp);
        }
    }
});

fn assert_checkpoint_invariants(cp: &BackgroundTransferCheckpoint, require_non_empty_copy: bool) {
    assert_eq!(cp.task_identifier, BG_TRANSFER_TASK_ID);
    assert!(cp.percent <= 100);
    if cp.total_bytes > 0 {
        assert!(cp.done_bytes <= cp.total_bytes);
    }
    assert!(!cp.notification_title.chars().any(is_hidden));
    assert!(!cp.notification_subtitle.chars().any(is_hidden));
    assert!(!cp.progress_summary.chars().any(is_hidden));
    if require_non_empty_copy {
        assert!(!cp.notification_title.is_empty());
        assert!(!cp.notification_subtitle.is_empty());
        assert!(!cp.progress_summary.is_empty());
    }
}
