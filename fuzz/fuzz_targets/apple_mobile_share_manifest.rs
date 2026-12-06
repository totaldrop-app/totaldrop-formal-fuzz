#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! App Group JSON Share Extension manifest parser invariants: arbitrary input
//! must parse or fail cleanly with zero panics; every accepted manifest must
//! remain confined inside the App Group `SharedInbox`, reject `..` traversal,
//! enforce case-insensitive name uniqueness, match `totaldrop_proto::chunk_count`,
//! and survive a deterministic JSON round-trip.

use std::collections::HashSet;
use std::path::{Component, Path};

use libfuzzer_sys::fuzz_target;
use totaldrop_apple_mobile_bridge::handoff::{
    MAX_HANDOFF_JSON_BYTES, parse_ios_share_manifest_json,
};
use totaldrop_apple_mobile_bridge::{
    AppleMobileL10n, IOS_APP_GROUP_ID, MobileActivityState, SecurityScopedCandidate,
    build_ios_share_manifest,
};
use totaldrop_l10n::is_hidden;
use totaldrop_proto::chunk_count;

const APP_GROUP_ROOT: &str = "/var/mobile/Containers/Shared/AppGroup/totaldrop-fuzz";

fuzz_target!(|data: &[u8]| {
    let root = Path::new(APP_GROUP_ROOT);
    let l10n = AppleMobileL10n::from_apple_preferences(&["en-US".to_owned()], Some("en_US"));

    // 1. Fuzz raw untrusted JSON input directly.
    if let Ok(raw_json) = std::str::from_utf8(data) {
        let res = parse_ios_share_manifest_json(raw_json, root);
        if raw_json.len() > MAX_HANDOFF_JSON_BYTES {
            assert!(res.is_err(), "oversized manifest JSON must be rejected");
        }
        if let Ok(manifest) = res {
            assert_manifest_invariants(&manifest, root);
            if let Some(notice) = &manifest.localized_notice {
                assert!(!notice.chars().any(is_hidden));
            }
            // Round-trip stability through canonical JSON serializer.
            let roundtrip_json = manifest.to_app_group_json();
            if roundtrip_json.len() <= MAX_HANDOFF_JSON_BYTES {
                let reparsed = parse_ios_share_manifest_json(&roundtrip_json, root)
                    .expect("serialized manifest must re-parse cleanly");
                assert_eq!(reparsed, manifest);
            }
        }
    }

    // 2. Synthesize Share Extension candidates from fuzzed bytes to exercise
    //    `build_ios_share_manifest` -> `to_app_group_json` -> `parse_ios_share_manifest_json`.
    let mut candidates = Vec::new();
    for (idx, chunk) in data.chunks(32).take(16).enumerate() {
        let name = String::from_utf8_lossy(chunk).into_owned();
        let byte_size = u64::from(chunk.first().copied().unwrap_or(0)) * 4096
            + u64::from(chunk.get(1).copied().unwrap_or(0));
        let security_scope_granted = chunk.get(2).copied().unwrap_or(1) & 1 == 1;
        let staged_path = root.join("SharedInbox").join(idx.to_string()).join(&name);
        candidates.push(SecurityScopedCandidate {
            staged_path,
            original_name: name,
            byte_size,
            security_scope_granted,
        });
    }

    let state = match data.first().copied().unwrap_or(0) % 4 {
        0 => MobileActivityState::Idle,
        1 => MobileActivityState::ActiveSend,
        2 => MobileActivityState::ActiveReceive,
        _ => MobileActivityState::AwaitingUserDecision,
    };

    let built = build_ios_share_manifest(root, &candidates, state, &l10n);
    if !state.is_idle() {
        assert!(built.rejected_busy);
        assert!(built.entries.is_empty());
    }
    let json = built.to_app_group_json();
    if let Ok(parsed) = parse_ios_share_manifest_json(&json, root) {
        assert_manifest_invariants(&parsed, root);
        assert_eq!(parsed.app_group, built.app_group);
        assert_eq!(parsed.entries, built.entries);
        assert_eq!(parsed.total_bytes, built.total_bytes);
        assert_eq!(parsed.rejected_busy, built.rejected_busy);
    }
});

fn assert_manifest_invariants(
    manifest: &totaldrop_apple_mobile_bridge::IosShareManifest,
    root: &Path,
) {
    assert_eq!(manifest.app_group, IOS_APP_GROUP_ID);

    let mut seen_keys = HashSet::new();
    let mut sum_bytes: u64 = 0;

    for entry in &manifest.entries {
        assert!(entry.staged_path.starts_with(root));
        for comp in entry.staged_path.components() {
            assert!(
                !matches!(comp, Component::ParentDir),
                "manifest entry leaked parent traversal: {:?}",
                entry.staged_path
            );
        }
        assert!(!entry.safe_name.is_empty());
        assert!(!entry.safe_name.contains('/'));
        assert!(!entry.safe_name.contains('\\'));
        assert!(
            seen_keys.insert(entry.collision_key.clone()),
            "duplicate collision key accepted: {}",
            entry.collision_key
        );
        assert_eq!(chunk_count(entry.byte_size), Some(entry.chunks));
        sum_bytes = sum_bytes
            .checked_add(entry.byte_size)
            .expect("sum overflow");
    }

    assert_eq!(manifest.total_bytes, sum_bytes);
}
