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

const SHARED_INBOX_ROOT: &str = "/var/mobile/Containers/Shared/AppGroup/totaldrop-fuzz/SharedInbox";

fuzz_target!(|data: &[u8]| {
    let inbox_root = Path::new(SHARED_INBOX_ROOT);
    let l10n = AppleMobileL10n::from_apple_preferences(&["en-US".to_owned()], Some("en_US"));

    // 0. Explicit confinement control: valid entry inside SharedInbox succeeds,
    //    while an otherwise identical entry in sibling `Other/` is rejected.
    let valid_inbox_json = format!(
        r#"{{"version":1,"appGroup":"{IOS_APP_GROUP_ID}","rejectedBusy":false,"localizedNotice":null,"totalBytes":4096,"entries":[{{"stagedPath":"{SHARED_INBOX_ROOT}/0/report.pdf","safeName":"report.pdf","collisionKey":"report.pdf","byteSize":4096,"chunks":1}}],"skipped":[]}}"#
    );
    assert!(
        parse_ios_share_manifest_json(&valid_inbox_json, inbox_root).is_ok(),
        "valid SharedInbox control entry must pass"
    );
    let sibling_escape_json = format!(
        r#"{{"version":1,"appGroup":"{IOS_APP_GROUP_ID}","rejectedBusy":false,"localizedNotice":null,"totalBytes":4096,"entries":[{{"stagedPath":"/var/mobile/Containers/Shared/AppGroup/totaldrop-fuzz/Other/report.pdf","safeName":"report.pdf","collisionKey":"report.pdf","byteSize":4096,"chunks":1}}],"skipped":[]}}"#
    );
    assert!(
        parse_ios_share_manifest_json(&sibling_escape_json, inbox_root).is_err(),
        "sibling App Group directory outside SharedInbox must be rejected"
    );

    // 1. Fuzz raw untrusted JSON input directly against SharedInbox confinement.
    if let Ok(raw_json) = std::str::from_utf8(data) {
        let res = parse_ios_share_manifest_json(raw_json, inbox_root);
        if raw_json.len() > MAX_HANDOFF_JSON_BYTES {
            assert!(res.is_err(), "oversized manifest JSON must be rejected");
        }
        if let Ok(manifest) = res {
            assert_manifest_invariants(&manifest, inbox_root);
            if let Some(notice) = &manifest.localized_notice {
                assert!(!notice.chars().any(is_hidden));
            }
            // Round-trip stability through canonical JSON serializer.
            if let Ok(roundtrip_json) = manifest.to_app_group_json() {
                assert!(roundtrip_json.len() <= MAX_HANDOFF_JSON_BYTES);
                let reparsed = parse_ios_share_manifest_json(&roundtrip_json, inbox_root)
                    .expect("serialized manifest must re-parse cleanly");
                assert_eq!(reparsed, manifest);
            }
        }
    }

    // 2. Synthesize Share Extension candidates directly under SharedInbox to exercise
    //    `build_ios_share_manifest` -> `to_app_group_json` -> `parse_ios_share_manifest_json`.
    let mut candidates = Vec::new();
    for (idx, chunk) in data.chunks(32).take(16).enumerate() {
        let name = String::from_utf8_lossy(chunk).into_owned();
        let byte_size = u64::from(chunk.first().copied().unwrap_or(0)) * 4096
            + u64::from(chunk.get(1).copied().unwrap_or(0));
        let security_scope_granted = chunk.get(2).copied().unwrap_or(1) & 1 == 1;
        let staged_path = inbox_root.join(idx.to_string()).join(&name);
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

    let built = build_ios_share_manifest(inbox_root, &candidates, state, &l10n);
    if !state.is_idle() {
        assert!(built.rejected_busy);
        assert!(built.entries.is_empty());
    }
    let json = built
        .to_app_group_json()
        .expect("small generated manifest must fit within MAX_HANDOFF_JSON_BYTES");
    let parsed = parse_ios_share_manifest_json(&json, inbox_root)
        .expect("generated manifest must re-parse cleanly");
    assert_manifest_invariants(&parsed, inbox_root);
    assert_eq!(parsed, built);
});

fn assert_manifest_invariants(
    manifest: &totaldrop_apple_mobile_bridge::IosShareManifest,
    inbox_root: &Path,
) {
    assert_eq!(manifest.app_group, IOS_APP_GROUP_ID);

    let mut seen_keys = HashSet::new();
    let mut sum_bytes: u64 = 0;

    for entry in &manifest.entries {
        assert!(entry.staged_path.starts_with(inbox_root));
        if let Some(raw_str) = entry.staged_path.to_str() {
            assert!(
                !raw_str
                    .split(['/', '\\'])
                    .any(|seg| seg == "." || seg == ".."),
                "manifest entry leaked dot segment: {raw_str:?}"
            );
        }
        for comp in entry.staged_path.components() {
            assert!(
                !matches!(comp, Component::ParentDir | Component::CurDir),
                "manifest entry leaked traversal component: {:?}",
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
