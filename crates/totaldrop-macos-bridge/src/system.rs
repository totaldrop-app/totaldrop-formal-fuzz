// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS 15 Sequoia system integration logic (`#![forbid(unsafe_code)]`):
//! - Bounded, TTL-checked handoff envelopes for `FinderShareExtension.appex`,
//!   Finder `NSServices`, and Dock icon drops;
//! - Privacy-hardened background notification planning (`UNUserNotificationCenter`);
//! - Single-source keep-awake (`IOPMAssertion`, `#340`) and graceful quit policy.

use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{Value, json};

use crate::{
    FinderShareBatch, MacLinkOutcome, MacLocalizationBundle, MacSendTextCheck, WindowActivity,
    handle_macos_open_url, inspect_send_text, validate_finder_file_urls,
};

/// Schema version for on-disk / App Group handoff JSON payloads.
pub const HANDOFF_SCHEMA_VERSION: u64 = 1;

/// Hard upper bound on serialized handoff JSON payload size (`1 MiB`).
pub const MAX_HANDOFF_BYTES: usize = 1024 * 1024;

/// Maximum number of Finder / Dock / Services items accepted in one handoff batch.
pub const MAX_HANDOFF_ITEMS: usize = 10_000;

/// Maximum age in seconds before an unconsumed handoff envelope expires.
pub const HANDOFF_TTL_SECS: u64 = 120;

/// Maximum tolerated forward clock skew for a handoff envelope timestamp.
pub const MAX_FUTURE_SKEW_SECS: u64 = 60;

/// Maximum notification body characters displayed by Notification Center.
const MAX_NOTIFICATION_BODY_CHARS: usize = 240;

static NEXT_HANDOFF_SEQ: AtomicU64 = AtomicU64::new(1);

/// Kind of external payload handed off to the main macOS app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacHandoffKind {
    /// Local `file://` URLs from Finder Share Extension, Services, or Dock drop.
    Files,
    /// Plain text from Finder Share Extension or macOS Services.
    Text,
    /// `totaldrop://r/...` or `https://totaldrop.app/r#...` transfer link.
    Url,
}

impl MacHandoffKind {
    /// Canonical wire string for this handoff kind.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Files => "files",
            Self::Text => "text",
            Self::Url => "url",
        }
    }

    /// Parses a handoff kind tag.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "files" => Some(Self::Files),
            "text" => Some(Self::Text),
            "url" => Some(Self::Url),
            _ => None,
        }
    }
}

/// Structured routing outcome from [`ingest_handoff_envelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MacHandoffOutcome {
    /// Switch to Send (files) with the validated Finder batch.
    OpenSendFiles {
        /// Validated batch including normalized names, sizes, and optional skip notice.
        batch: FinderShareBatch,
    },
    /// Switch to Send (text) with validated inline text.
    OpenSendText {
        /// Raw UTF-8 text payload ready for Send mode.
        text: String,
        /// Send-text inspection result (Bidi warning, preview truncation flag).
        check: MacSendTextCheck,
    },
    /// Switch to Receive and connect using the normalized transfer code.
    OpenReceive {
        /// English display form (`7-harbor-rocket`).
        display_code: String,
        /// Canonical numeric form (`7-840-1499`).
        canonical_code: String,
        /// Canonical Universal Link (`https://totaldrop.app/r#7-harbor-rocket`).
        universal_link: String,
    },
    /// Window is currently busy; display a non-destructive localized notice.
    Busy {
        /// Localized `shareBusy` or `linkBusy` message.
        message: String,
    },
    /// Handoff envelope exceeded [`HANDOFF_TTL_SECS`] and was discarded safely.
    Expired,
    /// Envelope was malformed, oversized, or contained no valid entries.
    Rejected {
        /// Machine-readable rejection reason for tests and diagnostics.
        reason: &'static str,
        /// Localized user-facing notice, if appropriate.
        message: Option<String>,
    },
}

/// Encodes a bounded, versioned JSON handoff envelope for `FinderShareExtension`,
/// macOS Services, or Dock drops.
///
/// # Errors
///
/// Returns a static diagnostic key if the payload is empty, exceeds
/// [`MAX_HANDOFF_ITEMS`], exceeds [`totaldrop_core::MAX_TEXT`], or serializes
/// beyond [`MAX_HANDOFF_BYTES`].
pub fn encode_handoff_envelope(
    kind: MacHandoffKind,
    items: &[String],
    text: Option<&str>,
    url: Option<&str>,
    now_unix_secs: u64,
) -> Result<String, &'static str> {
    let seq = NEXT_HANDOFF_SEQ.fetch_add(1, Ordering::Relaxed);
    let nonce = format!("{now_unix_secs}-{seq}");

    let payload = match kind {
        MacHandoffKind::Files => {
            if items.is_empty() {
                return Err("empty_items");
            }
            if items.len() > MAX_HANDOFF_ITEMS {
                return Err("too_many_items");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "items": items,
            })
        }
        MacHandoffKind::Text => {
            let body = text.unwrap_or_default();
            if body.is_empty() {
                return Err("empty_text");
            }
            if u64::try_from(body.len()).unwrap_or(u64::MAX) > totaldrop_core::MAX_TEXT {
                return Err("text_too_long");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "text": body,
            })
        }
        MacHandoffKind::Url => {
            let raw_url = url.map(str::trim).unwrap_or_default();
            if raw_url.is_empty() {
                return Err("empty_url");
            }
            json!({
                "version": HANDOFF_SCHEMA_VERSION,
                "created_unix_secs": now_unix_secs,
                "nonce": nonce,
                "kind": kind.as_str(),
                "url": raw_url,
            })
        }
    };

    let serialized = serde_json::to_string(&payload).map_err(|_| "serialize_failed")?;
    if serialized.len() > MAX_HANDOFF_BYTES {
        return Err("payload_too_large");
    }
    Ok(serialized)
}

/// Parses, bounds-checks, TTL-checks, and routes a handoff JSON envelope
/// strictly in Rust.
#[must_use]
pub fn ingest_handoff_envelope(
    raw_json: &str,
    activity: WindowActivity,
    now_unix_secs: u64,
    verify_on_disk: bool,
    bundle: &MacLocalizationBundle,
) -> MacHandoffOutcome {
    if raw_json.is_empty() {
        return MacHandoffOutcome::Rejected {
            reason: "empty_payload",
            message: None,
        };
    }
    if raw_json.len() > MAX_HANDOFF_BYTES {
        return MacHandoffOutcome::Rejected {
            reason: "payload_too_large",
            message: Some(bundle.text("sendAddFailed")),
        };
    }

    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(raw_json) else {
        return MacHandoffOutcome::Rejected {
            reason: "invalid_json",
            message: Some(bundle.text("sendAddFailed")),
        };
    };

    let Some(version) = map.get("version").and_then(Value::as_u64) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_version",
            message: None,
        };
    };
    if version != HANDOFF_SCHEMA_VERSION {
        return MacHandoffOutcome::Rejected {
            reason: "unsupported_version",
            message: None,
        };
    }

    let Some(created_unix_secs) = map.get("created_unix_secs").and_then(Value::as_u64) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_timestamp",
            message: None,
        };
    };
    if now_unix_secs.saturating_sub(created_unix_secs) > HANDOFF_TTL_SECS
        || created_unix_secs > now_unix_secs.saturating_add(MAX_FUTURE_SKEW_SECS)
    {
        return MacHandoffOutcome::Expired;
    }

    let Some(kind_str) = map.get("kind").and_then(Value::as_str) else {
        return MacHandoffOutcome::Rejected {
            reason: "missing_kind",
            message: None,
        };
    };
    let Some(kind) = MacHandoffKind::parse(kind_str) else {
        return MacHandoffOutcome::Rejected {
            reason: "unknown_kind",
            message: None,
        };
    };

    match kind {
        MacHandoffKind::Files => {
            let Some(arr) = map.get("items").and_then(Value::as_array) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            };
            if arr.len() > MAX_HANDOFF_ITEMS {
                return MacHandoffOutcome::Rejected {
                    reason: "too_many_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            }
            let raw_urls: Vec<String> = arr
                .iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect();
            if raw_urls.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "empty_items",
                    message: Some(bundle.text("sendAddFailed")),
                };
            }
            let batch = validate_finder_file_urls(&raw_urls, activity, verify_on_disk, bundle);
            if batch.busy {
                return MacHandoffOutcome::Busy {
                    message: batch.notice.unwrap_or_else(|| bundle.text("shareBusy")),
                };
            }
            if batch.accepted.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "no_valid_files",
                    message: batch.notice.or_else(|| Some(bundle.text("sendAddFailed"))),
                };
            }
            MacHandoffOutcome::OpenSendFiles { batch }
        }
        MacHandoffKind::Text => {
            if !activity.can_accept_share() {
                return MacHandoffOutcome::Busy {
                    message: bundle.text("shareBusy"),
                };
            }
            let Some(text) = map.get("text").and_then(Value::as_str) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_text",
                    message: Some(bundle.text("sendAddFailed")),
                };
            };
            if text.is_empty() {
                return MacHandoffOutcome::Rejected {
                    reason: "empty_text",
                    message: None,
                };
            }
            let check = inspect_send_text(text, bundle);
            if check.too_long {
                return MacHandoffOutcome::Rejected {
                    reason: "text_too_long",
                    message: check.too_long_message,
                };
            }
            MacHandoffOutcome::OpenSendText {
                text: text.to_owned(),
                check,
            }
        }
        MacHandoffKind::Url => {
            let Some(raw_url) = map.get("url").and_then(Value::as_str) else {
                return MacHandoffOutcome::Rejected {
                    reason: "invalid_url",
                    message: Some(bundle.text("errorInvalidCode")),
                };
            };
            match handle_macos_open_url(raw_url, activity, bundle) {
                MacLinkOutcome::OpenReceive {
                    display_code,
                    canonical_code,
                    universal_link,
                } => MacHandoffOutcome::OpenReceive {
                    display_code,
                    canonical_code,
                    universal_link,
                },
                MacLinkOutcome::Busy { message } => MacHandoffOutcome::Busy { message },
                MacLinkOutcome::Rejected => MacHandoffOutcome::Rejected {
                    reason: "invalid_url",
                    message: Some(bundle.text("errorInvalidCode")),
                },
            }
        }
    }
}

/// Transfer event category evaluated by [`plan_macos_notification`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacNotificationEventKind {
    /// An incoming offer is awaiting user approval.
    OfferReady,
    /// A transfer finished and passed integrity verification.
    Done,
    /// A transfer failed or was declined/cancelled.
    Failed,
    /// Progress or intermediate state (never produces notifications).
    Other,
}

impl MacNotificationEventKind {
    /// Parses a notification event kind from FFI string input.
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "offer_ready" => Self::OfferReady,
            "done" => Self::Done,
            "failed" => Self::Failed,
            _ => Self::Other,
        }
    }
}

/// Privacy-hardened macOS `UNUserNotificationCenter` delivery plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacNotificationPlan {
    /// Whether macOS should post a background notification.
    pub should_deliver: bool,
    /// Stable notification identifier for coalescing (`offer`, `done`, `failed`).
    pub identifier: &'static str,
    /// Bidi-safe localized notification title.
    pub title: String,
    /// Bidi-safe localized notification body (zero plaintext or raw technical leakage).
    pub body: String,
}

fn cap_notification_body(raw: &str, bundle: &MacLocalizationBundle) -> String {
    let clean = bundle.sanitize_filename(raw.trim());
    match clean.char_indices().nth(MAX_NOTIFICATION_BODY_CHARS) {
        Some((idx, _)) => format!("{}…", clean.get(..idx).unwrap_or_default()),
        None => clean,
    }
}

/// Computes a privacy-safe background notification plan for macOS:
/// - Suppresses all notifications while the app is foreground (`app_is_active`).
/// - Never notifies on progress ticks or waiting states (`Other`).
/// - Never leaks received plaintext contents or English technical errors.
/// - Reveals/neutralizes hidden Bidi and control characters via Rust.
#[must_use]
pub fn plan_macos_notification(
    event_kind: MacNotificationEventKind,
    is_sender: bool,
    is_text: bool,
    headline: Option<&str>,
    summary: Option<&str>,
    app_is_active: bool,
    bundle: &MacLocalizationBundle,
) -> MacNotificationPlan {
    if app_is_active || matches!(event_kind, MacNotificationEventKind::Other) {
        return MacNotificationPlan {
            should_deliver: false,
            identifier: "",
            title: String::new(),
            body: String::new(),
        };
    }

    match event_kind {
        MacNotificationEventKind::OfferReady => {
            let title = if is_text {
                bundle.text("receiveOfferText")
            } else {
                bundle.text("receiveOffer")
            };
            let body = if is_text {
                bundle.text("receiveOfferTextNote")
            } else {
                let raw_summary = summary.or(headline).unwrap_or_default();
                cap_notification_body(raw_summary, bundle)
            };
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.offer",
                title: bundle.sanitize_filename(&title),
                body,
            }
        }
        MacNotificationEventKind::Done => {
            let title = if is_sender {
                bundle.text("sendDone")
            } else if is_text {
                bundle.text("receiveTextDone")
            } else {
                bundle.text("receiveDone")
            };
            let safe_title = bundle.sanitize_filename(&title);
            let body = if is_text {
                let raw_body = if is_sender {
                    bundle.text("sendTextDone")
                } else {
                    bundle.text("receiveTextDone")
                };
                bundle.sanitize_filename(&raw_body)
            } else {
                let raw_summary = summary.unwrap_or_default();
                let clean = cap_notification_body(raw_summary, bundle);
                if clean.is_empty() {
                    safe_title.clone()
                } else {
                    clean
                }
            };
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.done",
                title: safe_title,
                body,
            }
        }
        MacNotificationEventKind::Failed => {
            let raw_headline = headline
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| bundle.text("errorOther"));
            MacNotificationPlan {
                should_deliver: true,
                identifier: "totaldrop.mac.failed",
                title: "TotalDrop".to_owned(),
                body: cap_notification_body(&raw_headline, bundle),
            }
        }
        MacNotificationEventKind::Other => MacNotificationPlan {
            should_deliver: false,
            identifier: "",
            title: String::new(),
            body: String::new(),
        },
    }
}

/// Keep-awake (`IOPMAssertion`, `#340`) and graceful quit confirmation policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MacLifecyclePolicy {
    /// Whether `IOPMAssertion` idle-sleep prevention must be held.
    pub hold_wake_lock: bool,
    /// Localized sleep-assertion reason string (`keepAwakeReason`).
    pub wake_lock_reason: String,
    /// Whether `Cmd+Q` or closing the last window requires user confirmation.
    pub confirm_on_quit: bool,
    /// Localized quit confirmation dialog title (`cancelTransferTitle`).
    pub quit_title: Option<String>,
    /// Localized quit confirmation dialog body (`cancelTransferBody`).
    pub quit_body: Option<String>,
    /// Localized cancel-quit button label (`keepGoing`).
    pub keep_going_label: Option<String>,
    /// Localized confirm-stop button label (`stop`).
    pub stop_label: Option<String>,
}

/// Evaluates wake-lock and quit confirmation rules for a macOS transfer phase name.
#[must_use]
pub fn evaluate_lifecycle_policy(
    phase_name: &str,
    bundle: &MacLocalizationBundle,
) -> MacLifecyclePolicy {
    let active = matches!(
        phase_name.trim(),
        "preparing"
            | "waiting_for_receiver"
            | "waiting_for_accept"
            | "connecting"
            | "offer_pending"
            | "transferring"
    );
    let wake_lock_reason = bundle.text("keepAwakeReason");
    if active {
        MacLifecyclePolicy {
            hold_wake_lock: true,
            wake_lock_reason,
            confirm_on_quit: true,
            quit_title: Some(bundle.text("cancelTransferTitle")),
            quit_body: Some(bundle.text("cancelTransferBody")),
            keep_going_label: Some(bundle.text("keepGoing")),
            stop_label: Some(bundle.text("stop")),
        }
    } else {
        MacLifecyclePolicy {
            hold_wake_lock: false,
            wake_lock_reason,
            confirm_on_quit: false,
            quit_title: None,
            quit_body: None,
            keep_going_label: None,
            stop_label: None,
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )]

    use super::*;

    fn en() -> MacLocalizationBundle {
        MacLocalizationBundle::from_macos_preferences(&["en-US".to_owned()], Some("en_US"))
    }

    #[test]
    fn handoff_round_trips_files_text_and_url_and_enforces_ttl_and_busy() {
        let bundle = en();
        let now: u64 = 1_760_000_500;

        // Files round-trip with APFS NFD normalization and collision filtering.
        let files_json = encode_handoff_envelope(
            MacHandoffKind::Files,
            &[
                "file:///Users/ada/A/Cafe%CC%81.pdf".to_owned(),
                "file:///Users/ada/B/caf%C3%A9.pdf".to_owned(),
            ],
            None,
            None,
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&files_json, WindowActivity::Idle, now + 5, false, &bundle) {
            MacHandoffOutcome::OpenSendFiles { batch } => {
                assert_eq!(batch.accepted.len(), 1);
                assert_eq!(batch.accepted[0].normalized_name, "Café.pdf");
                assert_eq!(batch.skipped.len(), 1);
            }
            other => panic!("expected OpenSendFiles, got {other:?}"),
        }

        // Expired after HANDOFF_TTL_SECS.
        assert_eq!(
            ingest_handoff_envelope(
                &files_json,
                WindowActivity::Idle,
                now + HANDOFF_TTL_SECS + 1,
                false,
                &bundle
            ),
            MacHandoffOutcome::Expired
        );

        // Busy window preserves active session non-destructively.
        match ingest_handoff_envelope(
            &files_json,
            WindowActivity::TransferRunning,
            now + 1,
            false,
            &bundle,
        ) {
            MacHandoffOutcome::Busy { message } => assert!(!message.is_empty()),
            other => panic!("expected Busy, got {other:?}"),
        }

        // Text handoff with Bidi mark surfaces sendTextHidden warning.
        let text_json = encode_handoff_envelope(
            MacHandoffKind::Text,
            &[],
            Some("note\u{202E}rtl"),
            None,
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&text_json, WindowActivity::Idle, now, false, &bundle) {
            MacHandoffOutcome::OpenSendText { text, check } => {
                assert_eq!(text, "note\u{202E}rtl");
                assert!(check.has_hidden_controls);
            }
            other => panic!("expected OpenSendText, got {other:?}"),
        }

        // URL handoff routes to Receive.
        let url_json = encode_handoff_envelope(
            MacHandoffKind::Url,
            &[],
            None,
            Some("https://totaldrop.app/r#7-harbor-rocket"),
            now,
        )
        .unwrap();
        match ingest_handoff_envelope(&url_json, WindowActivity::Idle, now, false, &bundle) {
            MacHandoffOutcome::OpenReceive { display_code, .. } => {
                assert_eq!(display_code, "7-harbor-rocket");
            }
            other => panic!("expected OpenReceive, got {other:?}"),
        }
    }

    #[test]
    fn handoff_rejects_oversized_payload_and_bad_version() {
        let bundle = en();
        let huge = "a".repeat(MAX_HANDOFF_BYTES + 1);
        match ingest_handoff_envelope(&huge, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => assert_eq!(reason, "payload_too_large"),
            other => panic!("expected payload_too_large, got {other:?}"),
        }

        let bad_ver = r#"{"version":99,"created_unix_secs":1000,"kind":"url","url":"totaldrop://r/7-harbor-rocket"}"#;
        match ingest_handoff_envelope(bad_ver, WindowActivity::Idle, 1000, false, &bundle) {
            MacHandoffOutcome::Rejected { reason, .. } => {
                assert_eq!(reason, "unsupported_version");
            }
            other => panic!("expected unsupported_version, got {other:?}"),
        }
    }

    #[test]
    fn notification_planner_suppresses_foreground_progress_and_plaintext_leakage() {
        let bundle = en();

        // Foreground app never posts notifications.
        let fg = plan_macos_notification(
            MacNotificationEventKind::Done,
            false,
            false,
            None,
            Some("Saved to TotalDrop"),
            true,
            &bundle,
        );
        assert!(!fg.should_deliver);

        // Progress / Other never posts notifications even in background.
        let prog = plan_macos_notification(
            MacNotificationEventKind::Other,
            true,
            false,
            None,
            Some("50%"),
            false,
            &bundle,
        );
        assert!(!prog.should_deliver);

        // Background received text NEVER leaks secret body text.
        let secret_text_done = plan_macos_notification(
            MacNotificationEventKind::Done,
            false,
            true,
            None,
            Some("SUPER_SECRET_PASSWORD_12345"),
            false,
            &bundle,
        );
        assert!(secret_text_done.should_deliver);
        assert!(!secret_text_done.body.contains("SUPER_SECRET_PASSWORD"));

        // Background offer sanitizes Bidi spoofing in summary.
        let offer = plan_macos_notification(
            MacNotificationEventKind::OfferReady,
            false,
            false,
            None,
            Some("invoice\u{202E}fdp.app · 2 MB"),
            false,
            &bundle,
        );
        assert!(offer.should_deliver);
        assert!(offer.body.contains("<U+202E>"));
    }

    #[test]
    fn lifecycle_policy_matches_six_awake_and_three_idle_phases() {
        let bundle = en();
        for active_phase in [
            "preparing",
            "waiting_for_receiver",
            "waiting_for_accept",
            "connecting",
            "offer_pending",
            "transferring",
        ] {
            let p = evaluate_lifecycle_policy(active_phase, &bundle);
            assert!(p.hold_wake_lock, "{active_phase} must hold wake lock");
            assert!(p.confirm_on_quit, "{active_phase} must confirm on quit");
            assert!(p.quit_title.is_some());
            assert!(p.keep_going_label.is_some());
            assert!(p.stop_label.is_some());
        }
        for idle_phase in ["idle", "completed", "failed"] {
            let p = evaluate_lifecycle_policy(idle_phase, &bundle);
            assert!(!p.hold_wake_lock, "{idle_phase} must not hold wake lock");
            assert!(!p.confirm_on_quit, "{idle_phase} must not confirm on quit");
            assert!(p.quit_title.is_none());
        }
    }
}
