// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: GPL-3.0-or-later
//
//! Safe Rust bridge for TotalDrop on iOS, iPadOS, and Apple tvOS (ADR 0009).
//!
//! Wraps [`totaldrop_core`], [`totaldrop_proto`], and [`totaldrop_l10n`] with
//! `#![forbid(unsafe_code)]` for Swift 6 strict-concurrency targets:
//! - Universal Links (`https://totaldrop.app/r#<code>`) and `totaldrop://r/<code>`
//!   parsing with active-transfer collision protection;
//! - iOS/iPadOS Share Extension security-scoped URL manifest construction and
//!   App Group (`group.app.totaldrop.ios`) JSON handoff;
//! - `BGContinuedProcessingTask` background transfer checkpoint metadata and
//!   expiration cancellation via [`totaldrop_core::Stop`];
//! - Apple tvOS 10-foot living-room pairing session state and Siri Remote
//!   directional Focus Engine transitions;
//! - 35-language localization with Dynamic Type layout metadata up to
//!   `accessibility5` and VoiceOver phonetic code cues.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};
use totaldrop_core::{
    Error as CoreError, IncomingOffer, MAX_TEXT, PathOptions, PreparedSend, ReceiveOptions,
    SendOptions, Stop,
};
use totaldrop_l10n::{Arg, Domain, Strings};
use totaldrop_proto::{
    SafePath, TransferCode, ascii_digits, chunk_count, english_word, limits,
    strip_invisible_format, validate_path,
};

pub mod handoff;

pub use handoff::{
    BackgroundTaskGuard, HandoffError, MAX_HANDOFF_JSON_BYTES, SystemExpirationReport,
    parse_background_checkpoint_json, parse_ios_share_manifest_json,
};

/// App Group identifier shared between `TotalDropIOS` and `ShareExtension`.
pub const IOS_APP_GROUP_ID: &str = "group.app.totaldrop.ios";

/// Background task identifier registered in `BGTaskSchedulerPermittedIdentifiers`.
pub const BG_TRANSFER_TASK_ID: &str = "app.totaldrop.ios.transfer";

/// Universal Link base prefix served with `apple-app-site-association`.
pub const UNIVERSAL_LINK_PREFIX: &str = "https://totaldrop.app/r#";

/// Maximum characters rendered inline for received text on iOS and tvOS (#326).
pub const MAX_INLINE_TEXT_CHARS: usize = 16 * 1024;

/// Foreground or background transfer state of the iOS, iPadOS, or tvOS app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MobileActivityState {
    /// Ready to start a send or open an incoming link.
    Idle,
    /// Actively sending or waiting in the foreground or via `BGContinuedProcessingTask`.
    ActiveSend,
    /// Actively receiving or connecting.
    ActiveReceive,
    /// Waiting for user confirmation on an incoming offer or displaying received text.
    AwaitingUserDecision,
}

impl MobileActivityState {
    /// Whether the app can accept a new Universal Link or Share Extension handoff.
    #[must_use]
    pub const fn is_idle(self) -> bool {
        matches!(self, Self::Idle)
    }
}

/// Action returned to SwiftUI when an iOS/tvOS Universal Link or QR code is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UniversalLinkRoute {
    /// Navigate to Receive and connect using the extracted code.
    ConnectReceive {
        /// Normalized English transfer code (`7-harbor-rocket`).
        display_code: String,
        /// Canonical numeric code for CPace (`7-840-1499`).
        canonical_code: String,
        /// Reshareable Universal Link (`https://totaldrop.app/r#7-harbor-rocket`).
        universal_link: String,
        /// Hyphen-separated spoken words for VoiceOver (`"7, harbor, rocket"`).
        voiceover_spoken_code: String,
    },
    /// Another transfer or offer currently occupies the screen.
    Busy {
        /// Localized `linkBusy` warning.
        message: String,
    },
    /// Not a valid TotalDrop Universal Link or code.
    Invalid,
}

/// Parses an iOS/iPadOS/tvOS Universal Link (`https://totaldrop.app/r#<code>`),
/// custom scheme URL (`totaldrop://r/<code>`), or scanned QR code via
/// [`TransferCode::from_link`].
#[must_use]
pub fn parse_universal_link(
    raw_link: &str,
    state: MobileActivityState,
    l10n: &AppleMobileL10n,
) -> UniversalLinkRoute {
    let Some(code) = TransferCode::from_link(raw_link) else {
        return UniversalLinkRoute::Invalid;
    };
    if !state.is_idle() {
        return UniversalLinkRoute::Busy {
            message: l10n.text("linkBusy"),
        };
    }
    let display_code = code.to_english();
    let canonical_code = code.canonical();
    let universal_link = format!("{UNIVERSAL_LINK_PREFIX}{display_code}");
    let voiceover_spoken_code = format_voiceover_code(&display_code);
    UniversalLinkRoute::ConnectReceive {
        display_code,
        canonical_code,
        universal_link,
        voiceover_spoken_code,
    }
}

/// Formats a hyphenated code or word sequence for clear VoiceOver speech synthesis.
#[must_use]
pub fn format_voiceover_code(display_code: &str) -> String {
    display_code
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(", ")
}

/// Candidate item staged by the iOS Share Extension after `startAccessingSecurityScopedResource()`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityScopedCandidate {
    /// Path inside the shared App Group staging folder (`group.app.totaldrop.ios/SharedInbox/…`).
    pub staged_path: PathBuf,
    /// Original file name reported by `NSItemProvider` or the security-scoped URL.
    pub original_name: String,
    /// Byte length of the staged file.
    pub byte_size: u64,
    /// Whether `startAccessingSecurityScopedResource()` succeeded and the file was readable.
    pub security_scope_granted: bool,
}

/// Why an item in an iOS Share Extension batch was excluded from the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShareExtensionSkipReason {
    /// Security-scoped resource access was denied by iOS sandboxing.
    SecurityScopeDenied,
    /// Staged path escaped the shared App Group directory.
    OutsideAppGroupContainer,
    /// File name violated `totaldrop_proto::validate_path` rules.
    UnsafeName,
    /// Case-insensitive duplicate of an earlier item in the same share sheet batch.
    DuplicateNameCollision,
    /// Exceeded `totaldrop_proto::limits::MAX_ENTRIES`.
    EntryLimitReached,
}

/// Validated item persisted inside an App Group [`IosShareManifest`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ManifestEntry {
    /// Staged path inside the App Group container.
    pub staged_path: PathBuf,
    /// NFC-normalized safe file name.
    pub safe_name: String,
    /// Case-folded collision key.
    pub collision_key: String,
    /// Size in bytes.
    pub byte_size: u64,
    /// Expected protocol chunk count from [`totaldrop_proto::chunk_count`].
    pub chunks: u64,
}

/// Validated manifest written by the iOS Share Extension into `group.app.totaldrop.ios`
/// for handoff to the main `TotalDropIOS` process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IosShareManifest {
    /// App Group identifier (`group.app.totaldrop.ios`).
    pub app_group: String,
    /// Validated entries ready to send.
    pub entries: Vec<ManifestEntry>,
    /// Total bytes across all accepted entries.
    pub total_bytes: u64,
    /// Rejected original names and their reasons.
    pub skipped: Vec<(String, ShareExtensionSkipReason)>,
    /// Localized warning (`shareSkipped` or `shareBusy`), if any.
    pub localized_notice: Option<String>,
    /// `true` when the main app reported an active transfer and refused new items.
    pub rejected_busy: bool,
}

impl IosShareManifest {
    /// Serializes this manifest to UTF-8 JSON for atomic write into the App Group container.
    ///
    /// # Errors
    ///
    /// Returns [`HandoffError::PayloadTooLarge`] if the serialized JSON (including
    /// entries, skipped metadata, and notice) exceeds [`MAX_HANDOFF_JSON_BYTES`].
    pub fn to_app_group_json(&self) -> Result<String, HandoffError> {
        let items: Vec<Value> = self
            .entries
            .iter()
            .map(|e| {
                json!({
                    "stagedPath": e.staged_path.to_string_lossy(),
                    "safeName": e.safe_name,
                    "collisionKey": e.collision_key,
                    "byteSize": e.byte_size,
                    "chunks": e.chunks,
                })
            })
            .collect();
        let skipped_items: Vec<Value> = self
            .skipped
            .iter()
            .map(|(original_name, reason)| {
                json!({
                    "originalName": original_name,
                    "reason": handoff::skip_reason_slug(reason),
                })
            })
            .collect();
        let serialized = json!({
            "appGroup": self.app_group,
            "totalBytes": self.total_bytes,
            "skippedCount": self.skipped.len(),
            "skipped": skipped_items,
            "notice": self.localized_notice,
            "rejectedBusy": self.rejected_busy,
            "entries": items,
        })
        .to_string();
        if serialized.len() > MAX_HANDOFF_JSON_BYTES {
            return Err(HandoffError::PayloadTooLarge {
                byte_len: serialized.len(),
            });
        }
        Ok(serialized)
    }
}

fn push_skipped(
    skipped: &mut Vec<(String, ShareExtensionSkipReason)>,
    original_name: &str,
    reason: ShareExtensionSkipReason,
) {
    skipped.push((totaldrop_l10n::reveal_controls(original_name), reason));
}

/// Builds a validated [`IosShareManifest`] from security-scoped URLs staged into `app_group_root`.
#[must_use]
pub fn build_ios_share_manifest(
    app_group_root: &Path,
    candidates: &[SecurityScopedCandidate],
    state: MobileActivityState,
    l10n: &AppleMobileL10n,
) -> IosShareManifest {
    if !state.is_idle() {
        return IosShareManifest {
            app_group: IOS_APP_GROUP_ID.to_owned(),
            entries: Vec::new(),
            total_bytes: 0,
            skipped: Vec::new(),
            localized_notice: Some(l10n.text("shareBusy")),
            rejected_busy: true,
        };
    }

    let root_valid = handoff::validate_app_group_root(app_group_root).is_ok();
    let mut entries = Vec::new();
    let mut skipped = Vec::new();
    let mut seen_keys = BTreeSet::new();
    let mut total_bytes: u64 = 0;

    for item in candidates {
        if entries.len() >= limits::MAX_ENTRIES {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::EntryLimitReached,
            );
            continue;
        }
        if !item.security_scope_granted {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::SecurityScopeDenied,
            );
            continue;
        }
        if !root_valid {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::OutsideAppGroupContainer,
            );
            continue;
        }
        let Some(raw_staged) = item.staged_path.to_str() else {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::UnsafeName,
            );
            continue;
        };
        let staged_path = match handoff::validate_confined_staged_path(raw_staged, app_group_root) {
            Ok(valid) => valid,
            Err(HandoffError::UnsafeStagedPath { .. }) => {
                push_skipped(
                    &mut skipped,
                    &item.original_name,
                    ShareExtensionSkipReason::UnsafeName,
                );
                continue;
            }
            Err(_) => {
                push_skipped(
                    &mut skipped,
                    &item.original_name,
                    ShareExtensionSkipReason::OutsideAppGroupContainer,
                );
                continue;
            }
        };
        let Some(safe): Option<SafePath> = validate_path(&[item.original_name.as_str()]).ok()
        else {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::UnsafeName,
            );
            continue;
        };
        let Some(chunks) = chunk_count(item.byte_size) else {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::UnsafeName,
            );
            continue;
        };
        let Some(next_total) = total_bytes.checked_add(item.byte_size) else {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::EntryLimitReached,
            );
            continue;
        };
        let safe_name = safe.segments().first().cloned().unwrap_or_default();
        let collision_key = safe.collision_key();
        if !seen_keys.insert(collision_key.clone()) {
            push_skipped(
                &mut skipped,
                &item.original_name,
                ShareExtensionSkipReason::DuplicateNameCollision,
            );
            continue;
        }

        total_bytes = next_total;
        entries.push(ManifestEntry {
            staged_path,
            safe_name,
            collision_key,
            byte_size: item.byte_size,
            chunks,
        });
    }

    let localized_notice = if skipped.is_empty() {
        None
    } else {
        let count = u64::try_from(skipped.len()).unwrap_or(u64::MAX);
        Some(
            l10n.strings
                .get("shareSkipped", &[("count", Arg::Count(count))]),
        )
    };

    IosShareManifest {
        app_group: IOS_APP_GROUP_ID.to_owned(),
        entries,
        total_bytes,
        skipped,
        localized_notice,
        rejected_busy: false,
    }
}

/// Direction of an in-flight background transfer managed by `BGContinuedProcessingTask`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackgroundDirection {
    /// Sending files in the background.
    Sending,
    /// Receiving files in the background.
    Receiving,
}

/// Checkpoint metadata for an iOS/iPadOS `BGContinuedProcessingTask` or Live Activity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackgroundTransferCheckpoint {
    /// Registered `BGTaskScheduler` identifier (`app.totaldrop.ios.transfer`).
    pub task_identifier: String,
    /// Direction of transfer.
    pub direction: BackgroundDirection,
    /// Bytes verified or sent so far.
    pub done_bytes: u64,
    /// Total expected bytes across the offer.
    pub total_bytes: u64,
    /// Clamped integer percentage `0..=100` computed from `done_bytes` and `total_bytes`.
    pub percent: u8,
    /// Localized Live Activity / background notification title (`transferNoticeSending` or `transferNoticeReceiving`).
    pub notification_title: String,
    /// Localized Live Activity subtitle (`transferNoticeBody`).
    pub notification_subtitle: String,
    /// Region-formatted progress summary (`"4.2 MB / 10 MB"`).
    pub progress_summary: String,
    /// Whether iOS invoked the background task expiration handler.
    pub expired_by_system: bool,
}

pub(crate) fn normalize_progress_bytes(done_bytes: u64, total_bytes: u64) -> u64 {
    if total_bytes > 0 {
        done_bytes.min(total_bytes)
    } else {
        done_bytes
    }
}

pub(crate) fn compute_percent(done_bytes: u64, total_bytes: u64) -> u8 {
    let clamped_done = normalize_progress_bytes(done_bytes, total_bytes);
    let percent_u64 = if total_bytes == 0 {
        if clamped_done == 0 { 0 } else { 100 }
    } else {
        u128::from(clamped_done)
            .saturating_mul(100)
            .checked_div(u128::from(total_bytes))
            .and_then(|v| u64::try_from(v).ok())
            .unwrap_or(100)
            .min(100)
    };
    u8::try_from(percent_u64).unwrap_or(100)
}

impl BackgroundTransferCheckpoint {
    /// Builds a new checkpoint with localized notification text and regional byte formatting.
    #[must_use]
    pub fn capture(
        direction: BackgroundDirection,
        done_bytes: u64,
        total_bytes: u64,
        expired_by_system: bool,
        l10n: &AppleMobileL10n,
    ) -> Self {
        let clamped_done = normalize_progress_bytes(done_bytes, total_bytes);
        let percent = compute_percent(clamped_done, total_bytes);
        let title_key = match direction {
            BackgroundDirection::Sending => "transferNoticeSending",
            BackgroundDirection::Receiving => "transferNoticeReceiving",
        };
        let done_text = l10n.format_bytes(clamped_done);
        let total_text = l10n.format_bytes(total_bytes);

        Self {
            task_identifier: BG_TRANSFER_TASK_ID.to_owned(),
            direction,
            done_bytes: clamped_done,
            total_bytes,
            percent,
            notification_title: l10n.text(title_key),
            notification_subtitle: l10n.text("transferNoticeBody"),
            progress_summary: format!("{done_text} / {total_text}"),
            expired_by_system,
        }
    }

    /// Serializes checkpoint metadata to JSON for App Group inspection on relaunch.
    #[must_use]
    pub fn to_json(&self) -> String {
        let dir = match self.direction {
            BackgroundDirection::Sending => "sending",
            BackgroundDirection::Receiving => "receiving",
        };
        json!({
            "taskIdentifier": self.task_identifier,
            "direction": dir,
            "doneBytes": self.done_bytes,
            "totalBytes": self.total_bytes,
            "percent": self.percent,
            "notificationTitle": self.notification_title,
            "notificationSubtitle": self.notification_subtitle,
            "progressSummary": self.progress_summary,
            "expiredBySystem": self.expired_by_system,
        })
        .to_string()
    }
}

/// Directional D-pad / swipe input from the Apple TV Siri Remote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiriRemoteDirection {
    /// Up on the Siri Remote clickpad.
    Up,
    /// Down on the Siri Remote clickpad.
    Down,
    /// Left on the Siri Remote clickpad (flipped automatically when `is_rtl` is `true`).
    Left,
    /// Right on the Siri Remote clickpad (flipped automatically when `is_rtl` is `true`).
    Right,
}

/// Focusable cards in the Apple tvOS 10-foot pairing & verification interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TvFocusCard {
    /// Large monospace transfer code card (`7-harbor-rocket`).
    CodeBanner,
    /// High-contrast QR code card scannable from a couch distance (3 meters).
    QrCodeCard,
    /// Four verification words card (`verificationTitle`).
    VerificationCard,
    /// Primary confirmation button (`Accept` or `New Code`).
    PrimaryAction,
    /// Secondary cancel/decline button (`Decline` or `Stop`).
    CancelAction,
}

/// 10-foot living-room pairing session model for Apple tvOS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TvPairingSession {
    /// Active transfer code (`7-harbor-rocket`).
    pub display_code: String,
    /// Canonical numeric code for CPace (`7-840-1499`).
    pub canonical_code: String,
    /// Universal Link encoded into the 10-foot TV QR card.
    pub qr_payload: String,
    /// Four verification words once Noise + ML-KEM-768 connects.
    pub verification_words: Vec<String>,
    /// Currently focused card under the tvOS SwiftUI Focus Engine.
    pub focused_card: TvFocusCard,
    /// Whether the active language uses right-to-left horizontal card order.
    pub is_rtl: bool,
    /// Ephemeral tvOS `NSCachesDirectory/TotalDrop` staging folder.
    pub caches_staging_dir: PathBuf,
}

impl TvPairingSession {
    /// Creates a new tvOS 10-foot pairing session around `code` and `caches_root`.
    #[must_use]
    pub fn new(code: &TransferCode, caches_root: &Path, is_rtl: bool) -> Self {
        let display_code = code.to_english();
        let canonical_code = code.canonical();
        let qr_payload = format!("{UNIVERSAL_LINK_PREFIX}{display_code}");
        Self {
            display_code,
            canonical_code,
            qr_payload,
            verification_words: Vec::new(),
            focused_card: TvFocusCard::QrCodeCard,
            is_rtl,
            caches_staging_dir: caches_root.join("TotalDrop"),
        }
    }

    /// Attaches the 4 verification words once the encrypted session connects
    /// and shifts initial focus to the verification card for user review.
    pub fn set_connected_words(&mut self, words: Vec<String>) {
        self.verification_words = words;
        self.focused_card = TvFocusCard::VerificationCard;
    }

    /// Computes the next focused tvOS card when the user presses `direction`
    /// on the Siri Remote, respecting RTL horizontal mirroring.
    pub fn move_focus(&mut self, direction: SiriRemoteDirection) -> TvFocusCard {
        let effective = if self.is_rtl {
            match direction {
                SiriRemoteDirection::Left => SiriRemoteDirection::Right,
                SiriRemoteDirection::Right => SiriRemoteDirection::Left,
                other => other,
            }
        } else {
            direction
        };

        self.focused_card = match (self.focused_card, effective) {
            (TvFocusCard::CodeBanner, SiriRemoteDirection::Right) => TvFocusCard::QrCodeCard,
            (TvFocusCard::QrCodeCard, SiriRemoteDirection::Left) => TvFocusCard::CodeBanner,
            (TvFocusCard::CodeBanner | TvFocusCard::QrCodeCard, SiriRemoteDirection::Down) => {
                if self.verification_words.is_empty() {
                    TvFocusCard::CancelAction
                } else {
                    TvFocusCard::VerificationCard
                }
            }
            (TvFocusCard::VerificationCard, SiriRemoteDirection::Up) => TvFocusCard::QrCodeCard,
            (TvFocusCard::VerificationCard, SiriRemoteDirection::Down) => {
                TvFocusCard::PrimaryAction
            }
            (TvFocusCard::PrimaryAction, SiriRemoteDirection::Right) => TvFocusCard::CancelAction,
            (TvFocusCard::CancelAction, SiriRemoteDirection::Left) => {
                if self.verification_words.is_empty() {
                    TvFocusCard::CodeBanner
                } else {
                    TvFocusCard::PrimaryAction
                }
            }
            (TvFocusCard::PrimaryAction | TvFocusCard::CancelAction, SiriRemoteDirection::Up) => {
                if self.verification_words.is_empty() {
                    TvFocusCard::QrCodeCard
                } else {
                    TvFocusCard::VerificationCard
                }
            }
            (current, _) => current,
        };
        self.focused_card
    }
}

/// UIKit / SwiftUI `DynamicTypeSize` categories from `xSmall` through `accessibility5`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DynamicTypeScale {
    /// `xSmall` through `xxxLarge` standard text sizes.
    Standard,
    /// `accessibility1` (`AX1`).
    Accessibility1,
    /// `accessibility2` (`AX2`).
    Accessibility2,
    /// `accessibility3` (`AX3`).
    Accessibility3,
    /// `accessibility4` (`AX4`).
    Accessibility4,
    /// `accessibility5` (`AX5`, largest iOS accessibility text scale).
    Accessibility5,
}

impl DynamicTypeScale {
    /// Parses a SwiftUI `DynamicTypeSize` identifier string into [`DynamicTypeScale`].
    #[must_use]
    pub fn from_apple_name(name: &str) -> Self {
        match name.trim() {
            "accessibility1" | "AX1" => Self::Accessibility1,
            "accessibility2" | "AX2" => Self::Accessibility2,
            "accessibility3" | "AX3" => Self::Accessibility3,
            "accessibility4" | "AX4" => Self::Accessibility4,
            "accessibility5" | "AX5" => Self::Accessibility5,
            _ => Self::Standard,
        }
    }

    /// Whether side-by-side controls (`HStack`) must switch to vertical stacking (`VStack`)
    /// so text never truncates at `accessibility1`..=`accessibility5`.
    #[must_use]
    pub const fn prefers_vertical_stack(self) -> bool {
        !matches!(self, Self::Standard)
    }

    /// Minimum touch target height in points (`44pt` standard HIG, `60pt+` at AX scales).
    #[must_use]
    pub const fn min_tap_height_pt(self) -> u16 {
        match self {
            Self::Standard => 44,
            Self::Accessibility1 | Self::Accessibility2 => 56,
            Self::Accessibility3 | Self::Accessibility4 | Self::Accessibility5 => 68,
        }
    }
}

/// A localized UI string paired with Dynamic Type and VoiceOver layout metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicTypeSafeString {
    /// Resolved localized text from `totaldrop-l10n`.
    pub text: String,
    /// Whether the view should stack controls vertically at `scale`.
    pub stack_vertically: bool,
    /// Whether `lineLimit(nil)` (unlimited wrapping) is required so nothing clips.
    pub unlimited_lines: bool,
    /// Minimum accessible tap height in points.
    pub min_tap_height_pt: u16,
    /// Whether the language requires right-to-left layout direction.
    pub is_rtl: bool,
}

/// 35-language localization and Dynamic Type bridge for iOS, iPadOS, and tvOS.
#[derive(Debug)]
pub struct AppleMobileL10n {
    strings: Strings,
}

impl AppleMobileL10n {
    /// Negotiates the best supported language from Apple `Locale.preferredLanguages`
    /// and an optional regional number locale (`Locale.current.identifier`).
    #[must_use]
    pub fn from_apple_preferences(
        preferred_languages: &[String],
        numeric_locale: Option<&str>,
    ) -> Self {
        let prefs: Vec<_> = preferred_languages
            .iter()
            .filter_map(|t| totaldrop_l10n::locale::parse(&clean_apple_locale_tag(t)))
            .collect();
        let numeric = numeric_locale
            .map(clean_apple_locale_tag)
            .and_then(|t| totaldrop_l10n::locale::parse(&t));
        Self {
            strings: Strings::new(Domain::App, &prefs, numeric.as_ref()),
        }
    }

    /// All supported ARB locale tags compiled into `totaldrop-l10n` (`Domain::App`).
    #[must_use]
    pub fn supported_locales() -> Vec<String> {
        totaldrop_l10n::available(Domain::App)
    }

    /// Active BCP-47 tag (for example `"en"`, `"tr"`, `"ar"`, `"zh-Hans"`, `"zh-Hant"`).
    #[must_use]
    pub fn tag(&self) -> &str {
        self.strings.tag()
    }

    /// Whether views should apply right-to-left layout direction.
    #[must_use]
    pub fn is_rtl(&self) -> bool {
        self.strings.is_rtl()
    }

    /// Whether `key` is a safety-critical string whose translation is an unreviewed draft.
    #[must_use]
    pub fn key_needs_english(&self, key: &str) -> bool {
        totaldrop_l10n::needs_english(self.strings.tag(), key)
    }

    /// Whether the negotiated locale contains any unreviewed draft strings.
    #[must_use]
    pub fn is_draft(&self) -> bool {
        self.strings.is_draft() || totaldrop_l10n::has_drafts(self.strings.tag())
    }

    /// Looks up a parameterless localized string.
    #[must_use]
    pub fn text(&self, key: &str) -> String {
        self.strings.get(key, &[])
    }

    /// Formats a parameterized ICU message, returning the formatted text and
    /// whether the critical-string English fallback applied (`l10n/status.json`).
    #[must_use]
    pub fn format_message(&self, key: &str, args: &[(&str, Arg<'_>)]) -> (String, bool) {
        let needs_en = self.key_needs_english(key);
        let text = self.strings.get(key, args);
        (text, needs_en)
    }

    /// Formats the localized application version label (`settingsVersion`).
    #[must_use]
    pub fn format_version(&self, version: &str) -> String {
        self.strings
            .get("settingsVersion", &[("version", Arg::Text(version))])
    }

    /// Resolves `key` together with Dynamic Type layout directives up to `accessibility5`.
    #[must_use]
    pub fn dynamic_text(&self, key: &str, scale: DynamicTypeScale) -> DynamicTypeSafeString {
        DynamicTypeSafeString {
            text: self.text(key),
            stack_vertically: scale.prefers_vertical_stack(),
            unlimited_lines: true,
            min_tap_height_pt: scale.min_tap_height_pt(),
            is_rtl: self.is_rtl(),
        }
    }

    /// Formats a byte count using regional decimal and unit conventions (`"1.5 MB"` / `"1,5 MB"`).
    #[must_use]
    pub fn format_bytes(&self, bytes: u64) -> String {
        self.strings.bytes(bytes)
    }

    /// Sanitizes peer-supplied file names by revealing hidden bidi/control characters (`<U+202E>`).
    #[must_use]
    pub fn sanitize_name(&self, raw_name: &str) -> String {
        totaldrop_l10n::reveal_controls(raw_name)
    }

    /// Sanitizes peer-supplied text and caps inline length to [`MAX_INLINE_TEXT_CHARS`].
    #[must_use]
    pub fn sanitize_received_text(&self, raw: &str) -> (String, bool, bool) {
        let revealed = totaldrop_l10n::reveal_text(raw);
        let had_hidden = revealed != raw.replace("\r\n", "\n");
        match revealed.char_indices().nth(MAX_INLINE_TEXT_CHARS) {
            Some((idx, _)) => (
                revealed.get(..idx).unwrap_or_default().to_owned(),
                true,
                had_hidden,
            ),
            None => (revealed, false, had_hidden),
        }
    }
}

/// Inspection summary for outbound inline text before starting a send session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendTextInspection {
    /// UTF-8 byte length of the outbound text.
    pub byte_len: u64,
    /// Protocol limit in bytes ([`totaldrop_core::MAX_TEXT`], 1 MiB).
    pub max_bytes: u64,
    /// Whether the text is empty.
    pub is_empty: bool,
    /// Whether `byte_len` exceeds `max_bytes`.
    pub too_long: bool,
    /// Whether hidden control or Bidi formatting characters were detected.
    pub has_hidden_controls: bool,
    /// Whether `preview` was shortened to [`MAX_INLINE_TEXT_CHARS`].
    pub shortened: bool,
    /// Safe display preview with hidden controls revealed.
    pub preview: String,
    /// Regionally formatted size of `byte_len`.
    pub formatted_size: String,
    /// Regionally formatted maximum allowed text size.
    pub formatted_limit: String,
    /// Localized error notice when `too_long` is true (`sendTextTooLong`).
    pub too_long_message: Option<String>,
}

/// Inspects outbound text against [`totaldrop_core::MAX_TEXT`], revealing hidden
/// Bidi/control code points and computing localized byte limits.
#[must_use]
pub fn inspect_send_text(raw: &str, l10n: &AppleMobileL10n) -> SendTextInspection {
    let byte_len = u64::try_from(raw.len()).unwrap_or(u64::MAX);
    let max_bytes = MAX_TEXT;
    let is_empty = raw.is_empty();
    let too_long = byte_len > max_bytes;
    let (preview, shortened, has_hidden_controls) = l10n.sanitize_received_text(raw);
    let formatted_size = l10n.format_bytes(byte_len);
    let formatted_limit = l10n.format_bytes(max_bytes);
    let too_long_message = if too_long {
        Some(
            l10n.format_message("sendTextTooLong", &[("size", Arg::Text(&formatted_limit))])
                .0,
        )
    } else {
        None
    };
    SendTextInspection {
        byte_len,
        max_bytes,
        is_empty,
        too_long,
        has_hidden_controls,
        shortened,
        preview,
        formatted_size,
        formatted_limit,
        too_long_message,
    }
}

/// BIP-39 word autocomplete suggestions for the iOS Receive code field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeSuggestions {
    /// Leading normalized prefix before the word currently being typed (for example `"7-harbor-"`).
    pub completed_prefix: String,
    /// Lowercase ASCII prefix being completed (for example `"ro"`).
    pub word_prefix: String,
    /// Matching English BIP-39 words from [`totaldrop_proto::english_word`].
    pub suggestions: Vec<String>,
}

/// Maximum number of BIP-39 words in the TotalDrop wordlist (`0..2048`).
const BIP39_WORD_COUNT: u16 = 2048;

fn is_valid_completed_word(token: &str) -> bool {
    if token.is_empty() {
        return false;
    }
    if token.bytes().all(|b| b.is_ascii_digit()) {
        return token.parse::<u16>().is_ok_and(|i| i < BIP39_WORD_COUNT);
    }
    if !token.is_ascii() {
        return false;
    }
    let lower = token.to_ascii_lowercase();
    let mut lo: u16 = 0;
    let mut hi: u16 = BIP39_WORD_COUNT;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo).checked_div(2).unwrap_or(0));
        match english_word(mid).map(|w| w.cmp(lower.as_str())) {
            Some(std::cmp::Ordering::Equal) => return true,
            Some(std::cmp::Ordering::Less) => lo = mid.saturating_add(1),
            Some(std::cmp::Ordering::Greater) | None => hi = mid,
        }
    }
    false
}

/// Suggests English BIP-39 words for the active word slot of a partially typed
/// transfer code (for example `"7-har"` or `"7-harbor-ro"`).
///
/// Suggestions are emitted only after a valid positive numeric nameplate and valid
/// completed words (matching [`TransferCode::parse`]), followed by `-` or whitespace
/// and at least one ASCII letter, up to three words total.
#[must_use]
pub fn suggest_code_words(partial_input: &str, max_results: usize) -> CodeSuggestions {
    let empty = CodeSuggestions {
        completed_prefix: String::new(),
        word_prefix: String::new(),
        suggestions: Vec::new(),
    };
    let limit = max_results.clamp(1, 20);
    let stripped = strip_invisible_format(partial_input);
    let normalized = ascii_digits(&stripped);
    let trimmed_start = normalized.trim_start();
    if trimmed_start.is_empty() {
        return empty;
    }

    let trailing_sep = trimmed_start
        .chars()
        .last()
        .is_some_and(|c| c == '-' || c.is_whitespace());
    if trailing_sep {
        return empty;
    }

    let parts: Vec<&str> = trimmed_start
        .split(|c: char| c == '-' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .collect();

    // Need at least nameplate + active word, and at most nameplate + 3 words.
    if parts.len() < 2 || parts.len() > 4 {
        return empty;
    }
    let Some((first, rest)) = parts.split_first() else {
        return empty;
    };
    if first.is_empty() || !first.bytes().all(|b| b.is_ascii_digit()) {
        return empty;
    }
    let Some(nameplate) = first.parse::<u32>().ok().filter(|n| *n > 0) else {
        return empty;
    };
    let Some((active_raw, completed_words)) = rest.split_last() else {
        return empty;
    };
    let word_prefix = active_raw.to_ascii_lowercase();
    if word_prefix.is_empty() || !word_prefix.bytes().all(|b| b.is_ascii_lowercase()) {
        return empty;
    }

    let mut completed_prefix = format!("{nameplate}-");
    for w in completed_words {
        if !is_valid_completed_word(w) {
            return empty;
        }
        completed_prefix.push_str(&w.to_ascii_lowercase());
        completed_prefix.push('-');
    }

    let mut suggestions = Vec::new();
    for idx in 0..BIP39_WORD_COUNT {
        let Some(word) = english_word(idx) else {
            break;
        };
        if word.starts_with(&word_prefix) {
            suggestions.push(word.to_owned());
            if suggestions.len() >= limit {
                break;
            }
        }
    }

    CodeSuggestions {
        completed_prefix,
        word_prefix,
        suggestions,
    }
}

fn clean_apple_locale_tag(raw: &str) -> String {
    let without_calendar = raw.split('@').next().unwrap_or(raw);
    without_calendar.trim().replace('_', "-")
}

/// Thread-safe transfer cancellation handle connected to iOS `BGTask.expirationHandler`
/// and tvOS Siri Remote `Menu`/`Exit` actions.
#[derive(Clone, Default)]
pub struct MobileStopToken {
    stop: Stop,
}

impl std::fmt::Debug for MobileStopToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MobileStopToken")
            .field("stopped", &self.stop.is_stopped())
            .finish()
    }
}

impl MobileStopToken {
    /// Creates an active, unstopped cancellation token.
    #[must_use]
    pub fn new() -> Self {
        Self { stop: Stop::new() }
    }

    /// Cancels the transfer (invoked on user Stop or `BGTask` expiration).
    pub fn cancel(&self) {
        self.stop.stop();
    }

    /// Whether cancellation has been triggered.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.stop.is_stopped()
    }

    /// Underlying [`totaldrop_core::Stop`] reference.
    #[must_use]
    pub const fn as_core_stop(&self) -> &Stop {
        &self.stop
    }
}

/// Network and privacy settings shared across iOS, iPadOS, and tvOS.
#[derive(Debug, Clone)]
pub struct MobileTransferConfig {
    /// Rendezvous WebSocket URL.
    pub server: String,
    /// Relay WebSocket URL.
    pub relay: String,
    /// STUN server (`host:port`).
    pub stun: String,
    /// Privacy Mode (`relay_only`).
    pub privacy_mode: bool,
    /// 3-word stronger code toggle.
    pub stronger_code: bool,
}

impl Default for MobileTransferConfig {
    fn default() -> Self {
        let paths = PathOptions::default();
        Self {
            server: totaldrop_core::rendezvous::DEFAULT_SERVER.to_owned(),
            relay: paths.relay,
            stun: paths.stun,
            privacy_mode: false,
            stronger_code: false,
        }
    }
}

impl MobileTransferConfig {
    /// Validates and normalizes a relay WebSocket URL through
    /// [`totaldrop_core::relay::check_url`] (`wss://`, or loopback `ws://` for
    /// tests), rejecting non-printable ASCII and control characters.
    ///
    /// # Errors
    ///
    /// Returns a static error reason when `raw` is empty, contains disallowed
    /// characters, or fails `totaldrop_core::relay::check_url`.
    pub fn validate_relay_url(raw: &str) -> Result<String, &'static str> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("server URL must not be empty");
        }
        if !trimmed.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err("server URL must contain only printable ASCII characters");
        }
        totaldrop_core::relay::check_url(trimmed)
            .map_err(|_| "server URL must start with wss://")?;
        Ok(trimmed.to_owned())
    }

    /// Whether `raw` is a valid relay WebSocket URL.
    #[must_use]
    pub fn is_valid_relay_url(raw: &str) -> bool {
        Self::validate_relay_url(raw).is_ok()
    }

    /// Validates and normalizes a rendezvous base WebSocket URL (`wss://`, or
    /// loopback `ws://` for tests).
    ///
    /// Because `totaldrop_core::rendezvous` appends `/v0/allocate` and
    /// `/v0/mailbox/<n>` directly to the base URL string, queries (`?`) and
    /// fragments (`#`) are rejected so endpoint suffixes always land in the
    /// URI path.
    ///
    /// # Errors
    ///
    /// Returns a static error reason when `raw` fails [`Self::validate_relay_url`]
    /// or contains a query string or fragment.
    pub fn validate_rendezvous_url(raw: &str) -> Result<String, &'static str> {
        let normalized = Self::validate_relay_url(raw)?;
        if normalized.contains('?') || normalized.contains('#') {
            return Err("rendezvous base URL must not contain a query or fragment");
        }
        let endpoint = format!(
            "{}{}",
            normalized.trim_end_matches('/'),
            totaldrop_core::rendezvous::ALLOCATE_PATH
        );
        totaldrop_core::relay::check_url(&endpoint)
            .map_err(|_| "rendezvous base URL produces an invalid endpoint")?;
        Ok(normalized)
    }

    /// Whether `raw` is a valid rendezvous base WebSocket URL.
    #[must_use]
    pub fn is_valid_rendezvous_url(raw: &str) -> bool {
        Self::validate_rendezvous_url(raw).is_ok()
    }

    /// Validates and normalizes the rendezvous `server` base URL.
    ///
    /// # Errors
    ///
    /// Returns a static error reason when `raw` is not a valid rendezvous base URL.
    pub fn validate_server_url(raw: &str) -> Result<String, &'static str> {
        Self::validate_rendezvous_url(raw)
    }

    /// Whether `raw` is a valid rendezvous `server` base URL.
    #[must_use]
    pub fn is_valid_server_url(raw: &str) -> bool {
        Self::validate_server_url(raw).is_ok()
    }

    /// Builds [`totaldrop_core::SendOptions`].
    #[must_use]
    pub fn send_options(&self) -> SendOptions {
        SendOptions {
            server: self.server.trim().to_owned(),
            words: if self.stronger_code { 3 } else { 2 },
            paths: self.path_options(),
        }
    }

    /// Builds [`totaldrop_core::ReceiveOptions`].
    #[must_use]
    pub fn receive_options(&self) -> ReceiveOptions {
        ReceiveOptions {
            server: self.server.trim().to_owned(),
            paths: self.path_options(),
        }
    }

    fn path_options(&self) -> PathOptions {
        PathOptions {
            relay: self.relay.trim().to_owned(),
            stun: self.stun.trim().to_owned(),
            relay_only: self.privacy_mode,
            gateway: if self.privacy_mode {
                totaldrop_core::portmap::Gateway::Off
            } else {
                totaldrop_core::portmap::Gateway::Auto
            },
        }
    }
}

/// Maps [`totaldrop_core::Error`] into localized headline and plain-language cause strings.
#[must_use]
pub fn localize_mobile_error(
    err: &CoreError,
    is_sender: bool,
    l10n: &AppleMobileL10n,
) -> (String, Option<String>, String) {
    let key = match err {
        CoreError::WrongCode => "errorWrongCode",
        CoreError::PeerLeft => "errorPeerLeft",
        CoreError::Rejected(_) => "errorDeclined",
        CoreError::Cancelled(_) => "errorCancelled",
        CoreError::Stopped => "errorStopped",
        CoreError::Code(_) => "errorInvalidCode",
        CoreError::Rendezvous(_) if is_sender && err.is_code_not_in_use() => "errorCodeExpired",
        CoreError::Rendezvous(_) if !is_sender && err.is_code_not_in_use() => "errorCodeNotInUse",
        CoreError::Rendezvous(_) if err.is_bad_server_address() => "errorBadServer",
        CoreError::Rendezvous(_) => "errorServer",
        CoreError::Connect(_) => "errorConnect",
        CoreError::InvalidOffer(_) => "errorInvalidOffer",
        CoreError::Io(_) => "errorStorage",
        CoreError::Protocol(_) | CoreError::Random => "errorOther",
    };
    let cause_id = err.cause().as_str();
    let cause = if cause_id.is_empty() {
        None
    } else {
        Some(l10n.text(&format!("cause{cause_id}")))
    };
    (l10n.text(key), cause, l10n.sanitize_name(&err.to_string()))
}

/// Prepares an iOS/tvOS file send via [`totaldrop_core::PreparedSend::new_with_stop`].
///
/// # Errors
///
/// Returns an error if file scanning fails, the rendezvous server is unreachable,
/// or `token` cancels preparation.
pub async fn prepare_mobile_send(
    config: &MobileTransferConfig,
    staged_files: Vec<PathBuf>,
    token: &MobileStopToken,
) -> totaldrop_core::Result<PreparedSend> {
    if token.is_cancelled() {
        return Err(CoreError::Stopped);
    }
    let opts = config.send_options();
    let prepared = tokio::select! {
        biased;
        res = PreparedSend::new_with_stop(&opts, staged_files, token.as_core_stop()) => res?,
        () = token.as_core_stop().stopped() => return Err(CoreError::Stopped),
    };
    if token.is_cancelled() {
        prepared.close().await;
        return Err(CoreError::Stopped);
    }
    Ok(prepared)
}

fn parse_mobile_code_or_link(code_or_link: &str) -> totaldrop_core::Result<TransferCode> {
    if let Some(code) = TransferCode::from_link(code_or_link) {
        return Ok(code);
    }
    let stripped = totaldrop_proto::strip_invisible_format(code_or_link);
    let trimmed = stripped.trim();
    let looks_like_link = trimmed
        .get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        || trimmed
            .get(..7)
            .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || trimmed
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case("totaldrop:"));
    if looks_like_link {
        Err(CoreError::InvalidOffer("invalid transfer link".into()))
    } else {
        TransferCode::parse(trimmed).map_err(CoreError::Code)
    }
}

/// Connects to a sender's mailbox on iOS, iPadOS, or tvOS via [`totaldrop_core::IncomingOffer::connect_with`].
///
/// # Errors
///
/// Returns an error if `code_or_link` is invalid, CPace fails, or `token` cancels connection.
pub async fn connect_mobile_receive(
    config: &MobileTransferConfig,
    code_or_link: &str,
    token: &MobileStopToken,
) -> totaldrop_core::Result<IncomingOffer> {
    if token.is_cancelled() {
        return Err(CoreError::Stopped);
    }
    let code = parse_mobile_code_or_link(code_or_link)?;
    IncomingOffer::connect_with(
        &config.receive_options(),
        &code.to_english(),
        token.as_core_stop(),
    )
    .await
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

    fn en_l10n() -> AppleMobileL10n {
        AppleMobileL10n::from_apple_preferences(&["en-US".to_owned()], Some("en_US"))
    }

    #[test]
    fn universal_link_parser_extracts_fragment_code_and_voiceover_cues() {
        let l10n = en_l10n();
        let route = parse_universal_link(
            "https://totaldrop.app/r#7-harbor-rocket",
            MobileActivityState::Idle,
            &l10n,
        );
        assert_eq!(
            route,
            UniversalLinkRoute::ConnectReceive {
                display_code: "7-harbor-rocket".to_owned(),
                canonical_code: TransferCode::parse("7-harbor-rocket").unwrap().canonical(),
                universal_link: "https://totaldrop.app/r#7-harbor-rocket".to_owned(),
                voiceover_spoken_code: "7, harbor, rocket".to_owned(),
            }
        );
    }

    #[test]
    fn universal_link_parser_accepts_arabic_indic_digits_and_custom_scheme() {
        let l10n = AppleMobileL10n::from_apple_preferences(&["ar-SA".to_owned()], None);
        let route = parse_universal_link(
            "totaldrop://r/\u{0667}-harbor-rocket",
            MobileActivityState::Idle,
            &l10n,
        );
        match route {
            UniversalLinkRoute::ConnectReceive { display_code, .. } => {
                assert_eq!(display_code, "7-harbor-rocket");
            }
            other => panic!("expected ConnectReceive, got {other:?}"),
        }
    }

    #[test]
    fn universal_link_parser_guards_active_background_transfer_and_invalid_links() {
        let l10n = en_l10n();
        let busy = parse_universal_link(
            "https://totaldrop.app/r#7-harbor-rocket",
            MobileActivityState::ActiveSend,
            &l10n,
        );
        assert!(matches!(busy, UniversalLinkRoute::Busy { .. }));
        assert_eq!(
            parse_universal_link(
                "https://phishing.example/r#7-harbor-rocket",
                MobileActivityState::Idle,
                &l10n,
            ),
            UniversalLinkRoute::Invalid
        );
    }

    #[test]
    fn ios_share_manifest_normalizes_nfd_and_enforces_app_group_containment() {
        let l10n = en_l10n();
        let group_root =
            Path::new("/private/var/mobile/Containers/Shared/AppGroup/UUID/SharedInbox");
        let candidates = vec![
            SecurityScopedCandidate {
                staged_path: group_root.join("1/Vacances_e\u{0301}te\u{0301}.heic"),
                original_name: "Vacances_e\u{0301}te\u{0301}.heic".to_owned(),
                byte_size: 2_500_000,
                security_scope_granted: true,
            },
            SecurityScopedCandidate {
                staged_path: PathBuf::from("/private/var/mobile/Library/SMS/secret.db"),
                original_name: "secret.db".to_owned(),
                byte_size: 4096,
                security_scope_granted: true,
            },
            SecurityScopedCandidate {
                staged_path: group_root.join("2/locked.pdf"),
                original_name: "locked.pdf".to_owned(),
                byte_size: 1024,
                security_scope_granted: false,
            },
        ];

        let manifest =
            build_ios_share_manifest(group_root, &candidates, MobileActivityState::Idle, &l10n);
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].safe_name, "Vacances_été.heic");
        assert_eq!(manifest.entries[0].chunks, 3);
        assert_eq!(manifest.total_bytes, 2_500_000);
        assert_eq!(manifest.skipped.len(), 2);
        assert_eq!(
            manifest.skipped[0].1,
            ShareExtensionSkipReason::OutsideAppGroupContainer
        );
        assert_eq!(
            manifest.skipped[1].1,
            ShareExtensionSkipReason::SecurityScopeDenied
        );
        assert!(manifest.localized_notice.is_some());

        let parsed: Value = serde_json::from_str(&manifest.to_app_group_json().unwrap()).unwrap();
        assert_eq!(parsed["appGroup"], IOS_APP_GROUP_ID);
        assert_eq!(parsed["skippedCount"], 2);
    }

    #[test]
    fn ios_share_manifest_rejects_case_collisions_unsafe_staged_paths_and_oversized_json() {
        let l10n = en_l10n();
        let group_root = Path::new("/AppGroup/Inbox");
        let candidates = vec![
            SecurityScopedCandidate {
                staged_path: group_root.join("a/IMG_0001.JPG"),
                original_name: "IMG_0001.JPG".to_owned(),
                byte_size: 100,
                security_scope_granted: true,
            },
            SecurityScopedCandidate {
                staged_path: group_root.join("b/img_0001.jpg"),
                original_name: "img_0001.jpg".to_owned(),
                byte_size: 200,
                security_scope_granted: true,
            },
            // Trailing dot on intermediate staged-path segment fails protocol rules.
            SecurityScopedCandidate {
                staged_path: group_root.join("import./report.pdf"),
                original_name: "report.pdf".to_owned(),
                byte_size: 256,
                security_scope_granted: true,
            },
            // Skipped name containing control character is sanitized consistently.
            SecurityScopedCandidate {
                staged_path: group_root.join("c/draft.pdf"),
                original_name: "draft\t.pdf".to_owned(),
                byte_size: 128,
                security_scope_granted: false,
            },
        ];
        let manifest =
            build_ios_share_manifest(group_root, &candidates, MobileActivityState::Idle, &l10n);
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.skipped.len(), 3);
        assert_eq!(
            manifest.skipped[0].1,
            ShareExtensionSkipReason::DuplicateNameCollision
        );
        assert_eq!(manifest.skipped[1].1, ShareExtensionSkipReason::UnsafeName);
        assert_eq!(
            manifest.skipped[2],
            (
                "draft<U+0009>.pdf".to_owned(),
                ShareExtensionSkipReason::SecurityScopeDenied
            )
        );
        let serialized = manifest.to_app_group_json().unwrap();
        assert_eq!(
            parse_ios_share_manifest_json(&serialized, group_root),
            Ok(manifest)
        );

        let busy = build_ios_share_manifest(
            group_root,
            &candidates,
            MobileActivityState::ActiveReceive,
            &l10n,
        );
        assert!(busy.rejected_busy);
        assert!(busy.entries.is_empty());

        // Oversized batch (10,000 entries with 180-byte names > 4 MiB JSON) fails before write.
        let large_candidates: Vec<SecurityScopedCandidate> = (0..limits::MAX_ENTRIES)
            .map(|i| {
                let name = format!("f{i:05}_{}.bin", "a".repeat(168));
                SecurityScopedCandidate {
                    staged_path: group_root.join("0").join(&name),
                    original_name: name,
                    byte_size: 1,
                    security_scope_granted: true,
                }
            })
            .collect();
        let oversized = build_ios_share_manifest(
            group_root,
            &large_candidates,
            MobileActivityState::Idle,
            &l10n,
        );
        assert!(matches!(
            oversized.to_app_group_json(),
            Err(HandoffError::PayloadTooLarge { byte_len }) if byte_len > MAX_HANDOFF_JSON_BYTES
        ));
    }

    #[test]
    fn background_checkpoint_computes_bytes_percent_and_localized_live_activity_labels() {
        let fr = AppleMobileL10n::from_apple_preferences(&["fr-FR".to_owned()], Some("fr_FR"));
        let chunk = limits::CHUNK_SIZE;
        let cp = BackgroundTransferCheckpoint::capture(
            BackgroundDirection::Sending,
            chunk.saturating_mul(2),
            chunk.saturating_mul(4),
            false,
            &fr,
        );
        assert_eq!(cp.task_identifier, BG_TRANSFER_TASK_ID);
        assert_eq!(cp.done_bytes, chunk.saturating_mul(2));
        assert_eq!(cp.total_bytes, chunk.saturating_mul(4));
        assert_eq!(cp.percent, 50);
        assert!(!cp.notification_title.is_empty());
        assert_ne!(cp.notification_title, "transferNoticeSending");

        let json_val: Value = serde_json::from_str(&cp.to_json()).unwrap();
        assert_eq!(json_val["percent"], 50);
        assert_eq!(json_val["direction"], "sending");
        assert!(json_val.get("completedChunks").is_none());
        assert!(json_val.get("totalChunks").is_none());
    }

    #[test]
    fn tvos_10_foot_pairing_navigates_siri_remote_focus_in_ltr_and_rtl() {
        let code = TransferCode::parse("7-harbor-rocket").unwrap();
        let caches = Path::new("/Library/Caches");
        let mut ltr = TvPairingSession::new(&code, caches, false);
        assert_eq!(ltr.focused_card, TvFocusCard::QrCodeCard);
        assert_eq!(ltr.qr_payload, "https://totaldrop.app/r#7-harbor-rocket");
        assert_eq!(
            ltr.caches_staging_dir,
            PathBuf::from("/Library/Caches/TotalDrop")
        );

        assert_eq!(
            ltr.move_focus(SiriRemoteDirection::Left),
            TvFocusCard::CodeBanner
        );
        ltr.set_connected_words(vec![
            "able".into(),
            "acid".into(),
            "aged".into(),
            "also".into(),
        ]);
        assert_eq!(ltr.focused_card, TvFocusCard::VerificationCard);
        assert_eq!(
            ltr.move_focus(SiriRemoteDirection::Down),
            TvFocusCard::PrimaryAction
        );
        assert_eq!(
            ltr.move_focus(SiriRemoteDirection::Right),
            TvFocusCard::CancelAction
        );

        // In RTL (e.g. Arabic or Hebrew on Apple TV), Left moves toward CancelAction.
        let mut rtl = TvPairingSession::new(&code, caches, true);
        rtl.set_connected_words(vec!["w1".into(), "w2".into(), "w3".into(), "w4".into()]);
        assert_eq!(
            rtl.move_focus(SiriRemoteDirection::Down),
            TvFocusCard::PrimaryAction
        );
        assert_eq!(
            rtl.move_focus(SiriRemoteDirection::Left),
            TvFocusCard::CancelAction
        );
    }

    #[test]
    fn all_35_plus_languages_and_dynamic_type_accessibility5_are_supported() {
        let locales = AppleMobileL10n::supported_locales();
        assert!(locales.len() >= 35);

        let hebrew = AppleMobileL10n::from_apple_preferences(&["he-IL".to_owned()], None);
        assert_eq!(hebrew.tag(), "he");
        assert!(hebrew.is_rtl());

        let ax5 = DynamicTypeScale::from_apple_name("accessibility5");
        assert_eq!(ax5, DynamicTypeScale::Accessibility5);
        let send_title = hebrew.dynamic_text("sendTitle", ax5);
        assert!(send_title.stack_vertically);
        assert!(send_title.unlimited_lines);
        assert_eq!(send_title.min_tap_height_pt, 68);
        assert!(send_title.is_rtl);

        let std_scale = DynamicTypeScale::from_apple_name("large");
        assert!(!std_scale.prefers_vertical_stack());
        assert_eq!(std_scale.min_tap_height_pt(), 44);
    }

    #[test]
    fn hidden_bidi_controls_and_long_received_texts_are_sanitized() {
        let l10n = en_l10n();
        assert_eq!(
            l10n.sanitize_name("photo\u{202E}gnp.app"),
            "photo<U+202E>gnp.app"
        );
        let (shortened, was_cut, had_hidden) = l10n.sanitize_received_text(&format!(
            "\u{2066}{}",
            "x".repeat(MAX_INLINE_TEXT_CHARS + 10)
        ));
        assert!(was_cut);
        assert!(had_hidden);
        assert_eq!(shortened.chars().count(), MAX_INLINE_TEXT_CHARS);
    }

    #[test]
    fn mobile_stop_token_and_privacy_mode_options_propagate_cleanly() {
        let l10n = en_l10n();
        let cfg = MobileTransferConfig {
            privacy_mode: true,
            stronger_code: true,
            ..Default::default()
        };
        let opts = cfg.send_options();
        assert_eq!(opts.words, 3);
        assert!(opts.paths.relay_only);

        let token = MobileStopToken::new();
        assert!(!token.is_cancelled());
        token.cancel();
        assert!(token.is_cancelled());

        let (headline, cause, _) = localize_mobile_error(&CoreError::PeerLeft, true, &l10n);
        assert!(headline.contains("left"));
        assert!(cause.is_none());
    }

    #[test]
    fn server_url_validation_enforces_wss_or_loopback_and_rendezvous_path_safety() {
        assert_eq!(
            MobileTransferConfig::validate_server_url("  wss://rendezvous.example/v0  "),
            Ok("wss://rendezvous.example/v0".to_owned())
        );
        assert!(MobileTransferConfig::is_valid_rendezvous_url(
            "ws://127.0.0.1:8787"
        ));
        assert!(!MobileTransferConfig::is_valid_rendezvous_url(
            "wss://example.com/base?region=us"
        ));
        assert!(!MobileTransferConfig::is_valid_rendezvous_url(
            "wss://example.com/base#frag"
        ));
        // Relay URLs do not append mailbox path segments, so query strings remain permitted.
        assert!(MobileTransferConfig::is_valid_relay_url(
            "wss://relay.example/v0/relay?region=us"
        ));
        assert!(!MobileTransferConfig::is_valid_server_url(""));
        assert!(!MobileTransferConfig::is_valid_server_url(
            "ws://remote.example:8787"
        ));
        assert!(!MobileTransferConfig::is_valid_server_url(
            "https://rendezvous.example"
        ));
        assert!(!MobileTransferConfig::is_valid_server_url(
            "wss://rendezvous.example/\u{202E}evil"
        ));
        assert!(!MobileTransferConfig::is_valid_server_url(
            "wss://rendezvous.example/has space"
        ));
    }

    #[test]
    fn bip39_code_suggestions_complete_words_after_nameplate() {
        let first = suggest_code_words("7-har", 8);
        assert_eq!(first.completed_prefix, "7-");
        assert_eq!(first.word_prefix, "har");
        assert!(first.suggestions.contains(&"harbor".to_owned()));

        let second = suggest_code_words("\u{0667} harbor RO", 5);
        assert_eq!(second.completed_prefix, "7-harbor-");
        assert_eq!(second.word_prefix, "ro");
        assert!(second.suggestions.len() <= 5);
        assert!(second.suggestions.iter().all(|w| w.starts_with("ro")));

        // Numeric word index in completed slot is valid per TransferCode::parse.
        let numeric_word = suggest_code_words("7-840-ro", 5);
        assert_eq!(numeric_word.completed_prefix, "7-840-");
        assert!(!numeric_word.suggestions.is_empty());

        // Zero nameplate and invalid completed words must not return suggestions.
        assert!(suggest_code_words("0-ro", 8).suggestions.is_empty());
        assert!(
            suggest_code_words("7-notaword-ro", 8)
                .suggestions
                .is_empty()
        );
        assert!(suggest_code_words("7-2048-ro", 8).suggestions.is_empty());

        // Trailing separator or no active word returns empty suggestions.
        assert!(suggest_code_words("7-", 8).suggestions.is_empty());
        assert!(suggest_code_words("harbor", 8).suggestions.is_empty());
        // Beyond 3 words (4th word slot) returns empty suggestions.
        assert!(
            suggest_code_words("7-harbor-rocket-apple-ba", 8)
                .suggestions
                .is_empty()
        );
    }

    #[test]
    fn send_text_inspection_checks_byte_limit_bidi_and_shortening() {
        let l10n = en_l10n();
        let small = inspect_send_text("hello\u{202E}world", &l10n);
        assert!(!small.is_empty);
        assert!(!small.too_long);
        assert!(small.has_hidden_controls);
        assert!(!small.shortened);
        assert!(small.preview.contains("<U+202E>"));
        assert!(small.too_long_message.is_none());

        let over = "a".repeat(usize::try_from(MAX_TEXT).unwrap() + 1);
        let big = inspect_send_text(&over, &l10n);
        assert!(big.too_long);
        assert!(big.shortened);
        assert_eq!(big.preview.chars().count(), MAX_INLINE_TEXT_CHARS);
        assert!(big.too_long_message.is_some());
    }

    #[test]
    fn format_message_handles_icu_plurals_and_critical_security_fallback() {
        let en = en_l10n();
        let (one, needs_en) = en.format_message("sendDoneBody", &[("count", Arg::Count(1))]);
        assert!(!needs_en);
        assert_eq!(one, "The file arrived intact.");

        let (three, _) = en.format_message("sendDoneBody", &[("count", Arg::Count(3))]);
        assert_eq!(three, "All 3 files arrived intact.");

        let tr = AppleMobileL10n::from_apple_preferences(&["tr-TR".to_owned()], Some("tr_TR"));
        let (tr_ver, _) = tr.format_message("settingsVersion", &[("version", Arg::Text("0.3.0"))]);
        assert!(tr_ver.contains("0.3.0"));
        assert_eq!(tr.format_version("0.3.0"), tr_ver);

        // Arabic is unreviewed in status.json, so critical keys fall back to English.
        let ar = AppleMobileL10n::from_apple_preferences(&["ar-SA".to_owned()], Some("ar_SA"));
        let (ar_accept, ar_needs_en) = ar.format_message("receiveAccept", &[]);
        assert!(ar_needs_en);
        assert_eq!(ar_accept, "Accept");
    }
}
