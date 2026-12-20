// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0

//! Transfer code and Windows protocol activation URI validation.
//!
//! Windows 11 activates `totaldrop-winui.exe` for `totaldrop://r/<code>` links
//! registered via `<uap:Protocol Name="totaldrop">` in `Package.appxmanifest`,
//! and users may also paste web handoff links (`https://totaldrop.app/r#<code>`)
//! or full share messages into `ReceivePage`.
//!
//! All parsing delegates to [`totaldrop_proto::TransferCode`] so Windows
//! enforces the exact same single-pass `%XX` decoding, `MAX_LINK_BYTES` bound,
//! invisible-format stripping, and Arabic-Indic digit normalization as Linux,
//! Android, and the CLI.

use serde::{Deserialize, Serialize};
use totaldrop_proto::{CodeError, MAX_LINK_BYTES, TransferCode};

/// First Strong Isolate (`U+2068`), keeping an English transfer code ordered
/// left-to-right when embedded inside a right-to-left sentence.
const FSI: char = '\u{2068}';

/// Pop Directional Isolate (`U+2069`), closing [`FSI`].
const PDI: char = '\u{2069}';

/// Structured failure returned when a URI or user-typed transfer code is
/// rejected before opening a rendezvous mailbox.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UriValidationError {
    /// The input was empty or whitespace-only after stripping invisible format
    /// characters.
    Empty,
    /// The activation URI exceeded [`totaldrop_proto::MAX_LINK_BYTES`] (1024
    /// bytes) and was refused unread.
    LinkTooLong {
        /// Byte length of the rejected link.
        byte_len: usize,
        /// Maximum allowed byte length.
        limit: usize,
    },
    /// The activation link did not match a valid TotalDrop URI or bare transfer
    /// code (for example, an untrusted host, extra query string, or file path).
    InvalidActivationLink,
    /// The code did not begin with a non-zero nameplate integer.
    BadNameplate,
    /// The code did not contain 2 or 3 secret words after the nameplate.
    WrongWordCount,
    /// One of the words was neither in the 2048-word English BIP-39 wordlist
    /// nor a valid list index (`0..2048`).
    UnknownWord {
        /// The unrecognized token, normalized to lower case.
        word: String,
    },
    /// No valid transfer code was found inside clipboard or share text.
    NoCodeFoundInText,
}

impl UriValidationError {
    /// Returns the `l10n/app` message key used by WinUI 3 to explain the
    /// validation failure in the user's display language.
    #[must_use]
    pub const fn l10n_key(&self) -> &'static str {
        match self {
            Self::Empty | Self::BadNameplate | Self::WrongWordCount | Self::UnknownWord { .. } => {
                "receiveCodeInvalid"
            }
            Self::LinkTooLong { .. } | Self::InvalidActivationLink | Self::NoCodeFoundInText => {
                "errorInvalidCode"
            }
        }
    }
}

impl core::fmt::Display for UriValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Empty => f.write_str("transfer code input is empty"),
            Self::LinkTooLong { byte_len, limit } => {
                write!(
                    f,
                    "activation link of {byte_len} bytes exceeds limit of {limit} bytes"
                )
            }
            Self::InvalidActivationLink => {
                f.write_str("input is not a valid TotalDrop activation link or transfer code")
            }
            Self::BadNameplate => {
                f.write_str("the code must start with a positive number, like 7-harbor-rocket")
            }
            Self::WrongWordCount => {
                f.write_str("the code must have two or three words after the number")
            }
            Self::UnknownWord { word } => write!(f, "{word:?} is not a valid TotalDrop code word"),
            Self::NoCodeFoundInText => f.write_str("no TotalDrop transfer code found in text"),
        }
    }
}

impl std::error::Error for UriValidationError {}

impl From<CodeError> for UriValidationError {
    fn from(err: CodeError) -> Self {
        match err {
            CodeError::BadNameplate => Self::BadNameplate,
            CodeError::WrongWordCount => Self::WrongWordCount,
            CodeError::UnknownWord(word) => Self::UnknownWord { word },
            CodeError::Random => Self::InvalidActivationLink,
        }
    }
}

/// A validated TotalDrop transfer code ready for WinUI 3 display, Narrator
/// screen-reader output, and `totaldrop-core` rendezvous connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedCode {
    /// Mailbox nameplate integer (`> 0`).
    pub nameplate: u32,
    /// Number of secret words (`2` for standard, `3` for stronger code).
    pub word_count: u8,
    /// Human-readable English form (`"7-harbor-rocket"`), always ASCII and
    /// left-to-right in every language (ADR 0008).
    pub display_english: String,
    /// Canonical index form (`"7-840-1499"`) passed into CPace.
    pub canonical: String,
    /// Bidirectional-isolated form (`"\u{2068}7-harbor-rocket\u{2069}"`) safe
    /// to interpolate into right-to-left sentences.
    pub ltr_isolated: String,
    /// Canonical Windows protocol URI (`"totaldrop://r/7-harbor-rocket"`).
    pub protocol_uri: String,
    /// Canonical web handoff URI (`"https://totaldrop.app/r#7-harbor-rocket"`).
    pub web_uri: String,
}

impl ValidatedCode {
    /// Wraps an already-validated [`TransferCode`].
    #[must_use]
    pub fn from_proto(code: &TransferCode) -> Self {
        let display_english = code.to_english();
        let canonical = code.canonical();
        // `canonical` is `<nameplate>-<w1>-<w2>[-<w3>]`; count the words after
        // the nameplate without indexing or panicking.
        let word_count = u8::try_from(canonical.split('-').skip(1).count()).unwrap_or(2);
        let ltr_isolated = format!("{FSI}{display_english}{PDI}");
        let protocol_uri = format!("totaldrop://r/{display_english}");
        let web_uri = format!("https://totaldrop.app/r#{display_english}");
        Self {
            nameplate: code.nameplate(),
            word_count,
            display_english,
            canonical,
            ltr_isolated,
            protocol_uri,
            web_uri,
        }
    }

    /// Validates a strict Windows protocol activation URI
    /// (`totaldrop://r/7-harbor-rocket`, `totaldrop:7-harbor-rocket`,
    /// `https://totaldrop.app/r#7-harbor-rocket`, or `http://totaldrop.app/r#…`)
    /// or a bare code passed on the command line via [`TransferCode::from_link`].
    ///
    /// Note that Windows Shell sometimes appends a single trailing slash to a
    /// custom scheme URI when launched from certain browsers
    /// (`totaldrop://r/7-harbor-rocket/` -> rejected unless clean, or we trim
    /// nothing that `TransferCode::from_link` refuses except we delegate
    /// strictly to `TransferCode::from_link` so untrusted paths or query
    /// parameters like `?x=1` never slip through).
    ///
    /// # Errors
    ///
    /// Returns [`UriValidationError`] if `uri` is empty, longer than
    /// [`MAX_LINK_BYTES`], or rejected by [`TransferCode::from_link`].
    pub fn from_activation_uri(uri: &str) -> Result<Self, UriValidationError> {
        if uri.len() > MAX_LINK_BYTES {
            return Err(UriValidationError::LinkTooLong {
                byte_len: uri.len(),
                limit: MAX_LINK_BYTES,
            });
        }
        let normalized = normalize_activation_prefix(uri);
        if normalized.is_empty() {
            return Err(UriValidationError::Empty);
        }
        let code = TransferCode::from_link(&normalized)
            .ok_or(UriValidationError::InvalidActivationLink)?;
        Ok(Self::from_proto(&code))
    }

    /// Validates interactive input typed into WinUI 3's `ReceivePage` code box.
    ///
    /// Accepts either a link (`https://totaldrop.app/r#…`, `totaldrop://r/…`)
    /// or a human-entered code (`"7 harbor rocket"`, `"7-harbor-rocket"`,
    /// Arabic-Indic digits `"\u{0667}-harbor-rocket"`, or list indices
    /// `"7-840-1499"`), returning a specific [`UriValidationError`] reason when
    /// invalid.
    ///
    /// # Errors
    ///
    /// Returns [`UriValidationError`] describing why the typed code is not
    /// valid.
    pub fn from_user_input(input: &str) -> Result<Self, UriValidationError> {
        if input.len() <= MAX_LINK_BYTES {
            let normalized = normalize_activation_prefix(input);
            if !normalized.is_empty()
                && let Some(code) = TransferCode::from_link(&normalized)
            {
                return Ok(Self::from_proto(&code));
            }
            if normalized.is_empty() {
                return Err(UriValidationError::Empty);
            }
            // If the person pasted a link with a recognized scheme, reject it as a
            // bad link rather than reporting "the code must start with a number".
            if has_activation_scheme_prefix(&normalized) {
                return Err(UriValidationError::InvalidActivationLink);
            }
            let code = TransferCode::parse(&normalized)?;
            return Ok(Self::from_proto(&code));
        }

        // Inputs > MAX_LINK_BYTES cannot be valid links; inspect only the leading
        // non-invisible prefix without cloning multi-MiB payloads before parsing.
        let mut head = String::with_capacity(32);
        let mut utf8_buf = [0u8; 4];
        for ch in input.chars() {
            if head.is_empty() && ch.is_whitespace() {
                continue;
            }
            let stripped = totaldrop_proto::strip_invisible_format(ch.encode_utf8(&mut utf8_buf));
            if stripped.is_empty() {
                continue;
            }
            head.push_str(&stripped);
            if head.len() >= 16 {
                break;
            }
        }
        if head.is_empty() {
            return Err(UriValidationError::Empty);
        }
        if has_activation_scheme_prefix(&head) {
            return Err(UriValidationError::InvalidActivationLink);
        }
        let code = TransferCode::parse(input)?;
        Ok(Self::from_proto(&code))
    }

    /// Extracts a transfer code from pasted clipboard or Windows Share Target
    /// text (for example `"Get my files with TotalDrop. Code: 7-harbor-rocket"`
    /// or an isolated RTL share sentence).
    ///
    /// Checks [`TransferCode::from_link`] first (in case the clipboard holds a
    /// full URL), then falls back to [`TransferCode::find`].
    ///
    /// # Errors
    ///
    /// Returns [`UriValidationError::NoCodeFoundInText`] if no unambiguous
    /// transfer code or link is present.
    pub fn from_clipboard_text(text: &str) -> Result<Self, UriValidationError> {
        /// Upper byte bound scanned from clipboard text to prevent multi-megabyte allocation DoS.
        const MAX_CLIPBOARD_SCAN_BYTES: usize = 256 * 1024;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Err(UriValidationError::Empty);
        }
        let bounded = if trimmed.len() > MAX_CLIPBOARD_SCAN_BYTES {
            let mut end = MAX_CLIPBOARD_SCAN_BYTES;
            while end > 0 && !trimmed.is_char_boundary(end) {
                end = end.saturating_sub(1);
            }
            // Discard a trailing token split by the scan cap unless bounded
            // lookahead past stripped format characters establishes whitespace
            // or a non-code delimiter, preventing a cut 3-word code such as
            // `7-harbor-rocket\u{200B}-able` from resolving to a shorter 2-word code.
            const MAX_BOUNDARY_LOOKAHEAD_CHARS: usize = 64;
            let after_cut = trimmed.get(end..).unwrap_or("");
            let mut next_is_delimiter = None;
            let mut lookahead_count = 0usize;
            for c in after_cut.chars().take(MAX_BOUNDARY_LOOKAHEAD_CHARS) {
                lookahead_count = lookahead_count.saturating_add(1);
                if is_stripped_format_char(c) {
                    continue;
                }
                next_is_delimiter =
                    Some(c.is_whitespace() || (!c.is_alphanumeric() && c != '-' && c != '%'));
                break;
            }
            let next_is_delimiter = match next_is_delimiter {
                Some(is_delim) => is_delim,
                None => {
                    lookahead_count < MAX_BOUNDARY_LOOKAHEAD_CHARS
                        || after_cut
                            .chars()
                            .nth(MAX_BOUNDARY_LOOKAHEAD_CHARS)
                            .is_none()
                }
            };
            if !next_is_delimiter {
                let is_link_delim = |c: char| {
                    matches!(
                        c,
                        '(' | ')' | '<' | '>' | '"' | '\'' | '[' | ']' | ',' | '.' | ';' | '!'
                    )
                };
                let trim_incomplete = |mut pos: usize| {
                    while pos > 0 {
                        let prev = trimmed.get(..pos).and_then(|head| head.chars().next_back());
                        match prev {
                            Some(c)
                                if !is_stripped_format_char(c)
                                    && (c.is_whitespace()
                                        || (!c.is_alphanumeric() && c != '-' && c != '%')) =>
                            {
                                break;
                            }
                            Some(c) => pos = pos.saturating_sub(c.len_utf8()),
                            None => break,
                        }
                    }
                    pos
                };
                let tok_start = trimmed
                    .get(..end)
                    .and_then(|head| {
                        head.rfind(char::is_whitespace).map(|idx| {
                            let ws_len = head
                                .get(idx..)
                                .and_then(|s| s.chars().next())
                                .map_or(1, char::len_utf8);
                            idx.saturating_add(ws_len)
                        })
                    })
                    .unwrap_or(0);
                let orig_end = end;
                let trimmed_end = trim_incomplete(orig_end);
                let mut uri_rollback: Option<usize> = None;
                if let Some(tok_slice) = trimmed.get(tok_start..orig_end) {
                    let mut clean_bytes: Vec<u8> = Vec::with_capacity(tok_slice.len());
                    let mut orig_offsets: Vec<usize> = Vec::with_capacity(tok_slice.len());
                    for (byte_off, ch) in tok_slice.char_indices() {
                        if is_stripped_format_char(ch) {
                            continue;
                        }
                        let mut buf = [0u8; 4];
                        let abs_off = tok_start.saturating_add(byte_off);
                        for b in ch.encode_utf8(&mut buf).bytes() {
                            clean_bytes.push(b.to_ascii_lowercase());
                            orig_offsets.push(abs_off);
                        }
                    }
                    let last_uri_start = (0..clean_bytes.len()).rev().find(|&i| {
                        clean_bytes.get(i..).is_some_and(|tail| {
                            tail.starts_with(b"totaldrop:")
                                || tail.starts_with(b"https://")
                                || tail.starts_with(b"http://")
                        })
                    });
                    if let Some(idx) = last_uri_start
                        && let Some(&orig_uri_start) = orig_offsets.get(idx)
                        && orig_uri_start < trimmed_end
                    {
                        let completed_link =
                            trimmed
                                .get(orig_uri_start..trimmed_end)
                                .is_some_and(|candidate| {
                                    let ends_at_delim =
                                        candidate.chars().next_back().is_some_and(is_link_delim);
                                    if !ends_at_delim {
                                        return false;
                                    }
                                    let clean = candidate.trim_matches(is_link_delim);
                                    clean.len() <= MAX_LINK_BYTES
                                        && TransferCode::from_link(&normalize_activation_prefix(
                                            clean,
                                        ))
                                        .is_some()
                                });
                        if !completed_link {
                            uri_rollback = Some(orig_uri_start);
                        }
                    }
                }
                end = match uri_rollback {
                    Some(uri_start) => trim_incomplete(uri_start),
                    None => trimmed_end,
                };
            }
            trimmed.get(..end).unwrap_or("")
        } else {
            trimmed
        };
        if bounded.len() <= MAX_LINK_BYTES {
            let normalized = normalize_activation_prefix(bounded);
            if !normalized.is_empty()
                && let Some(code) = TransferCode::from_link(&normalized)
            {
                return Ok(Self::from_proto(&code));
            }
        }
        if let Ok(code) = TransferCode::parse(bounded) {
            return Ok(Self::from_proto(&code));
        }

        let mut unique: Option<TransferCode> = None;
        let mut record = |candidate: TransferCode| -> Result<(), UriValidationError> {
            if let Some(existing) = &unique {
                if existing.canonical() != candidate.canonical() {
                    return Err(UriValidationError::NoCodeFoundInText);
                }
            } else {
                unique = Some(candidate);
            }
            Ok(())
        };

        // Scan whitespace-delimited tokens for standalone TotalDrop links,
        // rejecting ambiguous clipboards carrying two distinct canonical codes
        // and tracking accepted link spans so percent-encoded links are not
        // re-scanned as conflicting bare codes.
        let mut accepted_link_spans: Vec<(usize, usize)> = Vec::new();
        let mut scan_idx = 0usize;
        while scan_idx < bounded.len() {
            let tail = bounded.get(scan_idx..).unwrap_or("");
            let Some(ws_skip) = tail.find(|c: char| !c.is_whitespace()) else {
                break;
            };
            let tok_start = scan_idx.saturating_add(ws_skip);
            let tok_tail = bounded.get(tok_start..).unwrap_or("");
            let tok_len = tok_tail.find(char::is_whitespace).unwrap_or(tok_tail.len());
            let tok_end = tok_start.saturating_add(tok_len);
            scan_idx = tok_end;
            let token = bounded.get(tok_start..tok_end).unwrap_or("");
            let clean = token.trim_matches(|c: char| {
                matches!(
                    c,
                    '(' | ')' | '<' | '>' | '"' | '\'' | '[' | ']' | ',' | '.' | ';' | '!'
                )
            });
            if clean.len() > MAX_LINK_BYTES {
                continue;
            }
            let normalized = normalize_activation_prefix(clean);
            if (normalized.starts_with("https://totaldrop.app/r#")
                || normalized.starts_with("http://totaldrop.app/r#")
                || normalized.starts_with("totaldrop://r/")
                || normalized.starts_with("totaldrop:"))
                && let Some(code) = TransferCode::from_link(&normalized)
            {
                record(code)?;
                accepted_link_spans.push((tok_start, tok_end));
            }
        }

        // Exclude accepted link spans before scanning FSI..PDI isolated spans
        // and bare hyphenated codes so percent-encoded links containing isolate
        // marks are never double-counted as conflicting second codes.
        let bare_input: std::borrow::Cow<'_, str> = if accepted_link_spans.is_empty() {
            std::borrow::Cow::Borrowed(bounded)
        } else {
            let mut filtered = String::with_capacity(bounded.len());
            let mut cursor = 0usize;
            for &(span_start, span_end) in &accepted_link_spans {
                if let Some(chunk) = bounded.get(cursor..span_start) {
                    filtered.push_str(chunk);
                }
                filtered.push(' ');
                cursor = span_end;
            }
            if let Some(rest_tail) = bounded.get(cursor..) {
                filtered.push_str(rest_tail);
            }
            std::borrow::Cow::Owned(filtered)
        };

        // Scan FSI..PDI isolated spans against the original bounded slice in
        // O(N + L) using a cached PDI position and a monotone cursor over the
        // sorted non-overlapping accepted_link_spans, masking accepted-link
        // contents inside partially overlapping isolates so separate trailing
        // codes still trigger ambiguity rejection.
        let mut search_from = 0usize;
        let mut cached_pdi: Option<usize> = None;
        let mut span_cursor = 0usize;
        while let Some(rel_open) = bounded.get(search_from..).and_then(|s| s.find('\u{2068}')) {
            let fsi_start = search_from.saturating_add(rel_open);
            let inside_start = fsi_start.saturating_add('\u{2068}'.len_utf8());
            let inside_end = match cached_pdi {
                Some(pos) if pos >= inside_start => pos,
                _ => {
                    let Some(rel_close) =
                        bounded.get(inside_start..).and_then(|s| s.find('\u{2069}'))
                    else {
                        break;
                    };
                    let pos = inside_start.saturating_add(rel_close);
                    cached_pdi = Some(pos);
                    pos
                }
            };
            let pdi_end = inside_end.saturating_add('\u{2069}'.len_utf8());
            while span_cursor < accepted_link_spans.len()
                && accepted_link_spans
                    .get(span_cursor)
                    .is_some_and(|&(_, e)| e <= fsi_start)
            {
                span_cursor = span_cursor.saturating_add(1);
            }
            if let Some(&(s, e)) = accepted_link_spans.get(span_cursor)
                && s <= fsi_start
                && pdi_end <= e
            {
                search_from = pdi_end;
                continue;
            }
            if let Some(&(s, link_end)) = accepted_link_spans.get(span_cursor)
                && s <= fsi_start
                && fsi_start < link_end
                && bounded
                    .get(link_end..inside_end)
                    .is_some_and(|tail| tail.contains('\u{2068}'))
            {
                search_from = link_end;
                continue;
            }
            search_from = pdi_end;
            let masked: std::borrow::Cow<'_, str> =
                if let Some(inside) = bounded.get(inside_start..inside_end) {
                    if accepted_link_spans
                        .get(span_cursor)
                        .is_some_and(|&(s, _)| s < inside_end)
                    {
                        let mut buf = String::with_capacity(inside.len());
                        let mut cur = inside_start;
                        let mut scan_span = span_cursor;
                        while let Some(&(s, e)) = accepted_link_spans.get(scan_span) {
                            if s >= inside_end {
                                break;
                            }
                            if e > cur {
                                let mask_start = s.max(cur);
                                if let Some(prefix) = bounded.get(cur..mask_start) {
                                    buf.push_str(prefix);
                                }
                                buf.push(' ');
                                cur = e.min(inside_end);
                            }
                            if e <= inside_end {
                                scan_span = scan_span.saturating_add(1);
                            } else {
                                break;
                            }
                        }
                        if cur < inside_end
                            && let Some(tail) = bounded.get(cur..inside_end)
                        {
                            buf.push_str(tail);
                        }
                        std::borrow::Cow::Owned(buf)
                    } else {
                        std::borrow::Cow::Borrowed(inside)
                    }
                } else {
                    continue;
                };
            if masked.chars().any(|c| c.is_ascii_alphabetic())
                && let Ok(code) = TransferCode::parse(&masked)
            {
                record(code)?;
            }
        }

        // Scan standalone hyphenated codes across the remaining non-link text
        // so two distinct codes anywhere in the message fail closed as ambiguous.
        let stripped = totaldrop_proto::strip_invisible_format(&bare_input);
        let chars: Vec<char> = stripped
            .chars()
            .map(|c| match c {
                '\u{0660}'..='\u{0669}' => {
                    let offset = u8::try_from((c as u32).saturating_sub(0x0660)).unwrap_or(0);
                    char::from(b'0'.saturating_add(offset))
                }
                '\u{06F0}'..='\u{06F9}' => {
                    let offset = u8::try_from((c as u32).saturating_sub(0x06F0)).unwrap_or(0);
                    char::from(b'0'.saturating_add(offset))
                }
                other => other,
            })
            .collect();
        let glued = |at: Option<usize>| {
            at.and_then(|i| chars.get(i))
                .is_some_and(|c| c.is_alphanumeric() || *c == '-')
        };
        let run_end = |from: usize, pred: fn(&char) -> bool| {
            chars
                .get(from..)
                .and_then(|tail| tail.iter().position(|c| !pred(c)))
                .map_or(chars.len(), |n| from.saturating_add(n))
        };
        for (start, c) in chars.iter().enumerate() {
            if !c.is_ascii_digit() || glued(start.checked_sub(1)) {
                continue;
            }
            let mut end = run_end(start, char::is_ascii_digit);
            let mut words = 0usize;
            while chars.get(end) == Some(&'-') {
                let word = end.saturating_add(1);
                let word_end = run_end(word, char::is_ascii_alphabetic);
                if word_end == word {
                    break;
                }
                words = words.saturating_add(1);
                end = word_end;
            }
            if !(2..=3).contains(&words) || glued(Some(end)) {
                continue;
            }
            let candidate: String = chars.get(start..end).unwrap_or_default().iter().collect();
            if let Ok(code) = TransferCode::parse(&candidate) {
                record(code)?;
            }
        }

        let code = unique.ok_or(UriValidationError::NoCodeFoundInText)?;
        Ok(Self::from_proto(&code))
    }

    /// Returns `true` when this code uses the 3-word stronger mode (~33 bits
    /// of secret entropy instead of ~22 bits).
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        self.word_count >= 3
    }
}

/// Returns up to `limit` BIP-39 English transfer code words starting with
/// `prefix` (case-insensitive ASCII letters only), matching Linux desktop
/// autocomplete behavior.
///
/// Empty, non-ASCII-letter, or zero-limit inputs return an empty vector.
#[must_use]
pub fn code_word_completions(prefix: &str, limit: usize) -> Vec<&'static str> {
    if limit == 0 {
        return Vec::new();
    }
    let trimmed = prefix.trim();
    if trimmed.is_empty() || trimmed.chars().any(|c| !c.is_ascii_alphabetic()) {
        return Vec::new();
    }
    let normalized = trimmed.to_ascii_lowercase();
    (0..2048u16)
        .filter_map(totaldrop_proto::english_word)
        .filter(|word| word.starts_with(&normalized))
        .take(limit)
        .collect()
}

fn starts_with_ascii_ignore_case(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
}

fn has_activation_scheme_prefix(trimmed: &str) -> bool {
    starts_with_ascii_ignore_case(trimmed, "totaldrop:")
        || starts_with_ascii_ignore_case(trimmed, "https://")
        || starts_with_ascii_ignore_case(trimmed, "http://")
}

/// Returns `true` when `raw` starts with a recognized activation URI scheme
/// (`totaldrop:`, `https://`, or `http://`, ASCII case-insensitive) after
/// stripping invisible Unicode format characters and outer whitespace.
pub(crate) fn looks_like_activation_uri(raw: &str) -> bool {
    let stripped = totaldrop_proto::strip_invisible_format(raw);
    has_activation_scheme_prefix(stripped.trim())
}

/// Strips invisible Unicode format characters and outer whitespace, then
/// normalizes the ASCII casing of known TotalDrop URI scheme/host prefixes
/// (`totaldrop://r/`, `totaldrop:`, `https://totaldrop.app/r#`,
/// `http://totaldrop.app/r#`) before delegating to `TransferCode::from_link`.
fn normalize_activation_prefix(raw: &str) -> String {
    let stripped = totaldrop_proto::strip_invisible_format(raw);
    let trimmed = stripped.trim();

    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "https://totaldrop.app")
        && let Some(after_r) = rest.strip_prefix("/r#")
    {
        return format!("https://totaldrop.app/r#{after_r}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "http://totaldrop.app")
        && let Some(after_r) = rest.strip_prefix("/r#")
    {
        return format!("http://totaldrop.app/r#{after_r}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "totaldrop://r/") {
        return format!("totaldrop://r/{rest}");
    }
    if let Some(rest) = strip_ascii_prefix_ignore_case(trimmed, "totaldrop:") {
        return format!("totaldrop:{rest}");
    }

    trimmed.to_owned()
}

fn is_stripped_format_char(c: char) -> bool {
    let mut buf = [0u8; 4];
    totaldrop_proto::strip_invisible_format(c.encode_utf8(&mut buf)).is_empty()
}

fn strip_ascii_prefix_ignore_case<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    let head = text.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        text.get(prefix.len()..)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier5_activation_uri_normalizes_ascii_scheme_and_host_casing() {
        let valid_cases = [
            "TOTALDROP://r/7-harbor-rocket",
            "TOTALDROP://R/7-harbor-rocket",
            "TotalDrop:7-harbor-rocket",
            "HTTPS://TOTALDROP.APP/r#7-harbor-rocket",
            "HTTP://TOTALDROP.APP/r#7-harbor-rocket",
            "\u{2068}TOTALDROP://r/7-harbor-rocket\u{2069}",
            "  \u{2068}HTTP://TotalDrop.App/r#7-harbor-rocket\u{2069}  ",
        ];
        for raw in valid_cases {
            let from_uri = ValidatedCode::from_activation_uri(raw);
            assert!(
                from_uri.is_ok(),
                "from_activation_uri rejected valid cased URI {raw:?}: {from_uri:?}"
            );
            assert_eq!(
                from_uri.as_ref().map(|c| c.display_english.as_str()),
                Ok("7-harbor-rocket")
            );

            let from_user = ValidatedCode::from_user_input(raw);
            assert!(
                from_user.is_ok(),
                "from_user_input rejected valid cased URI {raw:?}: {from_user:?}"
            );
            assert_eq!(
                from_user.as_ref().map(|c| c.display_english.as_str()),
                Ok("7-harbor-rocket")
            );
        }

        // Uppercase scheme with invalid payload must report InvalidActivationLink (not BadNameplate).
        assert_eq!(
            ValidatedCode::from_user_input("TOTALDROP://r/not-valid"),
            Err(UriValidationError::InvalidActivationLink)
        );
        assert_eq!(
            ValidatedCode::from_activation_uri("TOTALDROP://r/not-valid"),
            Err(UriValidationError::InvalidActivationLink)
        );
        // Untrusted host or wrong case path `/R#` remains rejected.
        assert_eq!(
            ValidatedCode::from_activation_uri("HTTPS://EVIL.EXAMPLE/r#7-harbor-rocket"),
            Err(UriValidationError::InvalidActivationLink)
        );
        assert_eq!(
            ValidatedCode::from_activation_uri("HTTPS://TOTALDROP.APP/R#7-harbor-rocket"),
            Err(UriValidationError::InvalidActivationLink)
        );

        // Clipboard extraction also handles uppercase scheme/host links.
        let clip = ValidatedCode::from_clipboard_text(
            "Download via HTTP://TOTALDROP.APP/r#7-harbor-rocket now.",
        );
        assert_eq!(
            clip.as_ref().map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );
    }

    #[test]
    fn clipboard_accepts_percent_encoded_link_without_false_bare_conflict() {
        let single = ValidatedCode::from_clipboard_text("Code: totaldrop://r/%37-harbor-rocket");
        assert_eq!(
            single.as_ref().map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );

        // A genuinely separate second code still fails closed as ambiguous.
        let ambiguous = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%37-harbor-rocket or 9-harbor-rocket",
        );
        assert_eq!(ambiguous, Err(UriValidationError::NoCodeFoundInText));
    }

    #[test]
    fn clipboard_boundary_treats_stripped_format_chars_as_transparent() {
        const CAP: usize = 256 * 1024;
        let prefix_code = "7-harbor-rocket";
        let pad_len = CAP.saturating_sub(prefix_code.len());

        // Split right before U+200B followed by `-able`: must discard truncated 2-word candidate.
        let mut cut_format = " ".repeat(pad_len.saturating_sub(1));
        cut_format.insert(0, 'x');
        cut_format.push_str(prefix_code);
        cut_format.push_str("\u{200B}-able");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&cut_format),
            Err(UriValidationError::NoCodeFoundInText)
        );

        // Unbounded run of stripped format chars past cap fails closed.
        let mut long_format = " ".repeat(pad_len.saturating_sub(1));
        long_format.insert(0, 'x');
        long_format.push_str(prefix_code);
        for _ in 0..80 {
            long_format.push('\u{200B}');
        }
        long_format.push_str(" tail");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&long_format),
            Err(UriValidationError::NoCodeFoundInText)
        );

        // Complete code followed by whitespace at the cap remains accepted.
        let mut complete = " ".repeat(pad_len.saturating_sub(1));
        complete.insert(0, 'x');
        complete.push_str(prefix_code);
        complete.push_str(" trailing text");
        let parsed = ValidatedCode::from_clipboard_text(&complete);
        assert_eq!(
            parsed.as_ref().map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );
    }

    #[test]
    fn clipboard_boundary_treats_percent_escape_as_continuation() {
        const CAP: usize = 256 * 1024;
        let prefix_link = "totaldrop://r/7-harbor-rocket";
        let pad_len = CAP.saturating_sub(prefix_link.len());

        let mut cut_pct = " ".repeat(pad_len.saturating_sub(1));
        cut_pct.insert(0, 'x');
        cut_pct.push_str(prefix_link);
        cut_pct.push_str("%2Dable");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&cut_pct),
            Err(UriValidationError::NoCodeFoundInText)
        );

        let mut complete_link = " ".repeat(pad_len.saturating_sub(1));
        complete_link.insert(0, 'x');
        complete_link.push_str(prefix_link);
        complete_link.push_str(" ok");
        let parsed = ValidatedCode::from_clipboard_text(&complete_link);
        assert_eq!(
            parsed.as_ref().map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );
    }

    #[test]
    fn clipboard_excludes_accepted_links_from_isolated_spans() {
        let single = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%\u{2068}37-harbor-rocket\u{2069}",
        );
        assert_eq!(
            single.as_ref().map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );

        let ambiguous = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%\u{2068}37-harbor-rocket\u{2069} \u{2068}8-castle-forest\u{2069}",
        );
        assert_eq!(ambiguous, Err(UriValidationError::NoCodeFoundInText));

        let trailing_fsi = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/7-harbor-rocket\u{2068} 8 castle forest\u{2069}",
        );
        assert_eq!(trailing_fsi, Err(UriValidationError::NoCodeFoundInText));

        let link_then_fsi = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%\u{2068}37-harbor-rocket \u{2068}8 castle forest\u{2069}",
        );
        assert_eq!(link_then_fsi, Err(UriValidationError::NoCodeFoundInText));

        let partial_overlap_space = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%\u{2068}37-harbor-rocket \u{2069}",
        );
        assert_eq!(
            partial_overlap_space
                .as_ref()
                .map(|c| c.display_english.as_str()),
            Ok("7-harbor-rocket")
        );

        let partial_overlap_trailing_code = ValidatedCode::from_clipboard_text(
            "Code: totaldrop://r/%\u{2068}37-harbor-rocket 8-harbor-rocket\u{2069}",
        );
        assert_eq!(
            partial_overlap_trailing_code,
            Err(UriValidationError::NoCodeFoundInText)
        );
    }

    #[test]
    fn clipboard_boundary_preserves_complete_punct_delimited_code_and_drops_split_uri() {
        const CAP: usize = 256 * 1024;
        let first = "7-harbor-rocket ";
        let tail = "8-harbor-rocket!junk";
        let pad_len = CAP.saturating_sub(first.len()).saturating_sub(tail.len());
        let mut two_codes = String::with_capacity(CAP + 8);
        two_codes.push_str(first);
        two_codes.push_str(&" ".repeat(pad_len));
        two_codes.push_str(tail);
        two_codes.push_str("more");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&two_codes),
            Err(UriValidationError::NoCodeFoundInText)
        );

        let uri_tail = "totaldrop://r/8-harbor-rocket!junk";
        let uri_pad_len = CAP
            .saturating_sub(first.len())
            .saturating_sub(uri_tail.len());
        let mut two_uri_codes = String::with_capacity(CAP + 8);
        two_uri_codes.push_str(first);
        two_uri_codes.push_str(&" ".repeat(uri_pad_len));
        two_uri_codes.push_str(uri_tail);
        two_uri_codes.push_str("more");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&two_uri_codes),
            Err(UriValidationError::NoCodeFoundInText)
        );

        let split_uri = "totaldrop://r/7-harbor-rocket%2";
        let mut cut_uri = String::with_capacity(CAP + 8);
        cut_uri.push('x');
        cut_uri.push_str(&" ".repeat(CAP.saturating_sub(split_uri.len()).saturating_sub(1)));
        cut_uri.push_str(split_uri);
        cut_uri.push_str("Dable");
        assert_eq!(
            ValidatedCode::from_clipboard_text(&cut_uri),
            Err(UriValidationError::NoCodeFoundInText)
        );
    }

    #[test]
    fn code_word_completions_rejects_kelvin_sign_before_lowercasing() {
        assert!(code_word_completions("\u{212A}", 4).is_empty());
        assert!(!code_word_completions("K", 4).is_empty());
    }
}
