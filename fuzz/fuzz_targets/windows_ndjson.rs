#![no_main]
// SPDX-FileCopyrightText: 2026 The TotalDrop Contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//
//! Windows NDJSON view-model stream codec and `totaldrop_core::relay::check_url`
//! policy invariants: panic-freedom on arbitrary UTF-8 streams, single-line and
//! multi-variant batch round-trip idempotence, CRLF/blank-line tolerance, and
//! strict rejection of `@` userinfo, empty authorities, and non-loopback `ws://`.

use libfuzzer_sys::fuzz_target;
use totaldrop_core::relay::check_url;
use totaldrop_l10n::{Arg, is_hidden, reveal_controls};
use totaldrop_windows_bridge::{
    ActivationError, BridgeNetworkConfig, LocalizedTransferError, RegionalPercent, RouterDecision,
    ScreenTarget, TransferViewEvent, ValidatedCode, WinUiBridgeMessage, WinUiFlowDirection,
    WindowsLocalizer, WindowsSelectionPath, decode_ndjson_stream, encode_ndjson_batch,
    explorer_send_verb, sanitize_peer_text,
};

const SYNTHESIS_LIMIT: usize = 8_192;
const URL_MUTATION_LIMIT: usize = 4_096;

fuzz_target!(|data: &[u8]| {
    // 1. Empty batch invariants.
    assert_eq!(encode_ndjson_batch(&[]), Ok(String::new()));
    assert_eq!(decode_ndjson_stream(""), Ok(Vec::new()));

    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    // 2. Arbitrary NDJSON stream decoding and round-trip idempotence.
    if let Ok(batch) = decode_ndjson_stream(s) {
        let encoded = encode_ndjson_batch(&batch).expect("decoded NDJSON batch must encode");
        if batch.is_empty() {
            assert!(encoded.is_empty());
        } else {
            assert_eq!(encoded.lines().count(), batch.len());
            assert!(encoded.ends_with('\n'));
        }
        let round_tripped =
            decode_ndjson_stream(&encoded).expect("encoded NDJSON batch must decode");
        assert_eq!(round_tripped, batch);
        assert_eq!(encode_ndjson_batch(&round_tripped), Ok(encoded.clone()));

        let with_crlf = format!("\r\n  \n{}\r\n\t\n", encoded.replace('\n', "\r\n\n"));
        assert_eq!(decode_ndjson_stream(&with_crlf), Ok(batch));
    }

    // 3. Single-line NDJSON parser invariants.
    let trimmed = s.trim_end_matches(['\r', '\n']);
    let line_res = WinUiBridgeMessage::from_ndjson_line(s);
    if trimmed.is_empty() || trimmed.contains('\n') || trimmed.contains('\r') {
        assert!(matches!(line_res, Err(ActivationError::InvalidJson(_))));
    }
    if let Ok(msg) = line_res {
        let encoded = msg
            .to_ndjson_line()
            .expect("decoded WinUiBridgeMessage must encode");
        assert!(encoded.ends_with('\n'));
        let body = encoded.strip_suffix('\n').expect("trailing LF");
        assert!(!body.contains('\n') && !body.contains('\r'));
        assert_eq!(
            WinUiBridgeMessage::from_ndjson_line(&encoded),
            Ok(msg.clone())
        );
        assert_eq!(decode_ndjson_stream(&encoded), Ok(vec![msg]));
    }

    // 4. Structured multi-variant synthesis covering all 5 `WinUiBridgeMessage`
    //    variants with arbitrary UTF-8 payloads (including raw newlines/quotes/Bidi).
    if s.len() <= SYNTHESIS_LIMIT {
        let batch = synthesize_all_variants(s, data);
        let encoded = encode_ndjson_batch(&batch).expect("synthesized batch must encode");
        assert_eq!(encoded.lines().count(), batch.len());
        assert!(encoded.ends_with('\n'));
        assert_eq!(decode_ndjson_stream(&encoded), Ok(batch.clone()));
        assert_eq!(encode_ndjson_batch(&batch), Ok(encoded.clone()));
        let with_crlf = format!("\r\n\n{}\r\n  \n", encoded.replace('\n', "\r\n\n"));
        assert_eq!(decode_ndjson_stream(&with_crlf), Ok(batch));
    }

    // 5. Real `WindowsLocalizer::format_message` & `explorer_send_verb` checks
    //    using embedded catalog keys (`sendDoneBody`, `sendShareText`).
    let tags: Vec<&str> = s.split([',', ';']).take(8).collect();
    let verb = explorer_send_verb(&tags);
    assert!(!verb.title.trim().is_empty());
    let localizer = WindowsLocalizer::new(&tags, tags.first().copied());
    let count = u64::from(data.first().copied().unwrap_or(0));
    let done_body = localizer
        .format_message("sendDoneBody", &[("count", Arg::Count(count))])
        .expect("embedded catalog key `sendDoneBody` must resolve");
    assert!(
        !done_body.chars().any(is_hidden),
        "sendDoneBody output must not contain hidden/Bidi controls: {done_body:?}"
    );
    let safe_code = reveal_controls(s.get(..floor_char_boundary(s, 128)).unwrap_or(""));
    let share_text = localizer
        .format_message("sendShareText", &[("code", Arg::Text(&safe_code))])
        .expect("embedded catalog key `sendShareText` must resolve");
    assert!(
        !share_text
            .chars()
            .any(|c| c != '\u{2068}' && c != '\u{2069}' && is_hidden(c)),
        "sendShareText output must not contain disallowed hidden/Bidi controls: {share_text:?}"
    );

    // 6. `totaldrop_core::relay::check_url` & `BridgeNetworkConfig::is_valid_rendezvous_url`
    //    security policy invariants.
    check_url_invariants(s);
});

fn synthesize_all_variants(s: &str, raw: &[u8]) -> Vec<WinUiBridgeMessage> {
    let b0 = raw.first().copied().unwrap_or(0);
    let b1 = raw.get(1).copied().unwrap_or(1);
    let flag = (b0 & 1) != 0;
    let pid = if flag { Some(u32::from(b1) + 1) } else { None };
    let screen = match b0 & 3 {
        0 => ScreenTarget::Send,
        1 => ScreenTarget::Clipboard,
        2 => ScreenTarget::Receive,
        _ => ScreenTarget::Settings,
    };

    let split_idx = floor_char_boundary(s, s.len() / 2);
    let (part_a, part_b) = s.split_at(split_idx);

    // Populate all 109 fields of `WindowsUiBundle` from the real localizer and
    // mutate representative string/bool/enum fields with arbitrary fuzz input.
    let mut bundle = WindowsLocalizer::new(["en-US"], Some("en-US")).ui_bundle("0.2.0-beta.5");
    bundle.language_tag = part_a.to_owned();
    bundle.region_tag = part_b.to_owned();
    bundle.flow_direction = if flag {
        WinUiFlowDirection::RightToLeft
    } else {
        WinUiFlowDirection::LeftToRight
    };
    bundle.has_draft_translations = flag;
    bundle.explorer_send_with = s.to_owned();
    bundle.app_tagline = part_a.to_owned();
    bundle.send_title = part_b.to_owned();
    bundle.send_add_files = s.to_owned();
    bundle.receive_title = part_a.to_owned();
    bundle.settings_title = part_b.to_owned();
    bundle.keep_awake_reason = s.to_owned();
    bundle.version_label = part_a.to_owned();

    let mut batch = vec![
        WinUiBridgeMessage::UiBundleReady(Box::new(bundle)),
        WinUiBridgeMessage::RouteDecision(RouterDecision::RejectBusy {
            localized_banner: s.to_owned(),
        }),
        WinUiBridgeMessage::RouteDecision(RouterDecision::SwitchScreen {
            screen,
            initiator_pid: pid,
        }),
        WinUiBridgeMessage::RouteDecision(RouterDecision::NavigateSendText {
            raw_text: s.to_owned(),
            sanitized_preview: sanitize_peer_text(s),
            initiator_pid: pid,
        }),
        WinUiBridgeMessage::TransferEvent(TransferViewEvent::Waiting {
            caption: s.to_owned(),
        }),
        WinUiBridgeMessage::TransferEvent(TransferViewEvent::Connected {
            verification_words: vec![part_a.to_owned(), part_b.to_owned()],
            joined_words_ltr: s.to_owned(),
        }),
        WinUiBridgeMessage::TransferEvent(TransferViewEvent::Progress {
            done_bytes: u64::from(b0),
            total_bytes: u64::from(b0) + u64::from(b1),
            formatted_done: part_a.to_owned(),
            formatted_total: part_b.to_owned(),
            percent: RegionalPercent {
                whole: b0 % 101,
                formatted: part_a.to_owned(),
            },
        }),
        WinUiBridgeMessage::TransferFailed(LocalizedTransferError {
            kind: if flag {
                "bad_server".to_owned()
            } else {
                part_a.to_owned()
            },
            l10n_key: if flag {
                "errorBadServer".to_owned()
            } else {
                part_b.to_owned()
            },
            cause: if flag {
                "causeTimedOut".to_owned()
            } else {
                String::new()
            },
            summary: s.to_owned(),
            cause_detail: if flag { Some(part_b.to_owned()) } else { None },
            technical_english: part_a.to_owned(),
        }),
        WinUiBridgeMessage::mark_animation_state(flag, !flag),
        WinUiBridgeMessage::MarkAnimationState {
            animate: flag,
            hex_light: part_a.to_owned(),
            hex_dark: part_b.to_owned(),
            cycle_ms: u32::from(b1) * 100,
        },
    ];

    if let Ok(path) = WindowsSelectionPath::parse(s) {
        batch.push(WinUiBridgeMessage::RouteDecision(
            RouterDecision::NavigateSendFiles {
                paths: vec![path],
                initiator_pid: pid,
            },
        ));
    } else if let Ok(sample_path) = WindowsSelectionPath::parse(r"C:\Users\TotalDrop\sample.bin") {
        batch.push(WinUiBridgeMessage::RouteDecision(
            RouterDecision::NavigateSendFiles {
                paths: vec![sample_path],
                initiator_pid: pid,
            },
        ));
    }

    if let Ok(code) = ValidatedCode::from_user_input(s) {
        batch.push(WinUiBridgeMessage::RouteDecision(
            RouterDecision::NavigateReceiveCode {
                code,
                initiator_pid: pid,
            },
        ));
    } else if let Ok(sample_code) = ValidatedCode::from_user_input("7-harbor-rocket") {
        batch.push(WinUiBridgeMessage::RouteDecision(
            RouterDecision::NavigateReceiveCode {
                code: sample_code,
                initiator_pid: pid,
            },
        ));
    }

    batch
}

fn floor_char_boundary(s: &str, mut index: usize) -> usize {
    if index >= s.len() {
        return s.len();
    }
    while index > 0 && !s.is_char_boundary(index) {
        index -= 1;
    }
    index
}

fn check_url_invariants(s: &str) {
    let bridge_valid = BridgeNetworkConfig::is_valid_rendezvous_url(s);
    if bridge_valid {
        let trimmed = s.trim_matches(' ');
        assert!(
            check_url(trimmed).is_ok(),
            "BridgeNetworkConfig accepted URL rejected by totaldrop_core::relay::check_url: {s:?}"
        );
        assert!(
            s.is_ascii()
                && !s.bytes().any(|b| b < 0x20 || b == 0x7F)
                && !trimmed.is_empty()
                && !trimmed
                    .chars()
                    .any(|c| c.is_ascii_control() || c.is_ascii_whitespace()),
            "BridgeNetworkConfig accepted non-ASCII/control/whitespace URL: {s:?}"
        );
    }

    if check_url(s).is_ok() {
        let after_scheme = if let Some(rest) = s.strip_prefix("wss://") {
            rest
        } else if let Some(rest) = s.strip_prefix("ws://") {
            rest
        } else {
            panic!("relay::check_url accepted non-ws(s) scheme: {s:?}");
        };
        let authority = after_scheme.split(['/', '?', '#']).next().unwrap_or("");
        assert!(
            !authority.is_empty(),
            "relay::check_url accepted empty authority: {s:?}"
        );
        assert!(
            !authority.contains('@'),
            "relay::check_url accepted '@' userinfo in authority: {s:?}"
        );
        if s.starts_with("ws://") {
            let host = if authority.starts_with('[') {
                authority
                    .find(']')
                    .map_or(authority, |end| &authority[..=end])
            } else {
                authority.split(':').next().unwrap_or("")
            };
            assert!(
                matches!(host, "localhost" | "127.0.0.1" | "[::1]"),
                "relay::check_url accepted non-loopback ws:// host {host:?} in {s:?}"
            );
        }
    }

    if s.len() <= URL_MUTATION_LIMIT {
        for rejected in [
            format!("wss://user@{s}"),
            format!("ws://localhost@{s}"),
            format!("ws://127.0.0.1:4000@{s}"),
            format!("wss:///{s}"),
            format!("ws:///{s}"),
            format!("ws://example.com/{s}"),
            format!("http://{s}"),
            format!("https://{s}"),
            format!("WSS://{s}"),
            format!("WS://127.0.0.1:4000/{s}"),
        ] {
            assert!(
                check_url(&rejected).is_err(),
                "relay::check_url failed to reject adversarial URL: {rejected:?}"
            );
            assert!(
                !BridgeNetworkConfig::is_valid_rendezvous_url(&rejected),
                "BridgeNetworkConfig failed to reject adversarial URL: {rejected:?}"
            );
        }
    }

    // `crates/totaldrop-core/src/rendezvous.rs:51` intentionally restricts
    // unencrypted `ws://` strictly to literal `localhost`, `127.0.0.1`,
    // `[::1]` / `::1` (not arbitrary `127.0.0.0/8` addresses like `127.0.0.2`).
    for rejected in [
        "wss://",
        "ws://",
        "ws://:8080",
        "ws://127.0.0.2",
        "ws://localhost.evil.com",
        "wss://example.test/\u{202E}evil",
        "wss://example.test/a b",
    ] {
        assert!(!BridgeNetworkConfig::is_valid_rendezvous_url(rejected));
    }
    for accepted in [
        "wss://rendezvous.totaldrop.app",
        "ws://localhost:4000",
        "ws://127.0.0.1:4000",
        "ws://[::1]:8080",
    ] {
        assert!(check_url(accepted).is_ok());
        assert!(BridgeNetworkConfig::is_valid_rendezvous_url(accepted));
    }
}
