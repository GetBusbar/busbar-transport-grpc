// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for the gRPC layer's bytes: the frame check, statuses, `grpc-message` and `grpc-timeout`.

use crate::msg::*;

/// `payload` in its length-prefixed form.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(PREFIX + payload.len());
    out.extend_from_slice(&prefix(payload.len()).expect("a test payload is short"));
    out.extend_from_slice(payload);
    out
}

#[test]
fn an_empty_payload_is_still_a_five_byte_frame() {
    assert_eq!(frame(b""), vec![0, 0, 0, 0, 0]);
}

#[test]
fn a_frame_carries_a_big_endian_length_before_the_payload() {
    let payload = vec![7u8; 258];
    let f = frame(&payload);
    assert_eq!(&f[..5], &[0, 0, 0, 1, 2]);
    assert_eq!(&f[5..], payload.as_slice());
    assert_eq!(f.len(), PREFIX + 258);
}

#[test]
fn a_payload_past_u32_max_has_no_prefix() {
    assert!(prefix(u32::MAX as usize).is_some());
    #[cfg(target_pointer_width = "64")]
    assert!(prefix(u32::MAX as usize + 1).is_none());
}

#[test]
fn several_messages_in_one_push_pass_the_check() {
    let mut check = FrameCheck::new(64);
    let mut wire = frame(b"one");
    wire.extend(frame(b""));
    wire.extend(frame(b"three"));
    assert_eq!(check.push(&wire), Ok(()));
    assert!(check.at_boundary());
    assert_eq!(check.end(), Ok(()));
}

#[test]
fn a_message_split_across_pushes_passes_at_every_cut() {
    let wire = frame(b"a message that arrives in pieces");
    for cut in 0..=wire.len() {
        let mut check = FrameCheck::new(64);
        assert_eq!(check.push(&wire[..cut]), Ok(()), "cut {cut}");
        assert_eq!(check.push(&wire[cut..]), Ok(()), "cut {cut}");
        assert_eq!(check.end(), Ok(()), "cut {cut}");
    }
}

#[test]
fn a_prefix_split_byte_by_byte_is_read() {
    let wire = frame(b"xyz");
    let mut check = FrameCheck::new(64);
    for b in &wire {
        assert_eq!(check.push(std::slice::from_ref(b)), Ok(()));
    }
    assert_eq!(check.end(), Ok(()));
}

#[test]
fn a_compressed_flag_is_refused() {
    let mut check = FrameCheck::new(64);
    assert_eq!(check.push(&[1, 0, 0, 0, 1, 9]), Err(Bad::Compressed));
    assert_eq!(Bad::Compressed.status(), INTERNAL);
}

#[test]
fn invalid_compression_flags_are_not_reported_as_compression() {
    for flag in [2, 128, 255] {
        let mut check = FrameCheck::new(8);
        assert_eq!(check.push(&[flag, 0, 0, 0, 0]), Err(Bad::InvalidFlag(flag)));
    }
}

#[test]
fn an_oversize_length_is_refused_before_the_body_arrives() {
    let mut check = FrameCheck::new(16);
    assert_eq!(check.push(&[0, 0, 0, 1, 0]), Err(Bad::TooLarge(256, 16)));
    assert_eq!(Bad::TooLarge(256, 16).status(), RESOURCE_EXHAUSTED);
    // A message at the limit is taken.
    let mut check = FrameCheck::new(16);
    assert_eq!(check.push(&frame(&[0; 16])), Ok(()));
}

#[test]
fn a_stream_that_ends_inside_a_message_is_truncated() {
    let wire = frame(b"cut short");
    for keep in [1, PREFIX - 1, PREFIX, wire.len() - 1] {
        let mut check = FrameCheck::new(64);
        assert_eq!(check.push(&wire[..keep]), Ok(()));
        assert!(!check.at_boundary());
        assert_eq!(check.end(), Err(Bad::Truncated), "after {keep} bytes");
    }
}

#[test]
fn a_stream_that_ends_between_messages_is_clean() {
    let mut check = FrameCheck::new(64);
    assert_eq!(check.end(), Ok(()));
    check.push(&frame(b"a")).unwrap();
    assert_eq!(check.end(), Ok(()));
}

#[test]
fn a_failed_check_holds_its_answer_for_every_later_push() {
    let mut check = FrameCheck::new(8);
    assert_eq!(check.push(&[1, 0, 0, 0, 0]), Err(Bad::Compressed));
    assert_eq!(check.push(&frame(b"ok")), Err(Bad::Compressed));
    assert_eq!(check.end(), Err(Bad::Compressed));
}

#[test]
fn a_big_message_passes_in_constant_memory() {
    // The check holds a prefix and a count, never the message: 8 MiB in 64 KiB pushes.
    let mut check = FrameCheck::new(usize::MAX);
    let mut head = prefix(8 << 20).unwrap().to_vec();
    head.extend(vec![0u8; 65_536 - PREFIX]);
    check.push(&head).unwrap();
    let chunk = vec![0u8; 65_536];
    for _ in 0..127 {
        check.push(&chunk).unwrap();
    }
    check.push(&[0u8; PREFIX]).unwrap();
    assert!(check.at_boundary());
}

#[test]
fn an_http_status_maps_to_its_grpc_status() {
    assert_eq!(status_of_http(400), INTERNAL);
    assert_eq!(status_of_http(401), UNAUTHENTICATED);
    assert_eq!(status_of_http(403), PERMISSION_DENIED);
    assert_eq!(status_of_http(404), UNIMPLEMENTED);
    for code in [429, 502, 503, 504] {
        assert_eq!(status_of_http(code), UNAVAILABLE, "{code}");
    }
    assert_eq!(status_of_http(500), UNKNOWN);
    assert_eq!(status_of_http(200), UNKNOWN);
}

#[test]
fn a_grpc_status_is_read_within_the_canonical_range() {
    assert_eq!(parse_status(b"0"), OK);
    assert_eq!(parse_status(b"16"), 16);
    assert_eq!(parse_status(b" 5 "), 5);
}

#[test]
fn an_out_of_range_or_unreadable_grpc_status_is_unknown() {
    assert_eq!(parse_status(b"17"), UNKNOWN);
    assert_eq!(parse_status(b"x"), UNKNOWN);
    assert_eq!(parse_status(b""), UNKNOWN);
    assert_eq!(parse_status(&[0xff]), UNKNOWN);
}

#[test]
fn a_percent_escape_is_decoded() {
    assert_eq!(decode_message(b"a%20b"), b"a b");
    assert_eq!(decode_message(b"%20"), b" ");
    assert_eq!(decode_message(b"%C3%A9"), "é".as_bytes());

    assert_eq!(decode_message(b"a%+fb"), b"a%+fb");
}

#[test]
fn a_malformed_or_cut_escape_stays_as_sent() {
    assert_eq!(decode_message(b"%zz"), b"%zz");
    assert_eq!(decode_message(b"ab%4"), b"ab%4");
    assert_eq!(decode_message(b"%"), b"%");
}

#[test]
fn encoding_escapes_controls_percent_space_and_non_ascii() {
    assert_eq!(encode_status_message(b"plain text"), "plain%20text");
    assert_eq!(encode_status_message(b"a\r\nb"), "a%0D%0Ab");
    assert_eq!(encode_status_message(b"100%"), "100%25");
    assert_eq!(encode_status_message("é".as_bytes()), "%C3%A9");
    assert_eq!(encode_status_message(&[0x7f]), "%7F");
}

#[test]
fn an_encoded_message_decodes_back_to_the_original() {
    let text = "bad \"req\": 100% \u{1F600} é\r\n\t\0".as_bytes();
    assert_eq!(decode_message(encode_status_message(text).as_bytes()), text);
}

#[test]
fn a_frame_failure_message_encodes_its_diagnostic_text() {
    for (bad, text) in [
        (
            Bad::Compressed,
            "a message is compressed and no compression was agreed",
        ),
        (Bad::InvalidFlag(255), "invalid gRPC compression flag: 255"),
        (
            Bad::Encoding("bad %\r\né".to_owned()),
            "the message encoding `bad %\r\né` is not supported: this server takes identity",
        ),
        (
            Bad::TooLarge(256, 16),
            "the message is 256 bytes, over the limit of 16 bytes (limits.request_body_max_bytes)",
        ),
        (Bad::Truncated, "the stream ended inside a message"),
    ] {
        let encoded = bad.encoded_message();
        assert!(encoded.is_ascii());
        assert!(!encoded.bytes().any(|byte| byte.is_ascii_control()));
        assert_eq!(decode_message(encoded.as_bytes()), text.as_bytes());
    }
}

#[test]
fn a_refusal_message_preserves_the_neutral_http_status() {
    assert_eq!(refusal_message(413), "busbar answered HTTP 413");
    assert_eq!(refusal_message(429), "busbar answered HTTP 429");
    assert_eq!(refusal_message(503), "busbar answered HTTP 503");
}

#[test]
fn a_grpc_content_type_is_recognised_with_or_without_a_suffix() {
    assert!(is_grpc_content_type(b"application/grpc"));
    assert!(is_grpc_content_type(b"application/grpc+proto"));
    assert!(is_grpc_content_type(b"application/grpc;charset=x"));
    assert!(is_grpc_content_type(b"Application/GRPC"));
}

#[test]
fn a_look_alike_content_type_is_not_grpc() {
    assert!(!is_grpc_content_type(b"application/grpcx"));
    assert!(!is_grpc_content_type(b"application/json"));
    assert!(!is_grpc_content_type(b"application/grp"));
    assert!(!is_grpc_content_type(b""));
}

#[test]
fn message_text_cuts_on_a_characters_edge() {
    let with = |n: usize, tail: &[u8]| {
        let mut v = vec![b'a'; n];
        v.extend_from_slice(tail);
        message_text(&v)
    };
    // A two-byte character that would cross the bound is dropped whole.
    let out = with(MESSAGE_TEXT_MAX - 1, "é".as_bytes());
    assert_eq!(out.len(), MESSAGE_TEXT_MAX - 1);
    let text = String::from_utf8(out).expect("valid UTF-8");
    assert!(text.bytes().all(|b| b == b'a'), "no U+FFFD tail");
    // An ESC expands to `\u{1b}` (6 bytes): it crosses the bound, so none of it is written.
    let out = with(MESSAGE_TEXT_MAX - 3, &[0x1b]);
    assert_eq!(out, vec![b'a'; MESSAGE_TEXT_MAX - 3]);
    // A bound already met by ASCII drops the next character whole.
    let out = with(MESSAGE_TEXT_MAX, "é".as_bytes());
    assert_eq!(out, vec![b'a'; MESSAGE_TEXT_MAX]);
    // A character that fits exactly stays.
    let out = with(MESSAGE_TEXT_MAX - 2, "é".as_bytes());
    assert_eq!(out.len(), MESSAGE_TEXT_MAX);
    assert!(out.ends_with("é".as_bytes()));
}

#[test]
fn diagnostic_messages_escape_bidi_and_unicode_line_separators() {
    for text in ["\u{202e}", "\u{2028}", "\u{2029}", "\u{2066}"] {
        let escaped = message_text(text.as_bytes());
        assert!(escaped.is_ascii());
        assert!(escaped.starts_with(b"\\u{"));
    }
}

#[test]
fn status_signs_never_turn_a_malformed_status_into_success() {
    for value in [b"+0".as_slice(), b"+00", b"-0", b"00", b"013"] {
        assert_eq!(parse_status(value), UNKNOWN);
    }
    assert_eq!(parse_status(b"0"), OK);
}

#[test]
fn grpc_timeouts_parse_all_units_and_saturate_the_host_clock() {
    for (value, want) in [
        (b"1H".as_slice(), 3_600_000_000_000),
        (b"1M", 60_000_000_000),
        (b"1S", 1_000_000_000),
        (b"1m", 1_000_000),
        (b"1u", 1_000),
        (b"1n", 1),
        (b"0n", 0),
        (b"99999999H", u64::MAX),
    ] {
        assert_eq!(timeout_ns(value), Ok(want));
    }
    for value in [
        b"".as_slice(),
        b"S",
        b"1",
        b"1s",
        b"+1S",
        b"1.0S",
        b"100000000n",
        b" 1S",
        b"1S ",
    ] {
        assert!(timeout_ns(value).is_err(), "{value:?}");
    }
}

#[test]
fn grpc_timeout_defaults_floor_to_the_finest_wire_unit_without_extending_the_budget() {
    for (remaining, expected) in [
        (0, "0n"),
        (1, "1n"),
        (99_999_999, "99999999n"),
        (100_000_001, "100000u"),
        (100_000_000_001, "100000m"),
        (100_000_000_000_001, "100000S"),
        (100_000_000_000_000_001, "1666666M"),
        (u64::MAX, "5124095H"),
    ] {
        let encoded = timeout_value(remaining);
        assert_eq!(encoded, expected);
        assert!(timeout_ns(encoded.as_bytes()).unwrap() <= remaining);
    }
}
