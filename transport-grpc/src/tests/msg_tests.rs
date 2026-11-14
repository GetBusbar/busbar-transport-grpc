// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for the gRPC layer's bytes: framing, statuses, `grpc-message` and the head block.

use super::*;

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
fn several_messages_in_one_push_come_out_in_order() {
    let mut m = Messages::new(64);
    let mut wire = frame(b"one");
    wire.extend(frame(b""));
    wire.extend(frame(b"three"));
    let out = m.push(&wire).unwrap();
    assert_eq!(out.len(), 3);
    assert_eq!(&out[0][..], frame(b"one").as_slice());
    assert_eq!(&out[1][..], frame(b"").as_slice());
    assert_eq!(&out[2][..], frame(b"three").as_slice());
    assert_eq!(m.end(), Ok(()));
}

#[test]
fn a_message_split_across_pushes_comes_out_whole() {
    let mut m = Messages::new(64);
    let wire = frame(b"hello world");
    assert!(m.push(&wire[..3]).unwrap().is_empty());
    assert!(m.push(&wire[3..9]).unwrap().is_empty());
    assert_eq!(m.end(), Err(Bad::Truncated));
    let out = m.push(&wire[9..]).unwrap();
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0][..], wire.as_slice());
    assert_eq!(m.end(), Ok(()));
}

#[test]
fn a_compressed_flag_is_refused() {
    let mut m = Messages::new(64);
    assert_eq!(m.push(&[1, 0, 0, 0, 0]), Err(Bad::Compressed));
}

#[test]
fn an_oversize_length_is_refused_before_the_body_arrives() {
    let mut m = Messages::new(4);
    assert_eq!(m.push(&[0, 0, 0, 0, 5]), Err(Bad::TooLarge(5, 4)));

    let mut ok = Messages::new(4);
    assert_eq!(ok.push(&frame(b"abcd")).unwrap().len(), 1);
}

#[test]
fn a_stream_that_ends_inside_a_message_is_truncated() {
    let mut m = Messages::new(64);
    assert!(m.push(&frame(b"abc")[..6]).unwrap().is_empty());
    assert_eq!(m.end(), Err(Bad::Truncated));
    assert!(Bad::Truncated.to_string().contains("inside a message"));
}

#[test]
fn a_stream_that_ends_between_messages_is_clean() {
    let m = Messages::new(64);
    assert_eq!(m.end(), Ok(()));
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
fn an_incomplete_head_block_is_not_yet_a_head() {
    assert_eq!(read_head(b"", 100), Ok(None));
    assert_eq!(read_head(b"path: /a/B\r\n", 100), Ok(None));
    assert_eq!(read_head(b"path: /a/B\r\n\r", 100), Ok(None));
}

#[test]
fn a_blank_line_alone_is_an_empty_head() {
    let (head, took) = read_head(b"\r\nrest", 100).unwrap().unwrap();
    assert_eq!(head, Head::default());
    assert_eq!(took, 2);
}

#[test]
fn field_names_are_lowercased_and_values_trimmed() {
    let (head, _) = read_head(b"Path:   /a/B \r\nTE : trailers\r\n\r\n", 100)
        .unwrap()
        .unwrap();
    assert_eq!(head.get("path"), Some(&b"/a/B"[..]));
    assert_eq!(head.get("PATH"), Some(&b"/a/B"[..]));
    assert_eq!(head.get("te"), Some(&b"trailers"[..]));
    assert_eq!(head.get("missing"), None);
    assert_eq!(head.fields[0].0, "path");
    assert_eq!(head.content_length, None);
}

#[test]
fn content_length_is_parsed_and_kept_out_of_the_fields() {
    let (head, _) = read_head(b"a: b\r\nContent-Length: 42\r\n\r\n", 100)
        .unwrap()
        .unwrap();
    assert_eq!(head.content_length, Some(42));
    assert_eq!(head.fields.len(), 1);
    assert_eq!(head.get("content-length"), None);
}

#[test]
fn a_bad_content_length_is_an_error() {
    assert!(read_head(b"content-length: many\r\n\r\n", 100).is_err());
    assert!(read_head(b"content-length: -1\r\n\r\n", 100).is_err());
}

#[test]
fn a_head_line_without_a_colon_is_an_error() {
    assert!(read_head(b"nonsense\r\n\r\n", 100).is_err());
}

#[test]
fn a_field_with_no_name_is_an_error() {
    assert!(read_head(b": value\r\n\r\n", 100).is_err());
}

#[test]
fn an_incomplete_block_past_the_ceiling_is_an_error() {
    assert!(read_head(b"a: bbbbbbbbbbbbbbbbbbbb", 8).is_err());
    assert_eq!(read_head(b"a: b", 8), Ok(None));
}

#[test]
fn the_bytes_after_the_head_are_the_messages() {
    let mut wire = b"path: /a/B\r\ncontent-length: 8\r\n\r\n".to_vec();
    let head_len = wire.len();
    wire.extend(frame(b"abc"));
    let (head, took) = read_head(&wire, 100).unwrap().unwrap();
    assert_eq!(took, head_len);
    assert_eq!(head.content_length, Some(8));
    assert_eq!(&wire[took..], frame(b"abc").as_slice());
}

#[test]
fn a_head_renders_fields_then_content_length_then_a_blank_line() {
    let out = render_head(&[("path", b"/a/B"), ("te", b"trailers")], Some(7)).unwrap();
    assert_eq!(
        out,
        b"path: /a/B\r\nte: trailers\r\ncontent-length: 7\r\n\r\n"
    );
    assert_eq!(render_head(&[], None).unwrap(), b"\r\n");
}

#[test]
fn a_caller_content_length_field_is_skipped() {
    let out = render_head(&[("Content-Length", b"99"), ("a", b"b")], None).unwrap();
    assert_eq!(out, b"a: b\r\n\r\n");
    let out = render_head(&[("content-length", b"99")], Some(3)).unwrap();
    assert_eq!(out, b"content-length: 3\r\n\r\n");
}

#[test]
fn a_head_that_could_end_a_line_early_is_refused() {
    assert!(render_head(&[("a", b"x\r\ny: z")], None).is_err());
    assert!(render_head(&[("a", b"x\ny")], None).is_err());
    assert!(render_head(&[("a", b"x\ry")], None).is_err());
    assert!(render_head(&[("a", b"x\0y")], None).is_err());
    assert!(render_head(&[("a\r\nb", b"x")], None).is_err());
    assert!(render_head(&[("a\0b", b"x")], None).is_err());
    assert!(render_head(&[("a:b", b"x")], None).is_err());
    assert!(render_head(&[("", b"x")], None).is_err());
}

#[test]
fn a_rendered_head_reads_back_the_same() {
    let out = render_head(&[("path", b"/a/B"), ("x-k", b"v v")], Some(12)).unwrap();
    let (head, took) = read_head(&out, 1024).unwrap().unwrap();
    assert_eq!(took, out.len());
    assert_eq!(head.content_length, Some(12));
    assert_eq!(
        head.fields,
        vec![
            ("path".to_string(), b"/a/B".to_vec()),
            ("x-k".to_string(), b"v v".to_vec())
        ]
    );
}

#[test]
fn a_refusals_neutral_status_maps_as_predevs_grpc_line_answered_it() {
    for (status, code) in [
        (400, INTERNAL),
        (401, UNAUTHENTICATED),
        (403, PERMISSION_DENIED),
        (404, UNIMPLEMENTED),
        (413, RESOURCE_EXHAUSTED),
        (429, UNAVAILABLE),
        (502, UNAVAILABLE),
        (503, UNAVAILABLE),
        (504, UNAVAILABLE),
        (500, UNKNOWN),
        (418, UNKNOWN),
        (70_000, UNKNOWN),
    ] {
        assert_eq!(status_of_refusal(status), code, "{status}");
    }
    assert_eq!(refusal_message(401), "busbar answered HTTP 401");
}

/// A MESSAGE STREAM THAT FAILED HOLDS NOTHING MORE: once a message is over the ceiling (or
/// compressed), every later push answers the same failure and buffers none of its bytes, through
/// either way in.
#[test]
fn a_failed_message_stream_holds_nothing_more() {
    let mut over = vec![0u8];
    over.extend_from_slice(&100u32.to_be_bytes());
    for first in [over, vec![1, 0, 0, 0, 1, b'z']] {
        let mut m = Messages::new(4);
        let bad = m.push(&first).expect_err("refused");
        for _ in 0..10 {
            assert_eq!(m.push(&[0u8; 1000]), Err(bad.clone()));
            assert_eq!(m.push_bytes(Bytes::from(vec![0u8; 1000])), Err(bad.clone()));
        }
        assert_eq!(m.buf.len(), 0, "nothing held after {bad:?}");
    }
}

/// A PAYLOAD NO LENGTH PREFIX CAN STATE HAS NONE: past `u32::MAX` bytes there is no prefix, never a
/// saturated one that lies about the length and desynchronises the far end's framing.
#[test]
fn a_payload_past_u32_max_has_no_prefix() {
    let past = usize::try_from(u64::from(u32::MAX) + 1).expect("a 64-bit host");
    assert_eq!(prefix(past), None);
    assert_eq!(prefix(u32::MAX as usize), Some([0, 255, 255, 255, 255]));
}

/// A refusal's bytes are a block only where they are one: a block stating `grpc-status` is the
/// close; words (even words naming `grpc-status`, a relayed failure's text) close with the neutral
/// status; a broken block with a `grpc-status:` line is refused in words.
#[test]
fn a_refusals_bytes_are_a_block_only_where_they_are_one() {
    let block = refusal_block(b"grpc-status: 5\r\ngrpc-message: gone\r\n").expect("a block");
    assert_eq!(
        block.and_then(|h| h.get(GRPC_STATUS).map(<[u8]>::to_vec)),
        Some(b"5".to_vec())
    );
    for words in [
        &b"it broke"[..],
        b"the answer ended without a grpc-status",
        b"grpc-status 13",
        b"x-meta: one",
    ] {
        assert_eq!(
            refusal_block(words),
            Ok(None),
            "{:?}",
            String::from_utf8_lossy(words)
        );
    }
    for broken in [
        &b"grpc-status: 5\r\nbroken line\r\n"[..],
        b"content-length: x\r\nGRPC-STATUS : 7\r\n",
    ] {
        assert!(
            refusal_block(broken).is_err(),
            "{:?}",
            String::from_utf8_lossy(broken)
        );
    }
}

/// A COMPLETE HEAD OVER THE CEILING IS REFUSED like an incomplete one, even when it arrives whole.
#[test]
fn a_complete_head_over_the_ceiling_is_refused() {
    let mut head = b"a: ".to_vec();
    head.extend(std::iter::repeat_n(b'x', 200));
    head.extend_from_slice(b"\r\n\r\n");
    assert_eq!(
        read_head(&head, 100),
        Err("the head block is over the ceiling".to_string())
    );
    assert!(read_head(&head, 1000).unwrap().is_some());
}

/// A HEAD'S DEBUG TEXT NEVER CARRIES A VALUE: a dialled head holds the auth's credential lines.
/// RED: the derived `Debug` printed `Bearer s3cret` in clear.
#[test]
fn a_heads_debug_text_names_fields_and_lengths_only() {
    let head = Head {
        fields: vec![("authorization".to_owned(), b"Bearer s3cret".to_vec())],
        content_length: Some(7),
    };
    let text = format!("{head:?}");
    assert!(
        !text.contains("s3cret") && !text.contains("Bearer"),
        "{text}"
    );
    assert!(text.contains("authorization"), "{text}");
    assert!(text.contains("13"), "the value's length: {text}");
}

/// `message_text` CUTS ON A CHARACTER'S EDGE: a character that would cross the bound is dropped
/// whole, a multibyte one never split, an expanded control escape never half-written.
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
fn invalid_compression_flags_are_not_reported_as_compression() {
    for flag in [2, 128, 255] {
        let mut messages = Messages::new(8);
        assert_eq!(
            messages.push(&[flag, 0, 0, 0, 0]),
            Err(Bad::InvalidFlag(flag))
        );
    }
}

#[test]
fn an_invalid_flag_is_worded_and_closes_the_call_internal() {
    let bad = Bad::InvalidFlag(2);
    assert_eq!(bad.to_string(), "invalid gRPC compression flag: 2");
    assert_eq!(bad.status(), INTERNAL);
    assert_eq!(
        bad.close_lines().unwrap(),
        b"grpc-status: 13\r\ngrpc-message: invalid%20gRPC%20compression%20flag:%202\r\n"
    );
}

#[test]
fn a_flag_found_in_a_buffered_message_is_remembered() {
    let mut m = Messages::new(64);
    assert_eq!(m.push(&[1]).unwrap().len(), 0);
    assert_eq!(m.push(&[0, 0, 0, 1, b'z']), Err(Bad::Compressed));
    assert_eq!(m.push(&[0]), Err(Bad::Compressed), "the failure stays");
}

#[test]
fn completed_fragmented_messages_release_the_cutter_allocation() {
    let mut messages = Messages::new(8192);
    let wire = frame(&vec![7; 8192]);
    messages.push(&wire[..4096]).unwrap();
    let complete = messages.push(&wire[4096..]).unwrap();
    assert_eq!(complete[0].as_ref(), wire.as_slice());
    assert_eq!(messages.buf.capacity(), 0);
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
fn a_partial_tail_does_not_keep_a_completed_messages_allocation_alive() {
    let mut messages = Messages::new(1024 * 1024);
    let whole = frame(&vec![7; 900 * 1024]);
    assert!(messages.push(&whole[..whole.len() - 1]).unwrap().is_empty());
    let mut ending = vec![7];
    ending.extend_from_slice(&prefix(100).unwrap()[..2]);
    let complete = messages.push(&ending).unwrap();
    assert_eq!(complete.len(), 1);
    assert_eq!(messages.buffered(), 2);
    let old_tail = complete[0].as_ptr().wrapping_add(complete[0].len());
    assert_ne!(
        messages.buf.as_ptr(),
        old_tail,
        "tail must own a fresh allocation"
    );
    assert_eq!(messages.buf.as_ref(), &prefix(100).unwrap()[..2]);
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

/// DEPENDENCY-LADDER S20: the `grpc-message` codec pinned over every byte before it moves to
/// `percent-encoding`. A byte is kept as itself only in `!`..=`~` minus `"#%<>` and `` ` ``,
/// `?`, `{`, `}`; every other byte is `%XX` in uppercase hex. Decoding takes either hex case and
/// keeps a malformed or cut escape as sent.
#[test]
fn the_grpc_message_codec_is_pinned_over_every_byte() {
    for b in 0u8..=255 {
        let kept = (0x21..=0x7e).contains(&b) && !b"\"#%<>`?{}".contains(&b);
        let want = if kept {
            char::from(b).to_string()
        } else {
            format!("%{b:02X}")
        };
        assert_eq!(encode_status_message(&[b]), want, "byte {b:#04x}");
        assert_eq!(decode_message(want.as_bytes()), [b], "byte {b:#04x}");
        assert_eq!(
            decode_message(format!("%{b:02x}").as_bytes()),
            [b],
            "lowercase escape of {b:#04x}"
        );
    }
    assert_eq!(decode_message(b"%%41"), b"%A");
    assert_eq!(decode_message(b"%4%41"), b"%4A");
    assert_eq!(decode_message(b"%41%"), b"A%");
    assert_eq!(decode_message(b"%g1"), b"%g1");
    assert_eq!(decode_message(b""), b"");
    assert_eq!(encode_status_message(b""), "");
}
