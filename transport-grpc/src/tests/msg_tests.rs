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

/// The readers and writers before the in-place head reading, kept verbatim as the oracle the
/// borrowed ones are pinned to.
mod oracle {
    use super::*;

    pub fn read_head(buf: &[u8], max: usize) -> Result<Option<(Head, usize)>, String> {
        let (lines, took) = if buf.starts_with(b"\r\n") {
            (&buf[..0], 2)
        } else if let Some(p) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            if p > max {
                return Err("the head block is over the ceiling".into());
            }
            (&buf[..p], p + 4)
        } else {
            if buf.len() > max {
                return Err("the head block is over the ceiling".into());
            }
            return Ok(None);
        };
        let mut head = Head::default();
        for line in lines.split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or("a head line is not a field")?;
            let name = std::str::from_utf8(&line[..colon])
                .map_err(|_| "a field name is not text")?
                .trim()
                .to_ascii_lowercase();
            let value = line[colon + 1..].trim_ascii().to_vec();
            if name.is_empty() {
                return Err("a field has no name".into());
            }
            if name == "content-length" {
                let n = std::str::from_utf8(&value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("content-length is not a number")?;
                head.content_length = Some(n);
            } else {
                head.fields.push((name, value));
            }
        }
        Ok(Some((head, took)))
    }

    pub fn refusal_block(bytes: &[u8]) -> Result<Option<Head>, String> {
        match read_head(&terminate_block(bytes), usize::MAX) {
            Ok(Some((h, _))) => Ok(h
                .get(GRPC_STATUS)
                .is_some_and(|v| canonical_status(v).is_some())
                .then_some(h)),
            Ok(None) => Ok(None),
            Err(why) => {
                let status_line = |line: &[u8]| {
                    let line = line.trim_ascii_start();
                    line.len() > GRPC_STATUS.len()
                        && line[..GRPC_STATUS.len()].eq_ignore_ascii_case(GRPC_STATUS.as_bytes())
                        && line[GRPC_STATUS.len()..]
                            .trim_ascii_start()
                            .starts_with(b":")
                };
                if bytes.split(|b| *b == b'\n').any(status_line) {
                    Err(format!(
                        "the trailer block names grpc-status but is not a field block: {why}"
                    ))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn render_head(
        fields: &[(&str, &[u8])],
        content_length: Option<usize>,
    ) -> Result<Vec<u8>, &'static str> {
        let clean = |v: &[u8]| !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
        let capacity = fields
            .iter()
            .try_fold(48usize, |n, (name, value)| {
                n.checked_add(name.len())?
                    .checked_add(value.len())?
                    .checked_add(4)
            })
            .ok_or("head block is too large")?;
        let mut out = Vec::with_capacity(capacity);
        for (name, value) in fields {
            if name.is_empty() || name.contains(':') || !clean(name.as_bytes()) || !clean(value) {
                return Err("a field cannot be written as one head line");
            }
            if name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        if let Some(n) = content_length {
            out.extend_from_slice(format!("content-length: {n}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }

    pub fn encode_status_message(text: &[u8]) -> String {
        let mut out = String::with_capacity(text.len());
        for &b in text {
            if (0x21..=0x7e).contains(&b) && !b"\"#%<>`?{}".contains(&b) {
                out.push(char::from(b));
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
        out
    }

    pub fn status_lines(
        code: u32,
        message: &[u8],
        details: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if !details.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err("the status details are not one field value");
        }
        let mut out = format!("{GRPC_STATUS}: {code}\r\n").into_bytes();
        if !message.is_empty() {
            out.extend_from_slice(
                format!("grpc-message: {}\r\n", encode_status_message(message)).as_bytes(),
            );
        }
        if !details.is_empty() {
            out.extend_from_slice(b"grpc-status-details-bin: ");
            out.extend_from_slice(details);
            out.extend_from_slice(b"\r\n");
        }
        Ok(out)
    }
}

/// Head blocks of every shape the readers meet: whole, cut short, over a ceiling, broken, blank
/// lines inside, CR or LF alone, case and padding in names, `content-length` good and bad.
fn head_corpus() -> Vec<Vec<u8>> {
    let mut corpus: Vec<Vec<u8>> = [
        &b""[..],
        b"\r",
        b"\n",
        b"\r\n",
        b"\r\n\r",
        b"\r\n\r\n",
        b"\r\nrest",
        b"a: b",
        b"a: b\r",
        b"a: b\r\n",
        b"a: b\r\n\r",
        b"a: b\r\n\r\n",
        b"a: b\n\r\n",
        b"a: b\n\n",
        b"a: b\r\n\r\nc: d\r\n\r\n",
        b"Path:   /a/B \r\nTE : trailers\r\n\r\nbody",
        b"PATH: /x\r\nX-Up: V\r\ncontent-length: 7\r\n\r\n0000000",
        b"Content-Length: 42\r\na: b\r\n\r\n",
        b"content-length: many\r\n\r\n",
        b"content-length: -1\r\n\r\n",
        b"content-length:\r\n\r\n",
        b"nonsense\r\n\r\n",
        b": value\r\n\r\n",
        b" : value\r\n\r\n",
        b"\xff\xfe: v\r\n\r\n",
        b"a: \xff\r\n\r\n",
        b"a:b:c\r\n\r\n",
        b"a:\r\n\r\n",
        b"\x0b\xc2\xa0Name\xc2\xa0: v\r\n\r\n",
        b"grpc-status: 0\r\n",
        b"grpc-status: 0",
        b"grpc-status: 5\r\ngrpc-message: gone\r\n",
        b"grpc-status: 5\r\nbroken line\r\n",
        b"content-length: x\r\nGRPC-STATUS : 7\r\n",
        b"GRPC-STATUS: 13\r\n\r\nx-after: blank\r\n",
        b"grpc-status: 01\r\n",
        b"grpc-status: 99\r\n",
        b"it broke",
        b"grpc-status 13",
        b"x-meta: one",
        b"x-meta: one\r\n\r",
        b"x-meta: one\r\n\r\r\n",
    ]
    .iter()
    .map(|b| b.to_vec())
    .collect();
    let mut long = b"a: ".to_vec();
    long.extend(std::iter::repeat_n(b'x', 200));
    corpus.push(long.clone());
    long.extend_from_slice(b"\r\n\r\n");
    corpus.push(long);
    corpus
}

/// THE IN-PLACE HEAD READER READS WHAT THE OWNING ONE DID, field for field, error for error, at
/// every ceiling, over every prefix of every block in the corpus.
#[test]
fn the_borrowed_head_reader_reads_what_the_owning_one_did() {
    for block in head_corpus() {
        for cut in 0..=block.len() {
            let part = &block[..cut];
            for max in [0, 1, 4, 8, 16, 100, usize::MAX] {
                assert_eq!(
                    read_head(part, max),
                    oracle::read_head(part, max),
                    "{:?} at {max}",
                    String::from_utf8_lossy(part)
                );
            }
        }
    }
}

/// A REFUSAL'S BYTES READ IN PLACE READ AS THE TERMINATED BLOCK DID, over every prefix of every
/// block in the corpus, and every way a line end may close one.
#[test]
fn a_refusal_read_in_place_reads_as_the_terminated_block_did() {
    for block in head_corpus() {
        for cut in 0..=block.len() {
            let part = &block[..cut];
            assert_eq!(
                refusal_block(part),
                oracle::refusal_block(part),
                "{:?}",
                String::from_utf8_lossy(part)
            );
        }
    }
}

/// A `grpc-message` value and the status lines are written byte for byte as before: every byte
/// value, alone and in text, and every status code shape.
#[test]
fn status_lines_and_messages_are_written_byte_for_byte_as_before() {
    let every: Vec<u8> = (0..=255).collect();
    for b in 0..=255_u8 {
        assert_eq!(
            encode_status_message(&[b]),
            oracle::encode_status_message(&[b])
        );
    }
    assert_eq!(
        encode_status_message(&every),
        oracle::encode_status_message(&every)
    );
    let texts: [&[u8]; 4] = [
        b"",
        b"deadline exceeded",
        "caf\u{e9} 100% {x}".as_bytes(),
        &every,
    ];
    let details: [&[u8]; 3] = [b"", b"CAgSBXdvcmxk", b"bad\x01"];
    for code in [0, 1, 9, 10, 16, 99, 100, 65_535, u32::MAX] {
        for message in texts {
            for detail in details {
                let ours = status_lines(code, message, detail);
                assert_eq!(ours, oracle::status_lines(code, message, detail));
                if let Ok(lines) = ours {
                    assert_eq!(lines.capacity(), lines.len(), "one exact allocation");
                }
            }
        }
    }
}

/// A HEAD VIEW'S DEBUG TEXT NEVER CARRIES A VALUE either: it reads a dialled head in place.
#[test]
fn a_head_views_debug_text_names_fields_and_lengths_only() {
    let (view, _) = read_head_view(b"Authorization: Bearer s3cret\r\n\r\n", 100)
        .unwrap()
        .unwrap();
    let text = format!("{view:?}");
    assert!(
        !text.contains("s3cret") && !text.contains("Bearer"),
        "{text}"
    );
    assert!(text.contains("authorization"), "{text}");
    assert!(text.contains("13"), "the value's length: {text}");
}

/// A NAME ALREADY LOWER CASE IS BORROWED, never copied; only one with an upper-case letter is.
#[test]
fn a_lower_case_name_is_borrowed_and_values_are_slices_of_the_block() {
    let block = b"x-a: one\r\nX-B: two\r\n\r\n";
    let (view, _) = read_head_view(block, 100).unwrap().unwrap();
    assert!(matches!(view.fields[0].0, Cow::Borrowed("x-a")));
    assert!(matches!(&view.fields[1].0, Cow::Owned(n) if n == "x-b"));
    let range = block.as_ptr_range();
    for (_, v) in &view.fields {
        assert!(
            range.contains(&v.as_ptr()),
            "a value is a slice of the block"
        );
    }
}

/// A cutter by the plain rule, for the gathering one to be pinned to: every byte pushed is
/// appended, then each whole message off the front is cut, all judged before any is cut.
struct PlainCutter {
    held: Vec<u8>,
    max: usize,
    failed: Option<Bad>,
}

impl PlainCutter {
    fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, Bad> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.held.extend_from_slice(data);
        let mut lens = Vec::new();
        let mut rest = &self.held[..];
        while rest.len() >= PREFIX {
            let bad = match rest[0] {
                0 => None,
                1 => Some(Bad::Compressed),
                flag => Some(Bad::InvalidFlag(flag)),
            };
            let n = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
            let bad = bad.or_else(|| (n > self.max).then_some(Bad::TooLarge(n, self.max)));
            if let Some(e) = bad {
                self.failed = Some(e.clone());
                self.held.clear();
                return Err(e);
            }
            if rest.len() < PREFIX + n {
                break;
            }
            lens.push(PREFIX + n);
            rest = &rest[PREFIX + n..];
        }
        Ok(lens
            .into_iter()
            .map(|len| self.held.drain(..len).collect())
            .collect())
    }
}

/// A LARGE MESSAGE GATHERED IN PARTS IS CUT AS ONE APPENDED WHOLE: the same messages at the same
/// push, the same fault at the same push, and the same bytes held between, for streams of small
/// and large messages (some past the gathering threshold) cut at every chunk size, with a fault
/// after a large message and a fault in its own prefix.
#[test]
fn a_large_message_gathered_in_parts_is_cut_as_one_appended_whole() {
    let sizes = [0_usize, 3, 70_000, 5, 200_000, 64 * 1024, 64 * 1024 - 5, 1];
    let mut stream = Vec::new();
    for n in sizes {
        stream.extend(frame(&vec![b'm'; n]));
    }
    let mut faulty = stream.clone();
    faulty.extend_from_slice(&[7, 0, 0, 0, 1, b'x']);
    let mut too_large = frame(&vec![b'a'; 100_000]);
    too_large.extend_from_slice(&[0, 0, 0x10, 0, 0]);
    for (bytes, max) in [
        (&stream, 1 << 20),
        (&faulty, 1 << 20),
        (&too_large, 200_000),
    ] {
        for chunk in [1_usize, 4, 5, 6, 1000, 16_384, 16_393, 65_536, 300_000] {
            let mut ours = Messages::new(max);
            let mut plain = PlainCutter {
                held: Vec::new(),
                max,
                failed: None,
            };
            for piece in bytes.chunks(chunk) {
                let mut got = Vec::new();
                let r =
                    ours.push_bytes_into(Bytes::copy_from_slice(piece), |m| got.push(m.to_vec()));
                let want = plain.push(piece);
                match want {
                    Ok(want) => {
                        assert_eq!(r, Ok(()), "chunk {chunk}");
                        assert_eq!(got, want, "chunk {chunk}");
                    }
                    Err(e) => {
                        assert_eq!(r, Err(e), "chunk {chunk}");
                        assert!(got.is_empty(), "nothing handed before a fault");
                    }
                }
                assert_eq!(ours.buffered(), plain.held.len(), "chunk {chunk}");
            }
            assert_eq!(ours.end().is_ok(), plain.held.is_empty(), "chunk {chunk}");
        }
    }
}

/// A HEAD BLOCK IS RENDERED BYTE FOR BYTE AS BEFORE, and its length is known before it is
/// written: every field shape the renderer judges, with and without a message length.
#[test]
fn a_head_block_renders_byte_for_byte_as_before() {
    let value = vec![b'v'; 300];
    let cases: [&[(&str, &[u8])]; 9] = [
        &[],
        &[("path", b"/a/B"), ("te", b"trailers")],
        &[("Content-Length", b"99"), ("a", b"b")],
        &[("authorization", b"Bearer s3cret"), ("x-k", b"")],
        &[("a", b"x\r\ny: z")],
        &[("a:b", b"x")],
        &[("", b"x")],
        &[("a\0b", b"x")],
        &[("long", &value), ("grpc-timeout", b"10S")],
    ];
    for fields in cases {
        for content_length in [None, Some(0), Some(5), Some(123_456), Some(usize::MAX)] {
            let ours = render_head(fields, content_length);
            assert_eq!(
                ours,
                oracle::render_head(fields, content_length),
                "{fields:?}"
            );
            if let Ok(block) = &ours {
                assert_eq!(
                    head_len(fields.iter().copied(), content_length),
                    Ok(block.len())
                );
                assert_eq!(block.capacity(), block.len(), "one exact allocation");
            }
        }
    }
}

/// A large message arriving in many tiny shared pieces keeps few parts: each piece costs a slot and
/// pins its slice of the shared read buffer, which the byte budget does not count, so small pieces
/// are coalesced and the parts stay far fewer than the pieces.
#[test]
fn a_large_message_arriving_in_tiny_pieces_holds_few_parts() {
    let payload = vec![9u8; 1 << 20];
    let wire = frame(&payload);
    let mut m = Messages::new(2 << 20);
    let mut out = Vec::new();
    for piece in wire.chunks(64) {
        m.push_bytes_into(Bytes::copy_from_slice(piece), |msg| out.push(msg))
            .unwrap();
    }
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0][..], wire.as_slice());

    let mut m = Messages::new(2 << 20);
    let mut most = 0;
    for piece in wire[..wire.len() - 1].chunks(64) {
        m.push_bytes_into(Bytes::copy_from_slice(piece), |_| {})
            .unwrap();
        most = most.max(m.parts.len());
    }
    assert!(most <= wire.len() / (4 * 1024) + 2, "{most} parts held");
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
            if buf.len() > max {
                return Err("the head block is over the ceiling".into());
            }
            return Ok(None);
        };
        let mut head = Head::default();
        for line in lines.split(|b| *b == b'\n') {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            if line.is_empty() {
                continue;
            }
            let colon = line
                .iter()
                .position(|b| *b == b':')
                .ok_or("a head line is not a field")?;
            let name = std::str::from_utf8(&line[..colon])
                .map_err(|_| "a field name is not text")?
                .trim()
                .to_ascii_lowercase();
            let value = line[colon + 1..].trim_ascii().to_vec();
            if name.is_empty() {
                return Err("a field has no name".into());
            }
            if name == "content-length" {
                let n = std::str::from_utf8(&value)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or("content-length is not a number")?;
                head.content_length = Some(n);
            } else {
                head.fields.push((name, value));
            }
        }
        Ok(Some((head, took)))
    }

    pub fn refusal_block(bytes: &[u8]) -> Result<Option<Head>, String> {
        match read_head(&terminate_block(bytes), usize::MAX) {
            Ok(Some((h, _))) => Ok(h
                .get(GRPC_STATUS)
                .is_some_and(|v| canonical_status(v).is_some())
                .then_some(h)),
            Ok(None) => Ok(None),
            Err(why) => {
                let status_line = |line: &[u8]| {
                    let line = line.trim_ascii_start();
                    line.len() > GRPC_STATUS.len()
                        && line[..GRPC_STATUS.len()].eq_ignore_ascii_case(GRPC_STATUS.as_bytes())
                        && line[GRPC_STATUS.len()..]
                            .trim_ascii_start()
                            .starts_with(b":")
                };
                if bytes.split(|b| *b == b'\n').any(status_line) {
                    Err(format!(
                        "the trailer block names grpc-status but is not a field block: {why}"
                    ))
                } else {
                    Ok(None)
                }
            }
        }
    }

    pub fn render_head(
        fields: &[(&str, &[u8])],
        content_length: Option<usize>,
    ) -> Result<Vec<u8>, &'static str> {
        let clean = |v: &[u8]| !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
        let capacity = fields
            .iter()
            .try_fold(48usize, |n, (name, value)| {
                n.checked_add(name.len())?
                    .checked_add(value.len())?
                    .checked_add(4)
            })
            .ok_or("head block is too large")?;
        let mut out = Vec::with_capacity(capacity);
        for (name, value) in fields {
            if name.is_empty() || name.contains(':') || !clean(name.as_bytes()) || !clean(value) {
                return Err("a field cannot be written as one head line");
            }
            if name.eq_ignore_ascii_case("content-length") {
                continue;
            }
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
            out.extend_from_slice(b"\r\n");
        }
        if let Some(n) = content_length {
            out.extend_from_slice(format!("content-length: {n}\r\n").as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        Ok(out)
    }

    pub fn encode_status_message(text: &[u8]) -> String {
        let mut out = String::with_capacity(text.len());
        for &b in text {
            if (0x21..=0x7e).contains(&b) && !b"\"#%<>`?{}".contains(&b) {
                out.push(char::from(b));
            } else {
                const HEX: &[u8; 16] = b"0123456789ABCDEF";
                out.push('%');
                out.push(char::from(HEX[usize::from(b >> 4)]));
                out.push(char::from(HEX[usize::from(b & 15)]));
            }
        }
        out
    }

    pub fn status_lines(
        code: u32,
        message: &[u8],
        details: &[u8],
    ) -> Result<Vec<u8>, &'static str> {
        if !details.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err("the status details are not one field value");
        }
        let mut out = format!("{GRPC_STATUS}: {code}\r\n").into_bytes();
        if !message.is_empty() {
            out.extend_from_slice(
                format!("grpc-message: {}\r\n", encode_status_message(message)).as_bytes(),
            );
        }
        if !details.is_empty() {
            out.extend_from_slice(b"grpc-status-details-bin: ");
            out.extend_from_slice(details);
            out.extend_from_slice(b"\r\n");
        }
        Ok(out)
    }
}

/// Head blocks of every shape the readers meet: whole, cut short, over a ceiling, broken, blank
/// lines inside, CR or LF alone, case and padding in names, `content-length` good and bad.
fn head_corpus() -> Vec<Vec<u8>> {
    let mut corpus: Vec<Vec<u8>> = [
        &b""[..],
        b"\r",
        b"\n",
        b"\r\n",
        b"\r\n\r",
        b"\r\n\r\n",
        b"\r\nrest",
        b"a: b",
        b"a: b\r",
        b"a: b\r\n",
        b"a: b\r\n\r",
        b"a: b\r\n\r\n",
        b"a: b\n\r\n",
        b"a: b\n\n",
        b"a: b\r\n\r\nc: d\r\n\r\n",
        b"Path:   /a/B \r\nTE : trailers\r\n\r\nbody",
        b"PATH: /x\r\nX-Up: V\r\ncontent-length: 7\r\n\r\n0000000",
        b"Content-Length: 42\r\na: b\r\n\r\n",
        b"content-length: many\r\n\r\n",
        b"content-length: -1\r\n\r\n",
        b"content-length:\r\n\r\n",
        b"nonsense\r\n\r\n",
        b": value\r\n\r\n",
        b" : value\r\n\r\n",
        b"\xff\xfe: v\r\n\r\n",
        b"a: \xff\r\n\r\n",
        b"a:b:c\r\n\r\n",
        b"a:\r\n\r\n",
        b"\x0b\xc2\xa0Name\xc2\xa0: v\r\n\r\n",
        b"grpc-status: 0\r\n",
        b"grpc-status: 0",
        b"grpc-status: 5\r\ngrpc-message: gone\r\n",
        b"grpc-status: 5\r\nbroken line\r\n",
        b"content-length: x\r\nGRPC-STATUS : 7\r\n",
        b"GRPC-STATUS: 13\r\n\r\nx-after: blank\r\n",
        b"grpc-status: 01\r\n",
        b"grpc-status: 99\r\n",
        b"it broke",
        b"grpc-status 13",
        b"x-meta: one",
        b"x-meta: one\r\n\r",
        b"x-meta: one\r\n\r\r\n",
    ]
    .iter()
    .map(|b| b.to_vec())
    .collect();
    let mut long = b"a: ".to_vec();
    long.extend(std::iter::repeat_n(b'x', 200));
    corpus.push(long.clone());
    long.extend_from_slice(b"\r\n\r\n");
    corpus.push(long);
    corpus
}

/// THE IN-PLACE HEAD READER READS WHAT THE OWNING ONE DID, field for field, error for error, at
/// every ceiling, over every prefix of every block in the corpus.
#[test]
fn the_borrowed_head_reader_reads_what_the_owning_one_did() {
    for block in head_corpus() {
        for cut in 0..=block.len() {
            let part = &block[..cut];
            for max in [0, 1, 4, 8, 16, 100, usize::MAX] {
                assert_eq!(
                    read_head(part, max),
                    oracle::read_head(part, max),
                    "{:?} at {max}",
                    String::from_utf8_lossy(part)
                );
            }
        }
    }
}

/// A REFUSAL'S BYTES READ IN PLACE READ AS THE TERMINATED BLOCK DID, over every prefix of every
/// block in the corpus, and every way a line end may close one.
#[test]
fn a_refusal_read_in_place_reads_as_the_terminated_block_did() {
    for block in head_corpus() {
        for cut in 0..=block.len() {
            let part = &block[..cut];
            assert_eq!(
                refusal_block(part),
                oracle::refusal_block(part),
                "{:?}",
                String::from_utf8_lossy(part)
            );
        }
    }
}

/// A `grpc-message` value and the status lines are written byte for byte as before: every byte
/// value, alone and in text, and every status code shape.
#[test]
fn status_lines_and_messages_are_written_byte_for_byte_as_before() {
    let every: Vec<u8> = (0..=255).collect();
    for b in 0..=255_u8 {
        assert_eq!(
            encode_status_message(&[b]),
            oracle::encode_status_message(&[b])
        );
    }
    assert_eq!(
        encode_status_message(&every),
        oracle::encode_status_message(&every)
    );
    let texts: [&[u8]; 4] = [
        b"",
        b"deadline exceeded",
        "caf\u{e9} 100% {x}".as_bytes(),
        &every,
    ];
    let details: [&[u8]; 3] = [b"", b"CAgSBXdvcmxk", b"bad\x01"];
    for code in [0, 1, 9, 10, 16, 99, 100, 65_535, u32::MAX] {
        for message in texts {
            for detail in details {
                let ours = status_lines(code, message, detail);
                assert_eq!(ours, oracle::status_lines(code, message, detail));
                if let Ok(lines) = ours {
                    assert_eq!(lines.capacity(), lines.len(), "one exact allocation");
                }
            }
        }
    }
}

/// A HEAD VIEW'S DEBUG TEXT NEVER CARRIES A VALUE either: it reads a dialled head in place.
#[test]
fn a_head_views_debug_text_names_fields_and_lengths_only() {
    let (view, _) = read_head_view(b"Authorization: Bearer s3cret\r\n\r\n", 100)
        .unwrap()
        .unwrap();
    let text = format!("{view:?}");
    assert!(
        !text.contains("s3cret") && !text.contains("Bearer"),
        "{text}"
    );
    assert!(text.contains("authorization"), "{text}");
    assert!(text.contains("13"), "the value's length: {text}");
}

/// A NAME ALREADY LOWER CASE IS BORROWED, never copied; only one with an upper-case letter is.
#[test]
fn a_lower_case_name_is_borrowed_and_values_are_slices_of_the_block() {
    let block = b"x-a: one\r\nX-B: two\r\n\r\n";
    let (view, _) = read_head_view(block, 100).unwrap().unwrap();
    assert!(matches!(view.fields[0].0, Cow::Borrowed("x-a")));
    assert!(matches!(&view.fields[1].0, Cow::Owned(n) if n == "x-b"));
    let range = block.as_ptr_range();
    for (_, v) in &view.fields {
        assert!(
            range.contains(&v.as_ptr()),
            "a value is a slice of the block"
        );
    }
}

/// A cutter by the plain rule, for the gathering one to be pinned to: every byte pushed is
/// appended, then each whole message off the front is cut, all judged before any is cut.
struct PlainCutter {
    held: Vec<u8>,
    max: usize,
    failed: Option<Bad>,
}

impl PlainCutter {
    fn push(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, Bad> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        self.held.extend_from_slice(data);
        let mut lens = Vec::new();
        let mut rest = &self.held[..];
        while rest.len() >= PREFIX {
            let bad = match rest[0] {
                0 => None,
                1 => Some(Bad::Compressed),
                flag => Some(Bad::InvalidFlag(flag)),
            };
            let n = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;
            let bad = bad.or_else(|| (n > self.max).then_some(Bad::TooLarge(n, self.max)));
            if let Some(e) = bad {
                self.failed = Some(e.clone());
                self.held.clear();
                return Err(e);
            }
            if rest.len() < PREFIX + n {
                break;
            }
            lens.push(PREFIX + n);
            rest = &rest[PREFIX + n..];
        }
        Ok(lens
            .into_iter()
            .map(|len| self.held.drain(..len).collect())
            .collect())
    }
}

/// A LARGE MESSAGE GATHERED IN PARTS IS CUT AS ONE APPENDED WHOLE: the same messages at the same
/// push, the same fault at the same push, and the same bytes held between, for streams of small
/// and large messages (some past the gathering threshold) cut at every chunk size, with a fault
/// after a large message and a fault in its own prefix.
#[test]
fn a_large_message_gathered_in_parts_is_cut_as_one_appended_whole() {
    let sizes = [0_usize, 3, 70_000, 5, 200_000, 64 * 1024, 64 * 1024 - 5, 1];
    let mut stream = Vec::new();
    for n in sizes {
        stream.extend(frame(&vec![b'm'; n]));
    }
    let mut faulty = stream.clone();
    faulty.extend_from_slice(&[7, 0, 0, 0, 1, b'x']);
    let mut too_large = frame(&vec![b'a'; 100_000]);
    too_large.extend_from_slice(&[0, 0, 0x10, 0, 0]);
    for (bytes, max) in [
        (&stream, 1 << 20),
        (&faulty, 1 << 20),
        (&too_large, 200_000),
    ] {
        for chunk in [1_usize, 4, 5, 6, 1000, 16_384, 16_393, 65_536, 300_000] {
            let mut ours = Messages::new(max);
            let mut plain = PlainCutter {
                held: Vec::new(),
                max,
                failed: None,
            };
            for piece in bytes.chunks(chunk) {
                let mut got = Vec::new();
                let r =
                    ours.push_bytes_into(Bytes::copy_from_slice(piece), |m| got.push(m.to_vec()));
                let want = plain.push(piece);
                match want {
                    Ok(want) => {
                        assert_eq!(r, Ok(()), "chunk {chunk}");
                        assert_eq!(got, want, "chunk {chunk}");
                    }
                    Err(e) => {
                        assert_eq!(r, Err(e), "chunk {chunk}");
                        assert!(got.is_empty(), "nothing handed before a fault");
                    }
                }
                assert_eq!(ours.buffered(), plain.held.len(), "chunk {chunk}");
            }
            assert_eq!(ours.end().is_ok(), plain.held.is_empty(), "chunk {chunk}");
        }
    }
}

/// A HEAD BLOCK IS RENDERED BYTE FOR BYTE AS BEFORE, and its length is known before it is
/// written: every field shape the renderer judges, with and without a message length.
#[test]
fn a_head_block_renders_byte_for_byte_as_before() {
    let value = vec![b'v'; 300];
    let cases: [&[(&str, &[u8])]; 9] = [
        &[],
        &[("path", b"/a/B"), ("te", b"trailers")],
        &[("Content-Length", b"99"), ("a", b"b")],
        &[("authorization", b"Bearer s3cret"), ("x-k", b"")],
        &[("a", b"x\r\ny: z")],
        &[("a:b", b"x")],
        &[("", b"x")],
        &[("a\0b", b"x")],
        &[("long", &value), ("grpc-timeout", b"10S")],
    ];
    for fields in cases {
        for content_length in [None, Some(0), Some(5), Some(123_456), Some(usize::MAX)] {
            let ours = render_head(fields, content_length);
            assert_eq!(
                ours,
                oracle::render_head(fields, content_length),
                "{fields:?}"
            );
            if let Ok(block) = &ours {
                assert_eq!(
                    head_len(fields.iter().copied(), content_length),
                    Ok(block.len())
                );
                assert_eq!(block.capacity(), block.len(), "one exact allocation");
            }
        }
    }
}

/// A large message arriving in many tiny shared pieces keeps few parts: each piece costs a slot and
/// pins its slice of the shared read buffer, which the byte budget does not count, so small pieces
/// are coalesced and the parts stay far fewer than the pieces.
#[test]
fn a_large_message_arriving_in_tiny_pieces_holds_few_parts() {
    let payload = vec![9u8; 1 << 20];
    let wire = frame(&payload);
    let mut m = Messages::new(2 << 20);
    let mut out = Vec::new();
    for piece in wire.chunks(64) {
        m.push_bytes_into(Bytes::copy_from_slice(piece), |msg| out.push(msg))
            .unwrap();
    }
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0][..], wire.as_slice());

    let mut m = Messages::new(2 << 20);
    let mut most = 0;
    for piece in wire[..wire.len() - 1].chunks(64) {
        m.push_bytes_into(Bytes::copy_from_slice(piece), |_| {})
            .unwrap();
        most = most.max(m.parts.len());
    }
    assert!(most <= wire.len() / (4 * 1024) + 2, "{most} parts held");
}
