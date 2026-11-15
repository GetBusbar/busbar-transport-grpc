// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `grpc` DOOR'S CONFORMANCE: the same door, compiled in and dropped in, driven the same way,
//! each image opened on the plugin test facade's host and crossed through the real dispatcher.

#[path = "common/door.rs"]
mod common;

use bytes::Bytes;

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::SIDE_DIAL;
use common::*;

/// Two images' proof lines must be the same lines.
fn same_proof(a: &[String], b: &[String]) -> Result<(), String> {
    match a.iter().zip(b).position(|(x, y)| x != y) {
        None if a.len() == b.len() => Ok(()),
        None => Err(format!("{} lines vs {}", a.len(), b.len())),
        Some(i) => Err(format!("line {i}: {:?} vs {:?}", a[i], b[i])),
    }
}

#[test]
fn locate_offers_h2_alone_on_a_secured_target_and_nothing_in_the_clear() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let tls = host.locate("https://peer.test").expect("locate");
        assert_eq!(
            (
                tls.authority.as_str(),
                tls.name.as_str(),
                tls.secure,
                tls.offer.as_slice()
            ),
            ("peer.test:443", "peer.test", true, &b"\x02h2"[..])
        );
        let clear = host.locate("http://[::1]:50051").expect("locate");
        assert_eq!(
            (
                clear.authority.as_str(),
                clear.secure,
                clear.offer.as_slice()
            ),
            ("[::1]:50051", false, &b""[..])
        );
        assert_eq!(host.locate("grpc://peer.test"), Err(Outcome::Failed));
        host.close();
    }
}

/// A TLS gRPC LISTENER OFFERS `h2`: asked for an ACCEPTING listener's offer (`LocateIn::accept`,
/// the empty target the connector passes), `locate` answers `h2` alone, the protocol every gRPC
/// client negotiates over TLS (tonic's TLS connector and grpc-go refuse a connection without it),
/// and states no authority, name or head line.
#[test]
fn a_listener_is_offered_h2_alone() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let l = host.locate_listener().expect("the listener's offer");
        assert_eq!(l.offer.as_slice(), &b"\x02h2"[..]);
        assert_eq!(
            (l.authority.as_str(), l.name.as_str(), l.defaults.as_str()),
            ("", "", "")
        );
        host.close();
    }
}

/// THE FRAMER'S OWN HEAD LINES ARE STATED AT `locate`, so the host puts them in the head BEFORE the
/// auth signs it: the content type and `te: trailers`, in the order the
/// dial writes them, and the dial then sends them as signed.
#[test]
fn locate_states_the_framers_own_head_lines_before_the_auth_signs() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let loc = host.locate("https://peer.test").expect("locate");
        assert_eq!(
            loc.defaults,
            "content-type: application/grpc\r\nte: trailers\r\n"
        );
        host.close();
        let mut host = Host::open(&img, r#"{"limits.upstream_request_timeout_secs":5}"#, ROOMY);
        let loc = host.locate("http://peer.test:50051").expect("locate");
        assert_eq!(
            loc.defaults,
            "content-type: application/grpc\r\nte: trailers\r\n"
        );
        host.close();
    }
}

/// The unit's message on the close: every byte tonic 0.14 percent-encodes, and some it does not.
const MESSAGE: &str = "not here: \u{2713} 100% {x} <y> `z` ?q #h \"s\" ok-_.~";
/// The unit's details, raw (the value it writes is their base64, without padding, verbatim).
const DETAILS: &[u8] = &[0x08, 0x05, 0x12, 0x03, b'a', b'b', 0xff, 0x00, 0x7f];

/// Base64, standard alphabet, without padding: the value predev's tonic wrote for raw details.
fn b64_nopad(raw: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in raw.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for k in 0..=chunk.len() {
            out.push(char::from(A[((n >> (18 - 6 * k)) & 63) as usize]));
        }
    }
    out
}

/// What predev's gRPC line wrote for a status: tonic 0.14's own header rendering, as field lines
/// (with `head`: the trailers-only answer's fields, including `content-type`, from `into_http`).
/// The opening HTTP status is separate handoff metadata, never a pseudo-field in this block.
fn tonic_block(status: tonic::Status, head: bool) -> String {
    let mut out = String::new();
    let map = if head {
        let r = status.into_http::<()>();
        r.headers().clone()
    } else {
        let mut map = http::HeaderMap::new();
        status
            .add_header(&mut map)
            .expect("tonic renders the status");
        map
    };
    for (n, v) in &map {
        out.push_str(&format!("{n}: {}\r\n", v.to_str().expect("text")));
    }
    out
}

/// A trailers-only reply hands the outer transport its opening status separately from fields.
fn assert_opening_status(host: &Host, at: usize) {
    use busbar_contract::abi::transport::PIECE_CODE_HANDOFF;
    let opening = &host.got[at..];
    assert_eq!(opening.len(), 1, "exactly one opening status handoff");
    let piece = &opening[0];
    assert_eq!((piece.stream, piece.code), (1, 200));
    assert!(piece.fields() && piece.coded());
    assert_ne!(piece.flags & PIECE_CODE_HANDOFF, 0);
    assert!(
        !piece.failed(),
        "the opening HTTP status is not an RPC failure"
    );
    assert!(
        !piece.end(),
        "the opening status is not a terminal stream piece"
    );
    assert!(
        piece.bytes.is_empty(),
        "status is metadata, not a field line"
    );
}

/// One stream through `img`: its body's messages, a reply framed, and the close rendered from the
/// close's final tail alone; the proof lines, and the closing block.
fn one_stream(
    img: &busbar_plugin_test::Image<busbar_plugin_test::Transport>,
    caps: Caps,
) -> (Vec<String>, String) {
    let mut proof = Vec::new();
    let mut host = Host::open(img, "{}", caps);
    let fields = [("content-type", "application/grpc"), ("te", "trailers")];
    assert_eq!(host.begin_stream("/t.T/Unary", &fields), Outcome::Ready);
    assert_eq!(
        host.wire_log,
        b"trailer: grpc-status, grpc-message, grpc-status-details-bin, grpc-accept-encoding\r\n",
        "the initial declaration drains through Timer before any body on either sink size"
    );
    let mut body = lpm(b"hello");
    body.extend(lpm(b""));
    body.extend(lpm(b"again"));
    assert_eq!(host.feed(&body, true), Outcome::Ready);
    let messages = host.frames(1);
    proof.push(format!("messages {messages:?}"));
    assert_eq!(
        messages,
        [b"hello".to_vec(), Vec::new(), b"again".to_vec()],
        "each message's payload, an empty one too"
    );
    let at = host.wire_log.len();
    assert_eq!(host.emit(1, b"got:", false, 0), Outcome::Ready);
    assert_eq!(host.emit(1, b"hello", true, 0), Outcome::Ready);
    let reply = host.wire_log[at..].to_vec();
    proof.push(format!("reply {reply:?}"));
    assert_eq!(
        reply,
        lpm(b"got:hello"),
        "one reply message, length-prefixed"
    );
    let at = host.wire_log.len();
    let details = b64_nopad(DETAILS);
    assert_eq!(
        host.finish_final(5, MESSAGE.as_bytes(), details.as_bytes()),
        Outcome::Ready
    );
    let block = String::from_utf8(host.wire_log[at..].to_vec()).expect("text");
    proof.push(format!("close {block:?}"));
    host.close();
    (proof, block)
}

/// THE CLOSE IS THE DOOR'S, BOTH WAYS IN, IN PREDEV'S BYTES: the linked and the dropped-in door
/// frame one stream the same (a tight sink's re-calls included), and the closing block is the
/// trailers tonic 0.14 wrote for the same status, message and details (a status-with-details cell),
/// and for a whole end.
#[test]
fn the_linked_and_the_dropped_in_door_close_one_stream_the_same_in_predevs_bytes() {
    let mut runs = Vec::new();
    for (image, img) in [("linked", linked()), ("dropped", dropped())] {
        for caps in [ROOMY, TIGHT] {
            let (proof, block) = one_stream(&img, caps);
            for line in &proof {
                println!("PROOF {image}: {line}");
            }
            assert_eq!(
                block,
                tonic_block(
                    tonic::Status::with_details(
                        tonic::Code::NotFound,
                        MESSAGE,
                        Bytes::from_static(DETAILS)
                    ),
                    false
                ),
                "{image}: the close is predev's trailers, byte for byte"
            );
            runs.push(proof);
        }
    }
    for run in &runs[1..] {
        assert_eq!(same_proof(&runs[0], run), Ok(()));
    }
    // A whole end: `grpc-status: 0` alone, on both images.
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        assert_eq!(
            host.begin_stream("/t.T/Unary", &[("content-type", "application/grpc")]),
            Outcome::Ready
        );
        let at = host.wire_log.len();
        assert_eq!(host.finish_final(0, b"", b""), Outcome::Ready);
        assert_eq!(
            String::from_utf8_lossy(&host.wire_log[at..]),
            tonic_block(tonic::Status::new(tonic::Code::Ok, ""), false)
        );
        host.close();
    }
}

/// A STREAM REFUSED BEFORE ANY REPLY is the door's trailers-only answer, in predev's bytes (tonic
/// 0.14's `into_http` for the status the refusal's neutral status maps to, predev's words).
#[test]
fn a_stream_refused_before_any_reply_is_predevs_trailers_only_answer() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        host.begin_stream("/t.T/Unary", &[("content-type", "application/grpc")]);
        let at = host.wire_log.len();
        let pieces_at = host.got.len();
        assert_eq!(host.refuse_as(1, b"", 401), Outcome::Ready);
        assert_opening_status(&host, pieces_at);
        assert_eq!(
            String::from_utf8_lossy(&host.wire_log[at..]),
            tonic_block(
                tonic::Status::new(tonic::Code::Unauthenticated, "busbar answered HTTP 401"),
                true
            )
        );
        host.close();
    }
}

/// Non-gRPC calls and details that cannot form a field value are refused.
#[test]
fn a_call_that_is_not_grpc_and_details_that_are_not_a_value_are_refused() {
    use busbar_contract::abi::mechanism::call::Span;
    for img in [linked(), dropped()] {
        let mut refused = Host::open(&img, "{}", ROOMY);
        assert_eq!(
            refused.begin_stream("/t.T/Unary", &[("content-type", "application/json")]),
            Outcome::Refused
        );
        refused.close();
        let mut host = Host::open(&img, "{}", ROOMY);
        host.begin_stream("/t.T/Unary", &[("content-type", "application/grpc")]);
        let at = host.wire_log.len();
        let (msg_bytes, details) = (b"x", b"line\r\nbreak");
        let blob = [&msg_bytes[..], &details[..]].concat();
        let span = |offset: u32, len: u32| Span { offset, len };
        assert_eq!(
            host.finish_spans(13, &blob, span(0, 1), span(1, 11)),
            (
                Outcome::Failed,
                "finish: the status details are not one field value".to_owned()
            )
        );
        assert_eq!(host.wire_log.len(), at, "nothing written");
        assert_eq!(host.refuse_as(1, b"", 500), Outcome::Ready);
        assert!(
            String::from_utf8_lossy(&host.wire_log[at..]).contains("grpc-status: 2\r\n"),
            "the fallback refusal closes the call"
        );
        host.close();
    }
}

/// A STREAM COMPRESSED WITH AN ENCODING THE DOOR DOES NOT TAKE closes `UNIMPLEMENTED` with the
/// encodings it takes (gRPC's compression rules, `compression.md`), whatever refusal the host closes
/// the failed stream with.
#[test]
fn a_stream_in_an_encoding_the_door_does_not_take_closes_unimplemented() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let fields = [
            ("content-type", "application/grpc"),
            ("grpc-encoding", "gzip"),
        ];
        assert_eq!(host.begin_stream("/t.T/Unary", &fields), Outcome::Ready);
        assert_eq!(host.feed(&[1, 0, 0, 0, 1, b'z'], true), Outcome::Failed);
        let at = host.wire_log.len();
        let pieces_at = host.got.len();
        assert_eq!(host.refuse_as(1, b"", 400), Outcome::Ready);
        assert_opening_status(&host, pieces_at);
        assert_eq!(
            String::from_utf8_lossy(&host.wire_log[at..]),
            "content-type: application/grpc\r\ngrpc-accept-encoding: identity\r\n\
             grpc-status: 12\r\ngrpc-message: the%20message%20encoding%20%60gzip%60%20is%20not\
             %20supported:%20this%20server%20takes%20identity\r\n"
        );
        host.close();
    }
}

/// AN OVERSIZE MESSAGE IS REFUSED AT THE CONFIGURED LIMIT, IN THIS FRAMER'S WORDS:
/// `limits.request_body_max_bytes` bounds a message on the accepting side, and the close
/// is `RESOURCE_EXHAUSTED` with text that prints the configured number, whatever refusal the host then
/// closes the failed stream with.
#[test]
fn an_oversize_message_is_refused_at_the_configured_limit_in_this_framers_words() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, r#"{"limits.request_body_max_bytes":2048}"#, ROOMY);
        let fields = [("content-type", "application/grpc")];
        assert_eq!(host.begin_stream("/t.T/Unary", &fields), Outcome::Ready);
        let mut body = vec![0u8];
        body.extend_from_slice(&2049u32.to_be_bytes());
        assert_eq!(host.feed(&body, false), Outcome::Failed);
        let at = host.wire_log.len();
        let pieces_at = host.got.len();
        assert_eq!(host.refuse_as(1, b"", 400), Outcome::Ready);
        assert_opening_status(&host, pieces_at);
        assert_eq!(
            String::from_utf8_lossy(&host.wire_log[at..]),
            "content-type: application/grpc\r\ngrpc-status: 8\r\n\
             grpc-message: the%20message%20is%202049%20bytes,%20over%20the%20limit%20of%202048\
             %20bytes%20(limits.request_body_max_bytes)\r\n"
        );
        host.close();
    }
}

/// THE SDK'S WORDS, both images: every op of the carrier role (and `detach`, `adopt`) is REFUSED
/// naming the op (`not_served!`), as tcp, stdio and http answer. (`validate`'s words for a blob
/// that is no JSON object and a key this transport does not read cross the lifecycle VALIDATE slot,
/// which the facade does not cross: left out, handoff sth-p-d.)
#[test]
fn settings_and_the_unserved_ops_answer_the_sdks_words() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let refused = |op: &str| {
            (
                Outcome::Refused,
                format!("{op}: the grpc framer does not serve this op"),
            )
        };
        let got = host.unserved();
        let want = [
            "listen", "accept", "dial", "read", "write", "flush", "shut", "arrival", "detach",
            "adopt",
        ]
        .map(refused);
        assert_eq!(got, want);
        host.close();
    }
}

/// ONE STREAM'S REPLY HAS THE BACKPRESSURE AND THE BOUND A CONNECTION'S STREAM HAS (the transport
/// ABI's "A STREAM'S OWN BACKPRESSURE").
#[test]
fn one_streams_reply_is_answered_full_drains_writable_and_is_bounded() {
    use busbar_contract::abi::transport::{PIECE_WRITABLE, YIELD_STREAM_FULL};
    for img in [linked(), dropped()] {
        let settings = r#"{"limits.request_body_max_bytes":65536}"#;
        let mut host = Host::open(&img, settings, Caps(4096, 4096, 8));
        let fields = [("content-type", "application/grpc")];
        assert_eq!(host.begin_stream("/t.T/Unary", &fields), Outcome::Ready);
        let m = vec![7u8; 60_000];
        let full = (0..40).find(|_| {
            let (r, flags, _) = host.emit_held(1, &m, true);
            assert_eq!(r, Outcome::Ready);
            flags & YIELD_STREAM_FULL != 0
        });
        assert!(
            full.is_some(),
            "the reply's queue reached its high-water mark"
        );
        assert_eq!(
            host.emit_drain(1),
            Outcome::Ready,
            "the far end reads again"
        );
        let writable: Vec<&Got> = host
            .got
            .iter()
            .filter(|g| g.flags & PIECE_WRITABLE != 0)
            .collect();
        assert_eq!(writable.len(), 1, "one writable piece once drained");

        let cut = (0..400).find_map(|_| match host.emit_held(1, &m, true) {
            (Outcome::Ready, _, _) => None,
            other => Some(other),
        });
        let (r, _, why) = cut.expect("a host emitting past the bound has the reply cut");
        assert_eq!(r, Outcome::Failed);
        assert_eq!(
            why,
            "emit: the stream's queue is past its bound: the far end is not reading"
        );
        assert_eq!(host.emit_drain(1), Outcome::Ready);
        let at = host.wire_log.len();
        assert_eq!(host.finish_final(0, b"", b""), Outcome::Ready);
        assert_eq!(
            String::from_utf8_lossy(&host.wire_log[at..]),
            "grpc-status: 8\r\ngrpc-message: the%20stream's%20queue%20is%20past%20its%20bound:\
             %20the%20far%20end%20is%20not%20reading\r\n",
            "the cut reply closes RESOURCE_EXHAUSTED, never OK"
        );
        host.close();
    }
}

/// A FINAL TAIL WHOSE SPAN LIES OUTSIDE ITS BYTES IS REFUSED IN WORDS, never read as no message:
/// `finish` fails naming the span, writes nothing, and leaves the call for the host's fallback
/// refusal to close.
#[test]
fn a_final_tail_whose_span_lies_outside_its_bytes_is_refused_in_words() {
    use busbar_contract::abi::mechanism::call::Span;
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        host.begin_stream("/t.T/Unary", &[("content-type", "application/grpc")]);
        let at = host.wire_log.len();
        let past = Span { offset: 2, len: 10 };
        let none = Span { offset: 0, len: 0 };
        assert_eq!(
            host.finish_spans(5, b"gone", past, none),
            (
                Outcome::Failed,
                "finish: the final message lies outside the close's bytes".to_owned()
            )
        );
        assert_eq!(host.wire_log.len(), at, "nothing written");
        assert_eq!(
            host.finish_spans(5, b"gone", none, past),
            (
                Outcome::Failed,
                "finish: the final details lie outside the close's bytes".to_owned()
            )
        );
        assert_eq!(host.refuse_as(1, b"", 500), Outcome::Ready);
        assert!(
            String::from_utf8_lossy(&host.wire_log[at..]).contains("grpc-status: 2\r\n"),
            "the fallback refusal closes the call"
        );
        host.close();
    }
}

/// A HOST BUFFER TOO SMALL FOR `locate`'S ANSWER IS A SHORT ANSWER, never a truncated success,
/// whichever buffer is short (the framer's own head lines too, which every call is owed), and on
/// the listener path the offer's. Through the dispatcher a FAILED `locate` stating a needed size
/// is its SHORT re-call; the needed sizes and the text it states are the re-call's, which the
/// facade does not read (left out, handoff sth-p-d).
#[test]
fn locate_answers_short_for_any_buffer_too_small() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let target = "https://peer.test";
        for (k, caps) in [
            [3, 256, 64, 256],
            [256, 3, 64, 256],
            [256, 256, 1, 256],
            [256, 256, 64, 5],
        ]
        .into_iter()
        .enumerate()
        {
            let r = host.locate_lent(target, false, caps);
            assert!(matches!(r, Lent::Short), "buffer {k}: {r:?}");
        }
        let r = host.locate_lent("", true, [0, 0, 2, 0]);
        assert!(matches!(r, Lent::Short), "the listener's offer: {r:?}");
        host.close();
    }
}

/// EVERY OP'S TEXT NAMES ITS OP (`<op>: <reason>`, the kind's grammar): an op on no such framing.
/// (An op with no open instance, and a stream failed on an accepted connection, are left out:
/// the facade crosses only an open instance, and a connection framing's answer leases its
/// retained-input report, which the dispatcher reads only inside a framing scope the facade does
/// not open; handoff sth-p-d.)
#[test]
fn every_ops_text_names_its_op() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        assert_eq!(
            host.ingest_text(999),
            (Outcome::Failed, "ingest: no such framing".to_owned())
        );
        assert_eq!(
            host.timer_text(999),
            (Outcome::Failed, "timer: no such framing".to_owned())
        );
        host.close();
    }
}

/// A TARGET CARRYING USERINFO IS REFUSED AT `locate` AND AT `begin`, as http and ws refuse it, and
/// never echoed: a credential never rides a URL.
#[test]
fn a_target_carrying_userinfo_is_refused_and_never_echoed() {
    use busbar_contract::abi::host::service::SCHEME_SECURE;
    let target = "https://user:secret@peer.test";
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let Lent::Answered(r, _, why) = host.locate_lent(target, false, [256, 256, 64, 256]) else {
            panic!("locate answered SHORT at roomy buffers")
        };
        assert_eq!(
            (r, why.as_str()),
            (
                Outcome::Failed,
                "locate: the target carries userinfo; credentials never ride a URL"
            )
        );
        let (r, why) = host.begin_text(|i| {
            i.side(SIDE_DIAL).scheme(SCHEME_SECURE).target(target);
        });
        assert_eq!(
            (r, why.as_str()),
            (
                Outcome::Failed,
                "begin: the target carries userinfo; credentials never ride a URL"
            )
        );
        assert!(!why.contains("secret"));
        host.close();
    }
}

/// Zero-capacity hosts receive the same required-size response as every short buffer (through the
/// dispatcher: the SHORT re-call; its needed and written sizes are the re-call's, left out,
/// handoff sth-p-d), and a buffer of the needed size is written whole.
#[test]
fn locate_requires_its_defaults_buffer_even_at_zero_capacity() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let needed = b"content-type: application/grpc\r\nte: trailers\r\n".len() as u64;
        for cap in [0, 1, needed as usize - 1] {
            let r = host.locate_lent("http://peer.test", false, [256, 256, 64, cap]);
            assert!(matches!(r, Lent::Short), "cap {cap}: {r:?}");
        }
        let Lent::Answered(outcome, defaults_written, _) =
            host.locate_lent("http://peer.test", false, [256, 256, 64, needed as usize])
        else {
            panic!("locate answered SHORT at the needed size")
        };
        assert_eq!(outcome, Outcome::Ready);
        assert_eq!(defaults_written, needed);
        host.close();
    }
}

/// Existing timer outputs carry the deadline in either door, including tiny output sinks.
#[test]
fn a_body_only_deadline_yields_cancellation_and_cannot_finish_successfully() {
    for img in [linked(), dropped()] {
        for caps in [ROOMY, TIGHT] {
            let mut host = Host::open(&img, "{}", caps);
            let deadline = host.now + 1_000_000;
            assert_eq!(
                host.begin_stream(
                    "/t.T/Unary",
                    &[("content-type", "application/grpc"), ("grpc-timeout", "1m")]
                ),
                Outcome::Ready
            );
            assert_eq!(host.next_deadline(), Some(deadline));
            assert_eq!(host.advance(deadline - 1), Outcome::Ready);
            assert!(host.got.iter().all(|piece| !piece.failed()));
            assert_eq!(host.advance(deadline), Outcome::Ready);
            assert!(host.got.iter().any(Got::failed));
            assert_eq!(host.next_deadline(), None);
            let wire_before = host.wire_log.len();
            assert_eq!(host.emit(1, b"too late", true, 0), Outcome::Ready);
            assert_eq!(host.wire_log.len(), wire_before);
            assert_eq!(host.finish_final(0, b"", b""), Outcome::Ready);
            assert_eq!(
                &host.wire_log[wire_before..],
                b"grpc-status: 4\r\ngrpc-message: deadline%20exceeded\r\n"
            );
            host.close();
        }
    }
}

/// A ONE-STREAM CLOSE IS THE CALL'S LAST ANSWER: a close stating success while a reply message is
/// half written cannot be success, and nothing comes after it to refuse the call, so it closes
/// `INTERNAL` in the framer's words (the half message dropped) and the framing is let go.
#[test]
fn a_success_close_inside_a_reply_message_closes_internal_and_lets_the_call_go() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        host.begin_stream("/t.T/Unary", &[("content-type", "application/grpc")]);
        assert_eq!(host.emit(1, b"half", false, 0), Outcome::Ready);
        let at = host.wire_log.len();
        assert_eq!(host.finish_final(0, b"", b""), Outcome::Ready);
        let block = String::from_utf8_lossy(&host.wire_log[at..]).into_owned();
        assert!(block.contains("grpc-status: 13\r\n"), "{block}");
        assert!(!block.contains("grpc-status: 0\r\n"), "{block}");
        assert!(!block.contains("half"), "{block}");
        assert_eq!(
            host.finish_final(0, b"", b""),
            Outcome::Failed,
            "the closed call is no longer held"
        );
        host.close();
    }
}

/// `begin` REFUSES WHAT IT CANNOT SERVE IN ITS OWN WORDS: a dialled target that is not text or not
/// a URL, and a side it does not know; and none of them leaves a framing. (A policy it cannot read
/// rides the `in`'s head extensions, which the facade's loans do not lend: left out, handoff
/// sth-p-d.)
#[test]
fn begin_names_why_it_cannot_serve_a_target_a_side_or_a_policy() {
    let not_text = [0xff_u8, 0xfe];
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        assert_eq!(
            host.begin_text(|i| {
                i.side(SIDE_DIAL).target(not_text);
            }),
            (Outcome::Failed, "begin: the target is not text".to_owned())
        );
        assert_eq!(
            host.begin_text(|i| {
                i.side(SIDE_DIAL).target("not a url");
            }),
            (Outcome::Failed, "begin: the target is not a URL".to_owned())
        );
        assert_eq!(
            host.begin_text(|i| {
                i.side(99);
            }),
            (
                Outcome::Failed,
                "begin: the side is neither accept nor dial".to_owned()
            )
        );
        host.close();
    }
}

/// `locate` SAYS WHY A TARGET CANNOT BE DIALLED when it is not a URL at all.
#[test]
fn locate_names_a_target_that_is_not_a_url() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let Lent::Answered(r, _, why) = host.locate_lent("http://[::1", false, [256, 256, 64, 256])
        else {
            panic!("locate answered SHORT at roomy buffers")
        };
        assert_eq!(
            (r, why.as_str()),
            (Outcome::Failed, "locate: the target is not a URL")
        );
        host.close();
    }
}

/// A connection whose security agreed a protocol other than `h2` is refused at `begin` (moved here
/// from `peers.rs`, whose other cases left with the connection framings; handoff sth-p-d).
#[test]
fn a_connection_that_agreed_another_protocol_is_refused_at_begin() {
    let mut host = Host::open(&linked(), "{}", ROOMY);
    let r = host.try_begin(SIDE_DIAL, "https://peer.test", "http/1.1");
    println!("PROOF agreed http/1.1: begin answers {r:?}");
    assert_eq!(r, Outcome::Refused);
    host.close();
}

/// `encode` WRITES ONE CALL OR SAYS WHY IT CANNOT: the target head word wins over an envelope
/// `path`, and a field that is not text, a line that cannot be written, or a wire buffer too small
/// for the call is a failure in the op's words.
#[test]
fn encode_names_what_the_envelope_cannot_express_and_what_does_not_fit() {
    for img in [linked(), dropped()] {
        let mut host = Host::open(&img, "{}", ROOMY);
        let wire = host.encode("/pkg.Svc/Call", &[("path", "/ignored"), ("x-a", "1")], b"b");
        let head = String::from_utf8_lossy(&wire);
        assert_eq!(head.matches("path: ").count(), 1, "{head}");
        assert!(
            head.starts_with("path: /pkg.Svc/Call\r\nx-a: 1\r\n"),
            "{head}"
        );
        assert!(!head.contains("/ignored"));

        let not_text = [0xff_u8];
        let bad_name: [(&[u8], &[u8]); 1] = [(&not_text, b"v")];
        let bad_line: [(&[u8], &[u8]); 1] = [(b"x-a", b"one\r\ntwo")];
        let fine: [(&[u8], &[u8]); 1] = [(b"x-a", b"v")];
        let mut encode = |fields: &[(&[u8], &[u8])], wire_cap: usize| {
            host.encode_text("/pkg.Svc/Call", fields, wire_cap)
        };
        assert_eq!(
            encode(&bad_name, 4096),
            (
                Outcome::Failed,
                "encode: a field name is not text".to_owned()
            )
        );
        assert_eq!(
            encode(&bad_line, 4096),
            (
                Outcome::Failed,
                "encode: the envelope cannot be expressed on this wire".to_owned()
            )
        );
        assert_eq!(
            encode(&fine, 8),
            (
                Outcome::Failed,
                "encode: the rendered call is larger than the wire buffer".to_owned()
            )
        );
        host.close();
    }
}
