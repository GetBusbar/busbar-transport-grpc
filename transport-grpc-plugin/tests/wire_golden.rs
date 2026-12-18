// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plugin's wire, byte for byte: the golden transcript (`wire_golden.txt`) of every crossing core makes into this
//! image (describe, check, open, offer per side, an accepted connection's begin with its first call in the leftover,
//! ingest of HTTP/2 frames whole and in pieces, emit of a reply as one set and as separate pieces, a refusal, a reset
//! and E_CLOSE, timer, EOF, a dial's head, body and end and the far answer, refused begins, a refused open) was
//! recorded from the image before its port to the typed interface, and the image must answer exactly it. hyper states
//! a reply's `date` from the wall clock of the second it ran in, which the recorder writes as a fixed placeholder,
//! and records each HTTP/2 header block in canonical form (its header list, free of HPACK dynamic-table state).

mod golden;

use busbar_plugin_sdk::records::{tag, Reply, U32Rec, U64Rec, Writer};
use busbar_plugin_sdk::transport::{self as tp, ConnInfo};
use busbar_plugin_sdk::types::{Bytes, Str};
use golden::{transport, Step};

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const DATA: u8 = 0;
const HEADERS: u8 = 1;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;
const ACK: u8 = 1;

/// One HTTP/2 frame.
fn h2(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len() as u32;
    let mut f = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// One HPACK literal field without indexing, name and value as plain strings.
fn lit(name: &str, value: &str) -> Vec<u8> {
    let mut f = vec![0, name.len() as u8];
    f.extend_from_slice(name.as_bytes());
    f.push(value.len() as u8);
    f.extend_from_slice(value.as_bytes());
    f
}

/// A gRPC message, length-prefixed.
fn message(payload: &[u8]) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0, payload.len() as u8];
    m.extend_from_slice(payload);
    m
}

/// A gRPC request's headers on `id`.
fn call(id: u32, path: &str, extra: &[(&str, &str)], flags: u8) -> Vec<u8> {
    let content_type = extra
        .iter()
        .find(|(n, _)| *n == "content-type")
        .map_or("application/grpc", |(_, v)| *v);
    let mut block = Vec::new();
    for (n, v) in [
        (":method", "POST"),
        (":scheme", "http"),
        (":path", path),
        (":authority", "svc.test"),
        ("content-type", content_type),
        ("te", "trailers"),
    ] {
        block.extend(lit(n, v));
    }
    for (n, v) in extra {
        if *n != "content-type" {
            block.extend(lit(n, v));
        }
    }
    h2(HEADERS, END_HEADERS | flags, id, &block)
}

/// A far server's answer headers on `id`.
fn answer(id: u32, extra: &[(&str, &str)], flags: u8) -> Vec<u8> {
    let mut block = lit(":status", "200");
    block.extend(lit("content-type", "application/grpc"));
    for (n, v) in extra {
        block.extend(lit(n, v));
    }
    h2(HEADERS, END_HEADERS | flags, id, &block)
}

fn pairs(list: &[(&str, &str)]) -> Vec<u8> {
    let mut r = Reply::new();
    for (n, v) in list {
        r.put_pair(tag::PAIR, n, v.as_bytes()).unwrap();
    }
    r.as_bytes().to_vec()
}

fn status_head(status: u32, list: &[(&str, &str)]) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_pod(
        tag::H_STATUS,
        &U32Rec {
            value: status,
            _r: 0,
        },
    )
    .unwrap();
    for (n, v) in list {
        r.put_pair(tag::PAIR, n, v.as_bytes()).unwrap();
    }
    r.as_bytes().to_vec()
}

fn dial_head(path: Option<&str>, budget_ns: Option<u64>) -> Vec<u8> {
    let mut r = Reply::new();
    r.put_text(tag::H_METHOD, "POST").unwrap();
    if let Some(path) = path {
        r.put_text(tag::H_PATH, path).unwrap();
    }
    r.put_text(tag::H_AUTHORITY, "up.test").unwrap();
    r.put_pair(tag::PAIR, "x-req", b"1").unwrap();
    if let Some(value) = budget_ns {
        r.put_pod(tag::H_BUDGET_NS, &U64Rec { value }).unwrap();
    }
    r.as_bytes().to_vec()
}

fn conn<'a>(role: u32, alpn: &'a str, leftover: &'a [u8]) -> ConnInfo<'a> {
    ConnInfo {
        role,
        flags: 0,
        alpn: Str::new(alpn),
        sni: Str::new("svc.test"),
        peer: Str::new("192.0.2.9:50000"),
        local: Str::new("192.0.2.1:443"),
        tls_peer_cert: Bytes::EMPTY,
        leftover: Bytes::new(leftover),
        head: Bytes::EMPTY,
        local_fingerprint: Str::EMPTY,
        mono_ns: 1_000_000_000,
    }
}

/// One emit with no credit. A macro, not a fn: it expands to the `Step::Emit` literal in place, so the parts array
/// it is handed lives as long as the step list holding it (a fn argument's temporary would not).
macro_rules! emit {
    ($stream:expr, $pieces:expr, $arg:expr, $parts:expr $(,)?) => {
        Step::Emit {
            stream: $stream,
            pieces: $pieces,
            arg: $arg,
            credit: 0,
            parts: $parts,
        }
    };
}

#[test]
fn the_wire_is_the_recorded_golden() {
    let plugin = &busbar_transport_grpc::PLUGIN;

    // An accepted connection: the preface, empty SETTINGS and a whole unary call in the leftover.
    let mut first = PREFACE.to_vec();
    first.extend(h2(SETTINGS, 0, 0, &[]));
    first.extend(call(1, "/pkg.Svc/Unary", &[], 0));
    first.extend(h2(DATA, END_STREAM, 1, &message(b"ping")));
    // Then: the settings ack, a call with a deadline whose message arrives in two frames, a PING.
    let mut more = h2(SETTINGS, ACK, 0, &[]);
    more.extend(call(3, "/pkg.Svc/Stream", &[("grpc-timeout", "5S")], 0));
    let whole = message(b"0123456789");
    more.extend(h2(DATA, 0, 3, &whole[..9]));
    more.extend(h2(PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
    let rest = h2(DATA, END_STREAM, 3, &whole[9..]);
    // Three calls that core answers in three other ways, one refused by the framer, and one that truncates.
    let mut calls = call(5, "/pkg.Svc/Refused", &[], END_STREAM);
    calls.extend(call(7, "/pkg.Svc/Reset", &[], 0));
    calls.extend(call(9, "/pkg.Svc/Empty", &[], END_STREAM));
    calls.extend(call(
        11,
        "/pkg.Svc/Bad",
        &[("content-type", "text/plain")],
        END_STREAM,
    ));
    calls.extend(call(13, "/pkg.Svc/Truncated", &[], END_STREAM));

    let reply_head = status_head(200, &[("x-served", "1"), ("content-type", "ignored")]);
    let reply = message(b"pong");
    let ok = pairs(&[("grpc-status", "0")]);
    let failed = pairs(&[("grpc-status", "5"), ("grpc-message", "no such thing")]);
    let partial = message(b"abcdef");
    let half = &partial[..4];

    // A dialled connection: its calls and the far answer.
    let dial = dial_head(Some("/pkg.Svc/Dialled"), None);
    let dial_budget = dial_head(Some("/pkg.Svc/Budget"), Some(2_000_000_000));
    let dial_nopath = dial_head(None, None);
    let mut far = h2(SETTINGS, 0, 0, &[]);
    far.extend(h2(SETTINGS, ACK, 0, &[]));
    far.extend(answer(1, &[], 0));
    far.extend(h2(DATA, 0, 1, &message(b"reply")));
    far.extend(h2(
        HEADERS,
        END_HEADERS | END_STREAM,
        1,
        &lit("grpc-status", "0"),
    ));
    let trailers_only = answer(
        3,
        &[("grpc-status", "14"), ("grpc-message", "gone")],
        END_STREAM,
    );
    let ping = h2(PING, 0, 0, &[8, 7, 6, 5, 4, 3, 2, 1]);

    let steps = [
        Step::Offer(tp::ROLE_SERVER),
        Step::Offer(tp::ROLE_CLIENT),
        Step::Offer(9),
        // The accepted connection.
        Step::Begin(conn(tp::ROLE_SERVER, "h2", &first)),
        Step::Ingest(&more),
        Step::Ingest(&rest),
        Step::Ingest(&calls),
        // Call 1: a whole answer in one set.
        emit!(
            1,
            tp::E_HEAD | tp::E_BODY | tp::E_TRAILERS | tp::E_END,
            0,
            &[&reply_head, &reply, &ok, &[]],
        ),
        // Call 2: head, body, then trailers and end, each its own emit.
        emit!(2, tp::E_HEAD, 0, &[&reply_head]),
        emit!(2, tp::E_BODY, 0, &[&reply]),
        emit!(2, tp::E_BODY, 0, &[&reply]),
        emit!(2, tp::E_TRAILERS | tp::E_END, 0, &[&failed, &[]]),
        // Call 3 is refused, call 4 reset, call 5 is an empty answer, `/pkg.Svc/Bad` was refused 415 by the framer, and call 6 truncates.
        emit!(3, tp::E_REFUSE, 503, &[b"busy"]),
        emit!(4, tp::E_RESET, tp::RESET_STALLED, &[]),
        emit!(5, tp::E_HEAD, tp::SH_END_STREAM, &[&reply_head]),
        // Refused pieces.
        emit!(99, tp::E_BODY, 0, &[&reply]),
        emit!(0, tp::E_BODY, 0, &[&reply]),
        emit!(1, tp::E_HEAD | tp::E_RESET, 0, &[&reply_head, &[]]),
        emit!(6, tp::E_BODY, 1, &[&reply]),
        emit!(6, tp::E_REFUSE, 200, &[b"no"]),
        emit!(6, tp::E_FLUSH, 0, &[]),
        emit!(6, tp::E_BODY, 0, &[half]),
        emit!(6, tp::E_END, 0, &[&[]]),
        Step::Timer,
        Step::Ingest(&ping),
        emit!(0, tp::E_CLOSE, tp::CR_DRAIN, &[]),
        Step::Ingest(b""),
        Step::Drop,
        // A connection torn down as revoked, with a call open.
        Step::Begin(conn(tp::ROLE_SERVER, "h2", &first)),
        emit!(0, tp::E_CLOSE, tp::CR_REVOKED, &[]),
        Step::Ingest(b""),
        // Cleartext: HTTP/2 by prior knowledge; then garbage that is no HTTP/2.
        Step::Begin(conn(tp::ROLE_SERVER, "", &first)),
        Step::Ingest(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"),
        // Refused begins.
        Step::Begin(conn(tp::ROLE_SERVER, "http/1.1", b"")),
        Step::Begin(conn(tp::ROLE_DATAGRAM, "h2", b"")),
        // A dialled connection.
        Step::Begin(conn(tp::ROLE_CLIENT, "h2", b"")),
        emit!(0, tp::E_HEAD, 0, &[&dial]),
        emit!(1, tp::E_BODY, 0, &[&reply]),
        emit!(1, tp::E_END, 0, &[&[]]),
        Step::Ingest(&far),
        emit!(
            0,
            tp::E_HEAD | tp::E_BODY | tp::E_END,
            0,
            &[&dial_budget, &reply, &[]],
        ),
        Step::Ingest(&trailers_only),
        emit!(0, tp::E_HEAD, 0, &[&dial_nopath]),
        emit!(0, tp::E_HEAD, 0, &[&dial_budget]),
        emit!(4, tp::E_BODY, 0, &[half]),
        emit!(4, tp::E_END, 0, &[&[]]),
        emit!(5, tp::E_HEAD, 0, &[&dial]),
        emit!(5, tp::E_RESET, 0, &[]),
        Step::Timer,
        Step::Ingest(&ping),
        emit!(0, tp::E_CLOSE, tp::CR_NORMAL, &[]),
        Step::Ingest(b""),
        // A dialled connection the far end never answers: the connection ends under an open call.
        Step::Begin(conn(tp::ROLE_CLIENT, "", b"")),
        emit!(0, tp::E_HEAD, 0, &[&dial]),
        Step::Ingest(b""),
    ];
    let mut wire = transport(plugin, b"{}", &steps);
    // Settings stated: a small message bound and a short default deadline.
    let small = br#"{"limits.request_body_max_bytes":8,"limits.upstream_request_timeout_secs":1}"#;
    wire += &transport(
        plugin,
        small,
        &[
            Step::Begin(conn(tp::ROLE_SERVER, "h2", &first)),
            emit!(1, tp::E_BODY, 0, &[&reply]),
            Step::Timer,
        ],
    );
    wire += &transport(plugin, br#"{"bogus":1}"#, &[]);
    assert!(
        wire == std::hint::black_box(include_str!("wire_golden.txt")),
        "the wire moved; this image answers:\n<<<GOLDEN\n{wire}GOLDEN>>>"
    );
}
