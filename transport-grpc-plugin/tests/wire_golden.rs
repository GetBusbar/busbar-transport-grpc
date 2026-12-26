// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Byte-for-byte wire golden test against `wire_golden.txt`.
//! `date` headers are masked and HTTP/2 header blocks are canonicalized free of HPACK dynamic-table state.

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

fn h2(kind: u8, flags: u8, id: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len() as u32;
    let mut f = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, kind, flags];
    f.extend_from_slice(&id.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn lit(name: &str, value: &str) -> Vec<u8> {
    let mut f = vec![0, name.len() as u8];
    f.extend_from_slice(name.as_bytes());
    f.push(value.len() as u8);
    f.extend_from_slice(value.as_bytes());
    f
}

fn message(payload: &[u8]) -> Vec<u8> {
    let mut m = vec![0, 0, 0, 0, payload.len() as u8];
    m.extend_from_slice(payload);
    m
}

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

// Macro instead of fn so temporary `parts` slices get lifetime-extended into the `steps` array.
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

    let mut first = PREFACE.to_vec();
    first.extend(h2(SETTINGS, 0, 0, &[]));
    first.extend(call(1, "/pkg.Svc/Unary", &[], 0));
    first.extend(h2(DATA, END_STREAM, 1, &message(b"ping")));
    let mut more = h2(SETTINGS, ACK, 0, &[]);
    more.extend(call(3, "/pkg.Svc/Stream", &[("grpc-timeout", "5S")], 0));
    let whole = message(b"0123456789");
    more.extend(h2(DATA, 0, 3, &whole[..9]));
    more.extend(h2(PING, 0, 0, &[1, 2, 3, 4, 5, 6, 7, 8]));
    let rest = h2(DATA, END_STREAM, 3, &whole[9..]);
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
        Step::Begin(conn(tp::ROLE_SERVER, "h2", &first)),
        Step::Ingest(&more),
        Step::Ingest(&rest),
        Step::Ingest(&calls),
        emit!(
            1,
            tp::E_HEAD | tp::E_BODY | tp::E_TRAILERS | tp::E_END,
            0,
            &[&reply_head, &reply, &ok, &[]],
        ),
        emit!(2, tp::E_HEAD, 0, &[&reply_head]),
        emit!(2, tp::E_BODY, 0, &[&reply]),
        emit!(2, tp::E_BODY, 0, &[&reply]),
        emit!(2, tp::E_TRAILERS | tp::E_END, 0, &[&failed, &[]]),
        emit!(3, tp::E_REFUSE, 503, &[b"busy"]),
        emit!(4, tp::E_RESET, tp::RESET_STALLED, &[]),
        emit!(5, tp::E_HEAD, tp::SH_END_STREAM, &[&reply_head]),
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
        Step::Begin(conn(tp::ROLE_SERVER, "h2", &first)),
        emit!(0, tp::E_CLOSE, tp::CR_REVOKED, &[]),
        Step::Ingest(b""),
        Step::Begin(conn(tp::ROLE_SERVER, "", &first)),
        Step::Ingest(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n"),
        Step::Begin(conn(tp::ROLE_SERVER, "http/1.1", b"")),
        Step::Begin(conn(tp::ROLE_DATAGRAM, "h2", b"")),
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
        emit!(0, tp::E_HEAD, 0, &[&dial]),
        emit!(5, tp::E_RESET, 0, &[]),
        Step::Timer,
        Step::Ingest(&ping),
        emit!(0, tp::E_CLOSE, tp::CR_NORMAL, &[]),
        Step::Ingest(b""),
        Step::Begin(conn(tp::ROLE_CLIENT, "", b"")),
        emit!(0, tp::E_HEAD, 0, &[&dial]),
        Step::Ingest(b""),
    ];
    let mut wire = transport(plugin, b"{}", &steps);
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

/// One gRPC message that is `len` bytes on the wire, prefix included.
fn message_of(len: usize) -> Vec<u8> {
    let payload = u32::try_from(len - 5).expect("a message a prefix can state");
    let mut m = vec![0];
    m.extend_from_slice(&payload.to_be_bytes());
    m.resize(len, 7);
    m
}

/// `body` as DATA frames of the largest size this image takes.
fn data(id: u32, body: &[u8]) -> Vec<u8> {
    body.chunks(16_384)
        .flat_map(|chunk| h2(DATA, 0, id, chunk))
        .collect()
}

/// The records of the answers to `steps`, as tag and body.
fn records(log: &str, steps: std::ops::Range<usize>) -> Vec<(u16, Vec<u8>)> {
    let mut records = Vec::new();
    for step in steps {
        let label = format!("{step}.");
        let line = log
            .lines()
            .find(|line| line.starts_with(&label))
            .expect("the step's answer");
        let hex = line.rsplit(' ').next().unwrap_or_default().as_bytes();
        let bytes: Vec<u8> = hex
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let mut rest = &bytes[..];
        while let Some((head, body)) = rest.split_first_chunk::<8>() {
            let [a, b, _, _, len @ ..] = *head;
            let len = u32::from_ne_bytes(len) as usize;
            records.push((u16::from_ne_bytes([a, b]), body[..len].to_vec()));
            rest = &body[len.next_multiple_of(8)..];
        }
    }
    records
}

/// The body bytes core was handed for `stream`.
fn body_told(log: &str, steps: std::ops::Range<usize>, stream: u64) -> usize {
    records(log, steps)
        .iter()
        .filter(|(tag, body)| *tag == tp::tag::STREAM_BODY && body[..8] == stream.to_ne_bytes())
        .map(|(_, body)| body.len() - 16)
        .sum()
}

/// The WINDOW_UPDATE frames written, as wire stream and increment.
fn window_updates(log: &str, steps: std::ops::Range<usize>) -> Vec<(u32, u32)> {
    const WINDOW_UPDATE: u8 = 8;
    let wire: Vec<u8> = records(log, steps)
        .iter()
        .filter(|(tag, _)| *tag == tp::tag::WIRE_PART)
        .flat_map(|(_, body)| body[16..].to_vec())
        .collect();
    let mut updates = Vec::new();
    let mut rest = &wire[..];
    while let Some((head, tail)) = rest.split_first_chunk::<9>() {
        let [a, b, c, kind, _, id @ ..] = *head;
        let (payload, next) = tail.split_at(u32::from_be_bytes([0, a, b, c]) as usize);
        if kind == WINDOW_UPDATE {
            let increment = u32::from_be_bytes(payload.try_into().unwrap());
            updates.push((u32::from_be_bytes(id), increment));
        }
        rest = next;
    }
    updates
}

fn consumed(stream: u64, credit: u64) -> Step<'static> {
    Step::Emit {
        stream,
        pieces: tp::E_CONSUMED,
        arg: 0,
        credit,
        parts: &[],
    }
}

const MIB: usize = 1 << 20;

/// No window was reopened in the answers to `steps`.
fn assert_shut(log: &str, steps: std::ops::Range<usize>, why: &str) {
    let updates = window_updates(log, steps);
    assert!(updates.is_empty(), "{why}: {updates:?}");
}

#[test]
fn a_dialled_answers_window_reopens_by_exactly_the_credit_core_states() {
    const BODY: usize = 40 * 16_384;
    let head = dial_head(Some("/pkg.Svc/Down"), None);
    let mut far = h2(SETTINGS, 0, 0, &[]);
    far.extend(h2(SETTINGS, ACK, 0, &[]));
    far.extend(answer(1, &[], 0));
    far.extend(data(1, &message_of(BODY)));
    let log = transport(
        &busbar_transport_grpc::PLUGIN,
        b"{}",
        &[
            Step::Begin(conn(tp::ROLE_CLIENT, "h2", b"")),
            emit!(0, tp::E_HEAD | tp::E_END, 0, &[&head, &[]]),
            Step::Ingest(&far),
            consumed(1, 300_000),
            consumed(1, 355_360),
            consumed(1, 1),
        ],
    );
    assert_eq!(body_told(&log, 2..3, 1), BODY);
    assert_shut(
        &log,
        2..3,
        "handing the body to core reopened a window core still holds",
    );
    assert_eq!(window_updates(&log, 3..4), [(1, 300_000)]);
    assert_eq!(window_updates(&log, 4..5), [(1, 355_360)]);
    assert_shut(
        &log,
        5..6,
        "credit past what core was handed reopened the window",
    );
}

#[test]
fn a_dialled_answer_that_ended_keeps_its_window_until_core_consumed_it() {
    let head = dial_head(Some("/pkg.Svc/Down"), None);
    let body = message_of(MIB);
    let mut far = h2(SETTINGS, 0, 0, &[]);
    far.extend(h2(SETTINGS, ACK, 0, &[]));
    for id in [1, 3] {
        far.extend(answer(id, &[], 0));
        far.extend(data(id, &body));
        let trailers = lit("grpc-status", "0");
        far.extend(h2(HEADERS, END_HEADERS | END_STREAM, id, &trailers));
    }
    let log = transport(
        &busbar_transport_grpc::PLUGIN,
        b"{}",
        &[
            Step::Begin(conn(tp::ROLE_CLIENT, "h2", b"")),
            emit!(0, tp::E_HEAD | tp::E_END, 0, &[&head, &[]]),
            emit!(0, tp::E_HEAD | tp::E_END, 0, &[&head, &[]]),
            Step::Ingest(&far),
            Step::Timer,
            Step::Timer,
            Step::Timer,
            Step::Timer,
            consumed(1, MIB as u64),
            consumed(2, MIB as u64),
        ],
    );
    let ends = records(&log, 3..8)
        .iter()
        .filter(|(tag, _)| *tag == tp::tag::STREAM_END)
        .count();
    assert_eq!(ends, 2, "both answers ended");
    for stream in [1, 2] {
        assert_eq!(body_told(&log, 3..8, stream), MIB);
    }
    assert_shut(
        &log,
        3..8,
        "an answer's end reopened a window core still holds",
    );
    // The connection's window stands at 2 MiB: h2 states an increment once it is half of that.
    assert_eq!(window_updates(&log, 8..9), [(0, MIB as u32)]);
    assert_shut(&log, 9..10, "h2 stated an increment under half the window");
}

/// The increments written for wire stream `id`, added up. Zero is the connection.
fn reopened(log: &str, steps: std::ops::Range<usize>, id: u32) -> u32 {
    window_updates(log, steps)
        .iter()
        .filter(|(stream, _)| *stream == id)
        .map(|(_, increment)| increment)
        .sum()
}

/// Two calls dialled on one connection, and the end of the far end's handshake.
fn two_calls<'a>(parts: &'a [&'a [u8]; 2]) -> ([Step<'a>; 3], Vec<u8>) {
    let mut far = h2(SETTINGS, 0, 0, &[]);
    far.extend(h2(SETTINGS, ACK, 0, &[]));
    let steps = [
        Step::Begin(conn(tp::ROLE_CLIENT, "h2", b"")),
        emit!(0, tp::E_HEAD | tp::E_END, 0, parts),
        emit!(0, tp::E_HEAD | tp::E_END, 0, parts),
    ];
    (steps, far)
}

#[test]
fn bytes_kept_from_core_reopen_their_window_here_and_only_once() {
    const FRAME: usize = 16_384;
    const JUNK: usize = MIB - FRAME;
    let head = dial_head(Some("/pkg.Svc/Down"), None);
    let mut status = lit(":status", "503");
    status.extend(lit("content-type", "application/grpc"));
    let mut far = h2(SETTINGS, 0, 0, &[]);
    far.extend(h2(SETTINGS, ACK, 0, &[]));
    far.extend(h2(HEADERS, END_HEADERS, 1, &status));
    far.extend(data(1, &message_of(FRAME)));
    // No gRPC message starts with this byte: from here the body is the HTTP error's own, and core sees none of it.
    let junk = data(1, &vec![0xFF; JUNK]);
    far.extend_from_slice(&junk);
    let log = transport(
        &busbar_transport_grpc::PLUGIN,
        b"{}",
        &[
            Step::Begin(conn(tp::ROLE_CLIENT, "h2", b"")),
            emit!(0, tp::E_HEAD | tp::E_END, 0, &[&head, &[]]),
            Step::Ingest(&far),
            consumed(1, u64::MAX),
            Step::Ingest(&junk),
        ],
    );
    assert_eq!(body_told(&log, 2..5, 1), FRAME);
    assert_eq!(reopened(&log, 2..3, 1) as usize, JUNK);
    assert_shut(&log, 3..4, "core reopened what was kept from it");
    assert_eq!(
        reopened(&log, 4..5, 1) as usize,
        JUNK + FRAME,
        "the second run of bytes and the one message core consumed"
    );
}

#[test]
fn an_answer_the_far_end_resets_returns_its_window_once() {
    const RST_STREAM: u8 = 3;
    const CANCEL: [u8; 4] = [0, 0, 0, 8];
    let head = dial_head(Some("/pkg.Svc/Down"), None);
    let parts: [&[u8]; 2] = [&head, &[]];
    let (dialled, mut far) = two_calls(&parts);
    let body = message_of(MIB);
    let mut resets = Vec::new();
    for id in [1, 3] {
        far.extend(answer(id, &[], 0));
        far.extend(data(id, &body));
        resets.extend(h2(RST_STREAM, 0, id, &CANCEL));
    }
    let mut steps = Vec::from(dialled);
    steps.push(Step::Ingest(&far));
    steps.extend([Step::Timer, Step::Timer, Step::Timer, Step::Timer]);
    steps.push(Step::Ingest(&resets));
    steps.extend([consumed(1, MIB as u64), consumed(2, MIB as u64)]);
    let log = transport(&busbar_transport_grpc::PLUGIN, b"{}", &steps);
    for stream in [1, 2] {
        assert_eq!(body_told(&log, 3..8, stream), MIB);
    }
    assert_shut(&log, 3..8, "core consumed nothing yet");
    assert_eq!(reopened(&log, 8..9, 0) as usize, 2 * MIB);
    assert_shut(&log, 9..11, "a reset answer's window was reopened again");
}

#[test]
fn core_resetting_an_ended_answer_returns_its_window_once() {
    let head = dial_head(Some("/pkg.Svc/Down"), None);
    let parts: [&[u8]; 2] = [&head, &[]];
    let (dialled, mut far) = two_calls(&parts);
    let body = message_of(MIB);
    for id in [1, 3] {
        far.extend(answer(id, &[], 0));
        far.extend(data(id, &body));
        let trailers = lit("grpc-status", "0");
        far.extend(h2(HEADERS, END_HEADERS | END_STREAM, id, &trailers));
    }
    let mut steps = Vec::from(dialled);
    steps.push(Step::Ingest(&far));
    steps.extend([Step::Timer, Step::Timer, Step::Timer, Step::Timer]);
    steps.push(emit!(1, tp::E_RESET, 0, &[]));
    steps.push(consumed(1, MIB as u64));
    let log = transport(&busbar_transport_grpc::PLUGIN, b"{}", &steps);
    assert_eq!(body_told(&log, 3..8, 1), MIB);
    assert_shut(&log, 3..8, "core consumed nothing yet");
    assert_eq!(window_updates(&log, 8..9), [(0, MIB as u32)]);
    assert_shut(&log, 9..10, "a reset answer's window was reopened again");
}
