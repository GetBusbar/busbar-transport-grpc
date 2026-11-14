// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's statement passes the kind's own checks, its status rows class every canonical
//! `grpc-status`, and its settings read as their declarations say.

use busbar_contract::abi::transport::check::{
    check_claim_rows, check_claims, check_composes_over, check_fault_cover, check_fault_rows,
    check_settings, check_status_rows, check_tail,
};
use busbar_contract::abi::transport::{
    FAULT_CALLER, FAULT_HARD, FAULT_NONE, FAULT_TRANSIENT, ROLE_FRAMER, STATUS_CALLER_FAULT,
    STATUS_FAR_END_FAULT, STATUS_OTHER, STATUS_SUCCESS,
};

use super::{class_of, fault_of, read_settings, CLAIM_NAMES, STATEMENT, TAIL};
use crate::claims::CLAIMS;
use crate::meta::{COMPOSES_OVER, FAULT_ROWS, SETTINGS, STATUS_ROWS};

#[test]
fn the_tail_is_a_framer_that_names_no_other_transport() {
    assert_eq!(check_tail(&TAIL), Ok(()));

    assert_eq!(check_claim_rows(STATEMENT.claims_len(), &TAIL), Ok(()));
    assert_eq!(CLAIM_NAMES.len(), CLAIMS.len());
    assert_eq!(check_claims(CLAIMS), Ok(()));
    assert_eq!(check_composes_over(COMPOSES_OVER), Ok(()));
    assert_eq!(check_status_rows(STATUS_ROWS, CLAIMS.len() as u64), Ok(()));
    assert_eq!(check_fault_rows(FAULT_ROWS, CLAIMS.len() as u64), Ok(()));
    assert_eq!(check_fault_cover(STATUS_ROWS, FAULT_ROWS), Ok(()));
    assert_eq!(check_settings(SETTINGS), Ok(()));
    assert_eq!(TAIL.role, ROLE_FRAMER);

    assert!(COMPOSES_OVER.is_empty());
    assert_eq!(TAIL.composes_over_len(), 0);
}

#[test]
fn every_canonical_status_has_the_class_its_http_mapping_gives_it() {
    assert_eq!(class_of(0), STATUS_SUCCESS);
    for code in [1, 3, 5, 6, 7, 8, 9, 10, 11, 16] {
        assert_eq!(class_of(code), STATUS_CALLER_FAULT, "code {code}");
    }
    for code in [2, 4, 12, 13, 14, 15] {
        assert_eq!(class_of(code), STATUS_FAR_END_FAULT, "code {code}");
    }
    assert_eq!(class_of(17), STATUS_OTHER);
}

/// Every code gRPC defines, stated as the breaker's reading. Written out rather than derived from
/// the table, so a row that drifted fails here: which codes penalise the destination, which take it
/// down across every pool, and which are the caller's own and cost the destination nothing.
#[test]
fn every_canonical_status_has_the_breakers_fault_reading() {
    let expect: [(u16, u8); 17] = [
        (0, FAULT_CALLER),
        (1, FAULT_CALLER),
        (2, FAULT_TRANSIENT),
        (3, FAULT_CALLER),
        (4, FAULT_TRANSIENT),
        (5, FAULT_CALLER),
        (6, FAULT_CALLER),
        (7, FAULT_HARD),
        (8, FAULT_TRANSIENT),
        (9, FAULT_CALLER),
        (10, FAULT_TRANSIENT),
        (11, FAULT_CALLER),
        (12, FAULT_CALLER),
        (13, FAULT_TRANSIENT),
        (14, FAULT_TRANSIENT),
        (15, FAULT_TRANSIENT),
        (16, FAULT_HARD),
    ];
    for (code, fault) in expect {
        assert_eq!(fault_of(code), fault, "code {code}");
    }
    assert_eq!(FAULT_ROWS.len(), expect.len(), "one row per code, no more");

    assert_eq!(fault_of(17), FAULT_NONE);
    assert_eq!(fault_of(200), FAULT_NONE);
}

#[test]
fn settings_read_as_declared_and_refuse_what_is_not() {
    let p = read_settings(b"").expect("absent reads as {}");
    assert_eq!(p.timeout.as_secs(), 300);
    assert_eq!(p.max_message_bytes, 33_554_432);

    // No more often than gRPC servers' default ping enforcement allows (gRFC A8: 5 minutes, two
    // strikes, then GOAWAY `too_many_pings`), so an idle call is never torn down for its pings.
    assert_eq!(
        p.keep_alive_interval,
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(p.keep_alive_timeout, std::time::Duration::from_secs(10));
    assert_eq!(p.windows, super::H2_WINDOWS);
    let p = read_settings(
        br#"{"limits.upstream_request_timeout_secs":5,"limits.request_body_max_bytes":1024}"#,
    )
    .expect("settings");
    assert_eq!((p.timeout.as_secs(), p.max_message_bytes), (5, 1024));
    let p = read_settings(
        br#"{"limits.upstream_request_timeout_secs":18446744073709551615,"limits.request_body_max_bytes":18446744073709551615}"#,
    )
    .expect("the schema maximum is accepted");
    assert_eq!(p.timeout, std::time::Duration::from_secs(u64::MAX));
    assert_eq!(p.max_message_bytes, usize::MAX);
    assert!(read_settings(b"not json").is_err());
    assert!(read_settings(br#"{"limits.upstream_request_timeout_secs":"5"}"#).is_err());
}

/// EACH DECLARED DEFAULT IS THE VALUE THE DOOR APPLIES when the setting is absent: the declaration
/// the host shows and validates, and the posture `open` reads from `{}`, never two facts.
#[test]
fn each_declared_default_is_the_value_an_absent_setting_reads_as() {
    use crate::meta::DEFAULT_TIMEOUT;
    use busbar_contract::abi::sdk::transport::DEFAULT_BODY_MAX;
    let p = read_settings(b"").expect("absent reads as {}");
    assert_eq!(DEFAULT_TIMEOUT.parse::<u64>(), Ok(p.timeout.as_secs()));
    assert_eq!(DEFAULT_BODY_MAX.parse::<usize>(), Ok(p.max_message_bytes));
}

/// AN ILL-TYPED OR ZERO SETTING IS REFUSED BY ITS NAME, in http's words (`settings: <key> must be a
/// count of <unit> above 0`, the kind's grammar): a zero timeout would fail every call at once, and
/// a zero ceiling would refuse every message.
#[test]
fn an_ill_typed_or_zero_setting_is_refused_by_its_name() {
    let why = |json: &[u8]| {
        read_settings(json)
            .err()
            .and_then(|r| r.text().map(str::to_owned))
    };
    let timeout =
        "settings: limits.upstream_request_timeout_secs must be a count of seconds above 0";
    let body = "settings: limits.request_body_max_bytes must be a count of bytes above 0";
    for (json, want) in [
        (
            &br#"{"limits.upstream_request_timeout_secs":"5"}"#[..],
            timeout,
        ),
        (br#"{"limits.upstream_request_timeout_secs":0}"#, timeout),
        (br#"{"limits.request_body_max_bytes":-1}"#, body),
        (br#"{"limits.request_body_max_bytes":0}"#, body),
    ] {
        assert_eq!(
            why(json).as_deref(),
            Some(want),
            "{}",
            String::from_utf8_lossy(json)
        );
    }
}

/// The tail states exactly the operations this door serves.
#[test]
fn the_tail_states_the_ops_the_door_serves() {
    use busbar_contract::abi::transport::{FACT_ACCEPTS, FACT_ADOPTS, FACT_DETACHES, FACT_DIALS};
    let ops = FACT_ACCEPTS | FACT_DIALS | FACT_DETACHES | FACT_ADOPTS;
    assert_eq!(TAIL.facts & ops, FACT_ACCEPTS | FACT_DIALS);
}

/// The claim declares only selector forms honored by routing.
#[test]
fn the_claim_declares_only_the_selector_forms_something_honours() {
    use busbar_contract::SelectorForm;
    assert_eq!(
        crate::claims::SELECTOR_FORMS,
        &[
            SelectorForm::ExactPath,
            SelectorForm::PrefixOneLevel,
            SelectorForm::PathPattern,
            SelectorForm::PathSuffix,
            SelectorForm::PathContains,
            SelectorForm::HeaderPresent,
            SelectorForm::HeaderPrefix,
        ]
    );
}

// DD-82 (TRANSPORT-TLS T3): the door's posture declares static HTTP/2 flow-control windows, 1 MiB
// per stream and 4 MiB per connection, on a dialled connection AND an accepted one, in place of
// hyper's adaptive (BDP) window. Driven here, through the door's own `read_settings` posture, by
// handwritten HTTP/2 far ends.

use crate::hyper_io::{Owed, Piece};
use crate::transport::Conn;

const SEC: u64 = 1_000_000_000;

/// One HTTP/2 frame read off a wire: (type, flags, stream, payload).
type H2Frame = (u8, u8, u32, Vec<u8>);

/// The client connection preface.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// One HTTP/2 frame.
fn h2(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let n = payload.len();
    let mut v = vec![(n >> 16) as u8, (n >> 8) as u8, n as u8, ty, flags];
    v.extend_from_slice(&stream.to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// The HTTP/2 frames in `wire` as (type, flags, stream, payload), a leading client preface skipped.
fn h2_frames(wire: &[u8]) -> Vec<H2Frame> {
    let wire = wire.strip_prefix(PREFACE).unwrap_or(wire);
    let mut out = Vec::new();
    let mut i = 0;
    while i + 9 <= wire.len() {
        let len =
            usize::from(wire[i]) << 16 | usize::from(wire[i + 1]) << 8 | usize::from(wire[i + 2]);
        let stream =
            u32::from_be_bytes([wire[i + 5], wire[i + 6], wire[i + 7], wire[i + 8]]) & 0x7fff_ffff;
        let end = (i + 9 + len).min(wire.len());
        out.push((wire[i + 3], wire[i + 4], stream, wire[i + 9..end].to_vec()));
        i += 9 + len;
    }
    out
}

/// The `SETTINGS_INITIAL_WINDOW_SIZE` (id 4) the first non-ACK SETTINGS in `frames` states, and
/// that frame's index.
fn initial_window(frames: &[H2Frame]) -> (usize, Option<u32>) {
    let at = frames
        .iter()
        .position(|(ty, flags, _, _)| *ty == 4 && flags & 0x1 == 0)
        .expect("a SETTINGS frame");
    let window = frames[at]
        .3
        .chunks_exact(6)
        .find(|p| u16::from_be_bytes([p[0], p[1]]) == 4)
        .map(|p| u32::from_be_bytes([p[2], p[3], p[4], p[5]]));
    (at, window)
}

/// Every `WINDOW_UPDATE` on stream 0 in `frames`: (index, increment).
fn connection_updates(frames: &[H2Frame]) -> Vec<(usize, u32)> {
    frames
        .iter()
        .enumerate()
        .filter(|(_, (ty, _, stream, p))| *ty == 8 && *stream == 0 && p.len() == 4)
        .map(|(i, (_, _, _, p))| {
            (
                i,
                u32::from_be_bytes([p[0], p[1], p[2], p[3]]) & 0x7fff_ffff,
            )
        })
        .collect()
}

/// The windows' assertions on one side's handshake frames.
fn assert_static_windows(side: &str, frames: &[H2Frame]) {
    let (settings, window) = initial_window(frames);
    assert_eq!(
        window,
        Some(1 << 20),
        "{side}: SETTINGS_INITIAL_WINDOW_SIZE is 1 MiB: {frames:?}"
    );
    let updates = connection_updates(frames);
    assert_eq!(
        updates.first().map(|(_, incr)| *incr),
        Some((4 << 20) - 65_535),
        "{side}: one WINDOW_UPDATE(0) raises the connection window to 4 MiB: {frames:?}"
    );
    assert!(
        updates[0].0 > settings,
        "{side}: the WINDOW_UPDATE follows the SETTINGS"
    );
}

/// A gRPC call's head and one message, as `encode` renders it.
fn call(path: &str, message: &[u8]) -> Vec<u8> {
    let body = crate::msg::frame(message);
    let mut out =
        crate::msg::render_head(&[("path", path.as_bytes())], Some(body.len())).expect("a head");
    out.extend_from_slice(&body);
    out
}

/// A dialled call on stream 1 at the door's posture, with the far end's SETTINGS (and its ACK of
/// ours) in; every byte the dial wrote so far.
fn dialled() -> (Conn, Vec<u8>) {
    let now = 5 * SEC;
    let posture = read_settings(b"").expect("defaults");
    let mut d = Conn::dial("http://peer.test:50051", posture, now).expect("dial");
    d.emit(1, &call("/pkg.Svc/Get", b"k"), true, 0, now)
        .expect("emit");
    let mut sent = Vec::new();
    for _ in 0..20 {
        d.drive(now);
        sent.extend(d.take_wire(usize::MAX));
        d.pieces().clear();
    }
    let mut far = h2(4, 0, 0, &[]);
    far.extend(h2(4, 0x1, 0, &[]));
    d.ingest(&far, false);
    for _ in 0..20 {
        d.drive(now);
        sent.extend(d.take_wire(usize::MAX));
        d.pieces().clear();
    }
    (d, sent)
}

/// The message bytes (length prefixes included, as pieces carry them) a stream's pieces hand up;
/// heads, trailers and failures excluded.
fn message_bytes(got: &[Piece], stream: u64) -> usize {
    got.iter()
        .filter(|p| p.stream == stream && !p.fields && p.status.is_none() && !p.failed)
        .map(|p| p.bytes.len())
        .sum()
}

#[test]
fn dial_sends_static_windows_settings() {
    let (_, sent) = dialled();
    assert!(sent.starts_with(PREFACE), "the dial opens with the preface");
    assert_static_windows("dial", &h2_frames(&sent));
}

/// Three full DATA frames of an answer, taken by the dial (no GOAWAY or `RST_STREAM`), draw no PING:
/// there is no BDP probe with static windows.
#[test]
fn dial_no_bdp_ping_after_three_frames() {
    let now = 5 * SEC;
    let (mut d, _) = dialled();

    let mut block = vec![0x88];
    block.extend_from_slice(&[0x00, 12]);
    block.extend_from_slice(b"content-type");
    block.push(16);
    block.extend_from_slice(b"application/grpc");
    let mut far = h2(1, 0x4, 1, &block);
    // One message of 3 x 16 384 bytes on the wire (its 5-byte prefix included), in three frames.
    let message = crate::msg::frame(&[7u8].repeat(3 * 16_384 - 5));
    for chunk in message.chunks(16_384) {
        far.extend(h2(0, 0, 1, chunk));
    }
    d.ingest(&far, false);

    let (mut sent, mut got) = (Vec::new(), Vec::new());
    for _ in 0..20 {
        d.drive(now);
        sent.extend(d.take_wire(usize::MAX));
        got.extend(d.pieces().drain(..));
    }
    let frames = h2_frames(&sent);
    assert_eq!(
        message_bytes(&got, 1),
        message.len(),
        "the message reached the host, framed: {got:?}"
    );
    assert!(
        !frames.iter().any(|(ty, _, _, _)| *ty == 7 || *ty == 3),
        "the dial took the frames (no GOAWAY or RST_STREAM): {frames:?}"
    );
    assert!(
        !frames.iter().any(|(ty, _, _, _)| *ty == 6),
        "no BDP PING after three DATA frames: {frames:?}"
    );
}

/// A client's preface and SETTINGS, then one HEADERS frame opening stream 1 with a gRPC call
/// (HPACK by hand: indexed and literal-without-indexing fields, no Huffman).
fn client_opening() -> Vec<u8> {
    let lit = |out: &mut Vec<u8>, s: &str| {
        out.push(u8::try_from(s.len()).expect("short"));
        out.extend_from_slice(s.as_bytes());
    };
    let mut block = vec![0x83, 0x86];
    block.push(0x04);
    lit(&mut block, "/pkg.Svc/Upload");
    block.push(0x01);
    lit(&mut block, "peer.test");
    block.extend_from_slice(&[0x0f, 0x10]);
    lit(&mut block, "application/grpc");
    block.push(0x00);
    lit(&mut block, "te");
    lit(&mut block, "trailers");
    let mut out = PREFACE.to_vec();
    out.extend(h2(4, 0, 0, &[]));
    out.extend(h2(1, 0x4, 1, &block));
    out
}

/// An accepted connection at the door's posture, a client's opening in; what it wrote back.
fn accepted() -> (Conn, Vec<u8>) {
    let now = 5 * SEC;
    let posture = read_settings(b"").expect("defaults");
    let mut a = Conn::accept(posture, now);
    a.ingest(&client_opening(), false);
    let mut wire = Vec::new();
    for _ in 0..20 {
        a.drive(now);
        wire.extend(a.take_wire(usize::MAX));
    }
    (a, wire)
}

#[test]
fn accept_sends_static_windows_settings() {
    let (_, wire) = accepted();
    assert_static_windows("accept", &h2_frames(&wire));
}

/// A 512 KiB upload from a client that honours only the grant the server's handshake gave (its
/// SETTINGS and connection `WINDOW_UPDATE`; no later `WINDOW_UPDATE` is waited for) reaches the host
/// whole: the static windows grant it up front. Red at 65 535 B: the message never completes.
#[test]
fn accept_large_upload_needs_no_window_update() {
    let now = 5 * SEC;
    let (mut a, wire) = accepted();
    let frames = h2_frames(&wire);
    let stream_grant = initial_window(&frames).1.unwrap_or(65_535) as usize;
    let conn_grant = 65_535
        + connection_updates(&frames)
            .iter()
            .map(|(_, incr)| *incr as usize)
            .sum::<usize>();
    let grant = stream_grant.min(conn_grant);

    let message = crate::msg::frame(&[7u8].repeat(512 * 1024));
    let mut far = h2(4, 0x1, 0, &[]);
    let mut sent = 0;
    let chunks: Vec<&[u8]> = message.chunks(16_384).collect();
    for (i, chunk) in chunks.iter().enumerate() {
        if sent + chunk.len() > grant {
            break;
        }
        let end = if i + 1 == chunks.len() { 0x1 } else { 0 };
        far.extend(h2(0, end, 1, chunk));
        sent += chunk.len();
    }
    a.ingest(&far, false);

    let mut got: Vec<Piece> = Vec::new();
    for _ in 0..200 {
        a.drive(now);
        drop(a.take_wire(usize::MAX));
        got.extend(a.pieces().drain(..));
    }
    assert_eq!(
        message_bytes(&got, 1),
        message.len(),
        "the whole framed message reached the host on the handshake's grant ({grant} B, {sent} B sent)"
    );
    assert_eq!(sent, message.len(), "the grant covers the whole upload");
    assert!(
        !got.iter().any(|p| p.stream == 1 && p.failed),
        "the call did not fail: {got:?}"
    );
}
