// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine against a real HTTP/2 peer: `hyper`'s own client and server, each over a `MemIo` of its
//! own, with the engine's records carried between them the way core carries a conn's bytes. Each case
//! is a plugin arm of an IF §14 case: C-TRANSPORT-DEFAULTS (offer), C-GRPC-DEADLINE (H_BUDGET_NS),
//! C-TRANSPORT-REFUSE, C-TRANSPORT-BACKPRESSURE, C-TRANSPORT-CLOSE, plus the framing contract of §8.7
//! (head, body, trailers, end, reset) that the suite's own cases do not state byte for byte.

use std::convert::Infallible;
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Poll;
use std::time::Duration;

use busbar_plugin_abi::fail::refused::{R_INVALID, R_UNSUPPORTED};
use busbar_plugin_abi::fail::Fail;
use busbar_plugin_abi::memio::{MemIo, Output};
use busbar_plugin_abi::records::{tag as generic, Rec, Records, Reply, U32Rec, U64Rec, Writer};
use busbar_plugin_abi::transport::{
    tag, StreamBody, StreamFlow, StreamHead, StreamReset, CR_DRAIN, CR_REVOKED, E_BODY, E_CLOSE,
    E_END, E_HEAD, E_REFUSE, E_REFUSE_HEAD_SENT, E_RESET, E_TRAILERS, RESET_STALLED, ROLE_CLIENT,
    ROLE_DATAGRAM, ROLE_SERVER,
};
use bytes::Bytes;
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client;
use hyper::server::conn::http2 as server;

use crate::chan::{Chan, ChanBody};
use crate::engine::{H2Windows, Origin, Posture, Session};
use crate::msg;

type Raw = (u16, Vec<u8>);

fn posture() -> Posture {
    Posture {
        keep_alive_interval: None,
        keep_alive_timeout: Duration::from_secs(10),
        windows: H2Windows {
            stream: 1 << 20,
            conn: 4 << 20,
        },
        timeout: Duration::from_secs(300),
        max_message_bytes: 1 << 20,
    }
}

fn origin() -> Origin {
    Origin {
        scheme: "http",
        authority: "peer.test:80".to_owned(),
    }
}

/// `payload` in its length-prefixed form.
fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = msg::prefix(payload.len()).expect("short").to_vec();
    out.extend_from_slice(payload);
    out
}

/// The records of `bytes`, tag and body each.
fn recs(bytes: &[u8]) -> Vec<Raw> {
    Records::new(bytes)
        .map(|r| {
            let r = r.expect("well framed");
            (r.tag, r.body.to_vec())
        })
        .collect()
}

/// The records of `reply`.
/// The bytes an answer writes to the conn, as these tests have always read them: one `WRITE` entry per
/// WIRE_PART, holding the part's bytes (its 16-byte label dropped). Not a record of the interface any
/// more: the plain WRITE is retired, and every byte leaves as a labelled part.
const WRITE: u16 = 0x0100;

/// An answer's records, with each WIRE_PART read as its bytes (`WRITE`) and the records that only say
/// what the session is or how a stream's output ended (SESSION, WIRE_END) left out: the tests below are
/// about the events and the wire. The output model itself is proven by `output_model` at the end.
fn read(reply: &Reply) -> Vec<Raw> {
    recs(reply.as_bytes())
        .into_iter()
        .filter_map(|(tg, body)| match tg {
            tag::WIRE_PART => Some((WRITE, body.get(16..).unwrap_or_default().to_vec())),
            tag::SESSION | tag::WIRE_END => None,
            _ => Some((tg, body)),
        })
        .collect()
}

/// A stream head record: its stream, and its nested head records.
fn head_of(body: &[u8]) -> (u64, Vec<Raw>) {
    let rec = Rec {
        tag: tag::STREAM_HEAD,
        body,
    };
    let (head, tail) = rec.pod_tail::<StreamHead>().expect("a StreamHead");
    (head.stream, recs(tail))
}

/// A stream's id from a record that is exactly one stream (STREAM_END, FULL, WRITABLE, OPENED).
fn stream_of(body: &[u8]) -> u64 {
    Rec {
        tag: tag::STREAM_END,
        body,
    }
    .pod::<StreamFlow>()
    .expect("a StreamFlow")
    .stream
}

/// The text of the head record `tag` among `head`.
fn text_of(head: &[Raw], which: u16) -> Option<String> {
    head.iter()
        .find(|(tg, _)| *tg == which)
        .map(|(_, body)| String::from_utf8_lossy(body).into_owned())
}

/// The value of pair `name` among `head`.
fn pair_of(head: &[Raw], name: &str) -> Option<Vec<u8>> {
    head.iter()
        .filter(|(tg, _)| *tg == generic::PAIR)
        .find_map(|(_, body)| {
            let (n, v) = Rec {
                tag: generic::PAIR,
                body,
            }
            .pair()
            .expect("a pair");
            n.eq_ignore_ascii_case(name).then(|| v.to_vec())
        })
}

/// Head records core writes for an E_HEAD or a reply head.
fn head_bytes(f: impl FnOnce(&mut Reply)) -> Vec<u8> {
    let mut w = Reply::new();
    f(&mut w);
    w.as_bytes().to_vec()
}

fn status_head(status: u32, pairs: &[(&str, &str)]) -> Vec<u8> {
    head_bytes(|w| {
        w.put_pod(
            generic::H_STATUS,
            &U32Rec {
                value: status,
                _r: 0,
            },
        )
        .unwrap();
        for (n, v) in pairs {
            w.put_pair(generic::PAIR, n, v.as_bytes()).unwrap();
        }
    })
}

fn trailers_bytes(pairs: &[(&str, &str)]) -> Vec<u8> {
    head_bytes(|w| {
        for (n, v) in pairs {
            w.put_pair(generic::PAIR, n, v.as_bytes()).unwrap();
        }
    })
}

/// Move bytes between `session` and `peer` until neither has more to say. The session's records other
/// than WRITE and WAKE_AT are pushed on `core`.
fn settle(session: &mut Session, peer: &mut MemIo, now: u64, core: &mut Vec<Raw>) {
    let mut idle = 0;
    for _ in 0..400 {
        peer.run(now, 256);
        let mut from_peer = Reply::new();
        // The peer is a plain hyper conn with no label sink: its bytes leave as the connection's own.
        let _ = peer.flush(&mut from_peer, &mut Output::new());
        let mut bytes = Vec::new();
        for (tg, body) in read(&from_peer) {
            if tg == WRITE {
                bytes.extend(body);
            }
        }
        let mut out = Reply::new();
        let mut moved = !bytes.is_empty();
        if bytes.is_empty() {
            session.timer(now, &mut out).expect("timer");
        } else {
            session.ingest(&bytes, now, &mut out).expect("ingest");
        }
        for (tg, body) in read(&out) {
            if tg == WRITE {
                if !body.is_empty() {
                    peer.feed(&body);
                }
                moved = true;
            } else if tg != tag::WAKE_AT {
                core.push((tg, body));
                moved = true;
            }
        }
        idle = if moved { 0 } else { idle + 1 };
        if idle >= 4 {
            return;
        }
    }
    panic!("the session and its peer never settled");
}

/// What a test peer saw of one call's answer.
#[derive(Default)]
struct Seen {
    status: Option<StatusCode>,
    headers: Option<HeaderMap>,
    body: Option<Incoming>,
    data: Vec<u8>,
    trailers: Option<HeaderMap>,
    ended: bool,
    error: Option<String>,
}

type Shared<T> = Arc<Mutex<T>>;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One call a test peer made: its request body's channel, and what came back.
struct Call {
    request: Chan,
    seen: Shared<Seen>,
}

impl Call {
    fn status(&self) -> Option<StatusCode> {
        lock(&self.seen).status
    }
    fn header(&self, name: &str) -> Option<String> {
        lock(&self.seen)
            .headers
            .as_ref()
            .and_then(|h| h.get(name))
            .map(|v| v.to_str().expect("text").to_owned())
    }
    fn trailer(&self, name: &str) -> Option<String> {
        lock(&self.seen)
            .trailers
            .as_ref()
            .and_then(|h| h.get(name))
            .map(|v| v.to_str().expect("text").to_owned())
    }
    fn data(&self) -> Vec<u8> {
        lock(&self.seen).data.clone()
    }
    fn ended(&self) -> bool {
        lock(&self.seen).ended
    }
}

/// A test peer that dials the engine's accepted side: hyper's HTTP/2 client over a `MemIo`.
struct PeerClient {
    io: MemIo,
    sender: Shared<Option<client::SendRequest<ChanBody>>>,
}

impl PeerClient {
    fn new() -> Self {
        let mut io = MemIo::new();
        let (exec, timer, stream) = (io.executor(), io.timer(), io.io());
        let sender: Shared<Option<client::SendRequest<ChanBody>>> = Arc::default();
        let slot = sender.clone();
        let mut b = client::Builder::new(exec);
        // The connection window is wide, so only a stream's own window holds one stream back. That
        // window is stated, 1 MiB (the engine's own, `posture().windows.stream`), not left at
        // hyper's client default of 2 MiB: the backpressure bound counts it.
        b.timer(timer)
            .initial_stream_window_size(1 << 20)
            .initial_connection_window_size(16 << 20);
        io.spawn(async move {
            let (send, conn) = b
                .handshake::<_, ChanBody>(stream)
                .await
                .expect("the peer's handshake");
            *lock(&slot) = Some(send);
            let _ = conn.await;
        });
        Self { io, sender }
    }

    /// Start a call: `method` on `path`, with `headers`; its body is the returned call's `request`.
    fn call(&mut self, method: &str, path: &str, headers: &[(&str, &str)]) -> Call {
        let request = Chan::default();
        let seen: Shared<Seen> = Arc::default();
        let mut builder = Request::builder()
            .method(method)
            .uri(format!("http://peer.test{path}"))
            .version(http::Version::HTTP_2);
        for (n, v) in headers {
            builder = builder.header(*n, *v);
        }
        let req = builder.body(request.body()).expect("a request");
        let (slot, record) = (self.sender.clone(), seen.clone());
        self.io.spawn(async move {
            let mut send = poll_fn(|cx| match lock(&slot).clone() {
                Some(send) => Poll::Ready(send),
                None => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            poll_fn(|cx| send.poll_ready(cx))
                .await
                .expect("the peer's conn is ready");
            match send.send_request(req).await {
                Ok(response) => {
                    let (parts, body) = response.into_parts();
                    let mut s = lock(&record);
                    s.status = Some(parts.status);
                    s.headers = Some(parts.headers);
                    s.body = Some(body);
                }
                Err(e) => lock(&record).error = Some(e.to_string()),
            }
        });
        Call { request, seen }
    }

    /// Have the peer read `call`'s answer body to its end, from here on.
    fn read(&mut self, call: &Call) {
        let seen = call.seen.clone();
        self.io.spawn(async move {
            // Wait for the answer's head: the body is there once it is.
            let mut body = poll_fn(|cx| match lock(&seen).body.take() {
                Some(body) => Poll::Ready(body),
                None => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            })
            .await;
            loop {
                match poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                    Some(Ok(frame)) => match frame.into_data() {
                        Ok(data) => lock(&seen).data.extend_from_slice(&data),
                        Err(other) => {
                            if let Ok(trailers) = other.into_trailers() {
                                lock(&seen).trailers = Some(trailers);
                            }
                        }
                    },
                    Some(Err(e)) => {
                        lock(&seen).error = Some(e.to_string());
                        break;
                    }
                    None => break,
                }
            }
            lock(&seen).ended = true;
        });
    }
}

/// An accepted conn under test: the engine, its peer, and what the engine told core.
struct ServerWire {
    session: Session,
    peer: PeerClient,
    now: u64,
    core: Vec<Raw>,
}

impl ServerWire {
    fn new(posture: Posture) -> Self {
        let mut session = Session::accept(posture, origin());
        let mut peer = PeerClient::new();
        let mut out = Reply::new();
        session.open(&[], 1_000, &mut out).expect("the preface");
        for (tg, body) in read(&out) {
            if tg == WRITE {
                peer.io.feed(&body);
            }
        }
        Self {
            session,
            peer,
            now: 1_000,
            core: Vec::new(),
        }
    }

    fn settle(&mut self) {
        settle(
            &mut self.session,
            &mut self.peer.io,
            self.now,
            &mut self.core,
        );
    }

    fn advance(&mut self, ns: u64) {
        self.now += ns;
    }

    /// The records core has been told, taken.
    fn take(&mut self) -> Vec<Raw> {
        std::mem::take(&mut self.core)
    }

    /// One `emit`: its answer's records other than WRITE (which go to the peer), or the refusal.
    fn emit(&mut self, stream: u64, piece: u32, arg: u32, bytes: &[u8]) -> Result<Vec<Raw>, Fail> {
        // A reply's trailers are written at core's E_END (rule L8): these tests state a reply's trailers
        // as its end, so the end travels with them, as core sends it when it is holding nothing.
        let pieces = if piece == E_TRAILERS {
            E_TRAILERS | E_END
        } else {
            piece
        };
        let mut out = Reply::new();
        self.session
            .emit(stream, pieces, arg, &[bytes], self.now, &mut out)?;
        let mut answer = Vec::new();
        for (tg, body) in read(&out) {
            if tg == WRITE {
                if !body.is_empty() {
                    self.peer.io.feed(&body);
                }
            } else {
                answer.push((tg, body));
            }
        }
        Ok(answer)
    }

    /// The stream core is told of next: the first STREAM_HEAD among what it was told.
    fn stream(&mut self) -> u64 {
        self.settle();
        let head = self
            .core
            .iter()
            .find(|(tg, _)| *tg == tag::STREAM_HEAD)
            .expect("a stream head reached core");
        head_of(&head.1).0
    }
}

const GRPC: &[(&str, &str)] = &[("content-type", "application/grpc"), ("te", "trailers")];

fn tags(records: &[Raw]) -> Vec<u16> {
    records.iter().map(|(tg, _)| *tg).collect()
}

// ---- offer (C-TRANSPORT-DEFAULTS) ----

#[test]
fn offer_states_h2_and_on_a_dial_the_default_head_lines() {
    let mut w = Reply::new();
    crate::offer(ROLE_SERVER, &mut w).unwrap();
    let got = read(&w);
    assert_eq!(tags(&got), [tag::ALPN]);
    assert_eq!(got[0].1, b"h2");

    let mut w = Reply::new();
    crate::offer(ROLE_CLIENT, &mut w).unwrap();
    let got = read(&w);
    assert_eq!(tags(&got), [tag::ALPN, generic::PAIR, generic::PAIR]);
    assert_eq!(got[0].1, b"h2");
    let pairs: Vec<(String, String)> = got[1..]
        .iter()
        .map(|(_, body)| {
            let (n, v) = Rec {
                tag: generic::PAIR,
                body,
            }
            .pair()
            .unwrap();
            (n.to_owned(), String::from_utf8(v.to_vec()).unwrap())
        })
        .collect();
    assert_eq!(
        pairs,
        [
            ("content-type".to_owned(), "application/grpc".to_owned()),
            ("te".to_owned(), "trailers".to_owned())
        ]
    );
}

#[test]
fn offer_on_a_datagram_session_is_unsupported() {
    let e = crate::offer(ROLE_DATAGRAM, &mut Reply::new()).unwrap_err();
    assert_eq!(e.code(), R_UNSUPPORTED);
}

// ---- an accepted call ----

#[test]
fn an_accepted_call_is_a_stream_core_answers() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.push(Frame::data(Bytes::from(frame(b"hello"))));
    call.request.end();
    let stream = wire.stream();

    let told = wire.take();
    let head = told.iter().find(|(tg, _)| *tg == tag::STREAM_HEAD).unwrap();
    let (id, records) = head_of(&head.1);
    assert_eq!(id, stream);
    assert_eq!(
        text_of(&records, generic::H_METHOD).as_deref(),
        Some("POST")
    );
    assert_eq!(
        text_of(&records, generic::H_PATH).as_deref(),
        Some("/svc.Echo/Call")
    );
    assert_eq!(
        text_of(&records, generic::H_AUTHORITY).as_deref(),
        Some("peer.test")
    );
    assert_eq!(
        pair_of(&records, "content-type").as_deref(),
        Some(&b"application/grpc"[..])
    );
    // The request's message reaches core as the byte stream of its frames, then its end.
    let mut body = Vec::new();
    for (tg, rec) in told.iter().filter(|(tg, _)| *tg == tag::STREAM_BODY) {
        let (b, tail) = Rec {
            tag: *tg,
            body: rec,
        }
        .pod_tail::<StreamBody>()
        .unwrap();
        assert_eq!((b.stream, b.flags), (stream, 0));
        body.extend_from_slice(tail);
    }
    assert_eq!(body, frame(b"hello"));
    assert!(told
        .iter()
        .any(|(tg, rec)| *tg == tag::STREAM_END && stream_of(rec) == stream));

    // Core answers: head, one message, trailers.
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[("x-demo", "1")]))
        .unwrap();
    wire.emit(stream, E_BODY, 0, &frame(b"world")).unwrap();
    wire.emit(
        stream,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "0")]),
    )
    .unwrap();
    wire.peer.read(&call);
    wire.settle();

    assert_eq!(call.status(), Some(StatusCode::OK));
    assert_eq!(call.header("x-demo").as_deref(), Some("1"));
    assert_eq!(
        call.header("content-type").as_deref(),
        Some("application/grpc")
    );
    assert_eq!(call.data(), frame(b"world"));
    assert_eq!(call.trailer("grpc-status").as_deref(), Some("0"));
    assert!(call.ended());
}

#[test]
fn a_reply_with_no_message_is_one_trailers_only_frame() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[]))
        .unwrap();
    wire.emit(
        stream,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "3"), ("grpc-message", "bad%20name")]),
    )
    .unwrap();
    wire.peer.read(&call);
    wire.settle();
    // The status travels in the response head itself: the call was never answered by a separate
    // trailer block.
    assert_eq!(call.header("grpc-status").as_deref(), Some("3"));
    assert_eq!(call.header("grpc-message").as_deref(), Some("bad%20name"));
    assert!(call.data().is_empty());
    assert!(call.ended());
}

#[test]
fn a_hostile_encoded_grpc_message_is_relayed_byte_for_byte() {
    // A proxy hands `grpc-message` on exactly as it came: still percent-encoded, never decoded,
    // never escaped. Nothing in this plugin may turn a far end's message into text of its own.
    let hostile = "%1b%5b31m%e2%80%aebad";
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[]))
        .unwrap();
    wire.emit(
        stream,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "3"), ("grpc-message", hostile)]),
    )
    .unwrap();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("3"));
    assert_eq!(call.header("grpc-message").as_deref(), Some(hostile));
}

#[test]
fn a_call_that_is_not_grpc_is_answered_here_and_never_reaches_core() {
    let mut wire = ServerWire::new(posture());
    let get = wire.peer.call("GET", "/svc.Echo/Call", GRPC);
    let json = wire.peer.call(
        "POST",
        "/svc.Echo/Call",
        &[("content-type", "application/json")],
    );
    get.request.end();
    json.request.end();
    wire.settle();
    assert_eq!(get.status(), Some(StatusCode::METHOD_NOT_ALLOWED));
    assert_eq!(get.header("allow").as_deref(), Some("POST"));
    assert_eq!(json.status(), Some(StatusCode::UNSUPPORTED_MEDIA_TYPE));
    assert!(wire.take().iter().all(|(tg, _)| *tg != tag::STREAM_HEAD));
}

#[test]
fn a_compressed_call_is_answered_unimplemented_with_the_encodings_it_takes() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call(
        "POST",
        "/svc.Echo/Call",
        &[
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("grpc-encoding", "gzip"),
        ],
    );
    call.request.end();
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("12"));
    assert_eq!(
        call.header("grpc-accept-encoding").as_deref(),
        Some("identity")
    );
    assert!(wire.take().iter().all(|(tg, _)| *tg != tag::STREAM_HEAD));
}

#[test]
fn a_message_over_the_limit_fails_the_call_and_resets_its_stream() {
    let mut p = posture();
    p.max_message_bytes = 16;
    let mut wire = ServerWire::new(p);
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request
        .push(Frame::data(Bytes::from(frame(&[7; 100]))));
    let stream = wire.stream();
    wire.settle();
    wire.peer.read(&call);
    wire.settle();
    // RESOURCE_EXHAUSTED to the far end, naming the limit; core hears the reset.
    assert_eq!(call.header("grpc-status").as_deref(), Some("8"));
    let told = wire.take();
    assert!(told.iter().any(|(tg, rec)| {
        *tg == tag::STREAM_RESET
            && Rec {
                tag: *tg,
                body: rec,
            }
            .pod::<StreamReset>()
            .unwrap()
            .stream
                == stream
    }));
}

// ---- E_REFUSE (C-TRANSPORT-REFUSE) ----

#[test]
fn a_refusal_before_the_head_is_a_trailers_only_status() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_REFUSE, 429, b"budget").unwrap();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.status(), Some(StatusCode::OK));
    assert_eq!(call.header("grpc-status").as_deref(), Some("8"));
    assert_eq!(call.header("grpc-message").as_deref(), Some("budget"));
    assert!(call.data().is_empty());
}

#[test]
fn a_refusal_after_the_head_is_trailers() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[]))
        .unwrap();
    wire.emit(stream, E_BODY, 0, &frame(b"first")).unwrap();
    wire.emit(stream, E_REFUSE, 429 | E_REFUSE_HEAD_SENT, b"budget")
        .unwrap();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.data(), frame(b"first"));
    assert_eq!(call.trailer("grpc-status").as_deref(), Some("8"));
    assert_eq!(call.trailer("grpc-message").as_deref(), Some("budget"));
}

#[test]
fn a_refusal_status_outside_400_to_599_is_refused() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    for status in [200, 399, 600] {
        let e = wire.emit(stream, E_REFUSE, status, b"x").unwrap_err();
        assert_eq!(e.code(), R_INVALID, "{status}");
    }
}

#[test]
fn a_reply_ending_inside_a_message_closes_internal() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[]))
        .unwrap();
    let whole = frame(b"half a message");
    wire.emit(stream, E_BODY, 0, &whole[..whole.len() - 3])
        .unwrap();
    wire.emit(
        stream,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "0")]),
    )
    .unwrap();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.trailer("grpc-status").as_deref(), Some("13"));
}

// ---- backpressure (C-TRANSPORT-BACKPRESSURE) ----

#[test]
fn a_slow_reader_makes_the_stream_full_then_writable_and_nothing_is_lost() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let sibling = wire.peer.call("POST", "/svc.Echo/Other", GRPC);
    sibling.request.end();
    wire.settle();
    let heads: Vec<u64> = wire
        .take()
        .iter()
        .filter(|(tg, _)| *tg == tag::STREAM_HEAD)
        .map(|(_, body)| head_of(body).0)
        .collect();
    assert_eq!(heads.len(), 2);
    let (stream, other) = (heads[0], heads[1]);
    wire.emit(stream, E_HEAD, 0, &status_head(200, &[]))
        .unwrap();

    // The peer reads nothing, so its window closes and the queue climbs to the high-water mark.
    let piece = frame(&vec![0xAB; 64 * 1024]);
    let mut sent = Vec::new();
    let mut full_at = None;
    for n in 0..64 {
        let answer = wire.emit(stream, E_BODY, 0, &piece).unwrap();
        sent.extend_from_slice(&piece);
        wire.settle();
        if answer
            .iter()
            .any(|(tg, rec)| *tg == tag::STREAM_FULL && stream_of(rec) == stream)
        {
            full_at = Some(n);
            break;
        }
        assert!(
            answer.iter().all(|(tg, _)| *tg != tag::STREAM_FULL),
            "FULL is for the emitted stream only"
        );
    }
    let full_at = full_at.expect("the stream was answered full");
    assert!(full_at >= 8, "full too early: {full_at}");
    // The queue is bounded by the high-water mark and the piece that crossed it.
    assert!(sent.len() <= (1 << 20) + (1 << 20) + piece.len());

    // A sibling stream on the same conn completes meanwhile.
    wire.emit(other, E_HEAD, 0, &status_head(200, &[])).unwrap();
    wire.emit(other, E_BODY, 0, &frame(b"sibling")).unwrap();
    wire.emit(
        other,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "0")]),
    )
    .unwrap();
    wire.peer.read(&sibling);
    wire.settle();
    assert_eq!(sibling.data(), frame(b"sibling"));
    assert_eq!(sibling.trailer("grpc-status").as_deref(), Some("0"));

    // Granting room (the peer reads) yields STREAM_WRITABLE, and the response completes byte for byte.
    wire.take();
    wire.peer.read(&call);
    wire.settle();
    let told = wire.take();
    assert!(
        told.iter()
            .any(|(tg, rec)| *tg == tag::STREAM_WRITABLE && stream_of(rec) == stream),
        "the drained stream is writable: {:?}",
        tags(&told)
    );
    wire.emit(
        stream,
        E_TRAILERS,
        0,
        &trailers_bytes(&[("grpc-status", "0")]),
    )
    .unwrap();
    wire.settle();
    assert_eq!(call.data(), sent);
    assert_eq!(call.trailer("grpc-status").as_deref(), Some("0"));
}

#[test]
fn a_stalled_stream_before_its_head_ends_resource_exhausted() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    let stream = wire.stream();
    wire.emit(stream, E_RESET, RESET_STALLED, b"").unwrap();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("8"));
}

// ---- E_CLOSE (C-TRANSPORT-CLOSE) ----

/// The frame types of a run of HTTP/2 frames (after the 24-byte client preface when present).
fn frame_types(mut bytes: &[u8]) -> Vec<u8> {
    let mut types = Vec::new();
    while bytes.len() >= 9 {
        let len = usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2]);
        types.push(bytes[3]);
        if bytes.len() < 9 + len {
            break;
        }
        bytes = &bytes[9 + len..];
    }
    types
}

#[test]
fn closing_a_conn_writes_a_goaway_and_closes_with_nothing_else() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    call.request.end();
    wire.stream();
    wire.take();

    let mut out = Reply::new();
    wire.session
        .emit(0, E_CLOSE, CR_DRAIN, &[b""], wire.now, &mut out)
        .unwrap();
    let got = read(&out);
    // WRITE* then CLOSE: any other record in this answer is a fault.
    assert!(
        got.iter().all(|(tg, _)| *tg == WRITE || *tg == tag::CLOSE),
        "{:?}",
        tags(&got)
    );
    assert_eq!(got.last().map(|(tg, _)| *tg), Some(tag::CLOSE));
    let written: Vec<u8> = got
        .iter()
        .filter(|(tg, _)| *tg == WRITE)
        .flat_map(|(_, body)| body.clone())
        .collect();
    assert!(
        frame_types(&written).contains(&0x7),
        "a GOAWAY frame: {:?}",
        frame_types(&written)
    );
}

#[test]
fn a_revoked_close_ends_a_held_call_unauthenticated_with_a_reason() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    wire.stream();
    wire.take();

    let answer = wire.emit(0, E_CLOSE, CR_REVOKED, b"").unwrap();
    assert_eq!(answer.last().map(|(tg, _)| *tg), Some(tag::CLOSE));
    wire.settle();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("16"));
    assert!(
        call.header("grpc-message")
            .is_some_and(|why| why.contains("revoked")),
        "the status carries a reason"
    );
    assert!(
        call.ended(),
        "the revoked call ends without a clock advance"
    );
}

#[test]
fn a_drain_close_leaves_a_held_call_to_finish() {
    let mut wire = ServerWire::new(posture());
    let call = wire.peer.call("POST", "/svc.Echo/Call", GRPC);
    wire.stream();
    wire.take();

    let answer = wire.emit(0, E_CLOSE, CR_DRAIN, b"").unwrap();
    assert_eq!(answer.last().map(|(tg, _)| *tg), Some(tag::CLOSE));
    wire.settle();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.header("grpc-status"), None);
    assert!(!call.ended(), "a drain leaves the held call open");
}

// ---- deadlines ----

#[test]
fn an_accepted_call_whose_grpc_timeout_passes_ends_deadline_exceeded() {
    let mut wire = ServerWire::new(posture());
    let mut headers = GRPC.to_vec();
    headers.push(("grpc-timeout", "10m"));
    let call = wire.peer.call("POST", "/svc.Echo/Call", &headers);
    let stream = wire.stream();
    wire.take();
    wire.advance(20_000_000);
    wire.settle();
    wire.peer.read(&call);
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("4"));
    let told = wire.take();
    assert!(told.iter().any(|(tg, rec)| {
        *tg == tag::STREAM_RESET
            && Rec {
                tag: *tg,
                body: rec,
            }
            .pod::<StreamReset>()
            .unwrap()
            .stream
                == stream
    }));
}

#[test]
fn an_invalid_grpc_timeout_is_answered_invalid_argument() {
    let mut wire = ServerWire::new(posture());
    let mut headers = GRPC.to_vec();
    headers.push(("grpc-timeout", "soon"));
    let call = wire.peer.call("POST", "/svc.Echo/Call", &headers);
    call.request.end();
    wire.settle();
    assert_eq!(call.header("grpc-status").as_deref(), Some("3"));
    assert!(wire.take().iter().all(|(tg, _)| *tg != tag::STREAM_HEAD));
}

// ---- a dialled call (C-GRPC-DEADLINE) ----

/// A test peer that the engine's dialled side calls: hyper's HTTP/2 server over a `MemIo`, answering each
/// call trailers-only OK, or never.
struct PeerServer {
    io: MemIo,
    seen: Shared<Vec<HeaderMap>>,
}

impl PeerServer {
    fn new(answers: bool) -> Self {
        let mut io = MemIo::new();
        let (exec, timer, stream) = (io.executor(), io.timer(), io.io());
        let seen: Shared<Vec<HeaderMap>> = Arc::default();
        let record = seen.clone();
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
            lock(&record).push(req.headers().clone());
            let fut: Pin<Box<dyn Future<Output = Result<Response<ChanBody>, Infallible>> + Send>> =
                if answers {
                    let chan = Chan::default();
                    chan.end();
                    let mut response = Response::new(chan.body());
                    response
                        .headers_mut()
                        .insert("content-type", "application/grpc".parse().unwrap());
                    response
                        .headers_mut()
                        .insert("grpc-status", "0".parse().unwrap());
                    Box::pin(std::future::ready(Ok(response)))
                } else {
                    Box::pin(std::future::pending())
                };
            fut
        });
        let mut b = server::Builder::new(exec.clone());
        b.timer(timer);
        let conn = b.serve_connection(stream, svc);
        io.spawn(async move {
            let _ = conn.await;
        });
        Self { io, seen }
    }
}

/// A dialled conn under test.
struct ClientWire {
    session: Session,
    peer: PeerServer,
    now: u64,
    core: Vec<Raw>,
}

impl ClientWire {
    fn new(answers: bool) -> Self {
        let mut session = Session::dial(posture(), origin());
        let mut peer = PeerServer::new(answers);
        let mut out = Reply::new();
        session.open(&[], 1_000, &mut out).expect("the preface");
        for (tg, body) in read(&out) {
            if tg == WRITE {
                peer.io.feed(&body);
            }
        }
        Self {
            session,
            peer,
            now: 1_000,
            core: Vec::new(),
        }
    }

    fn settle(&mut self) {
        settle(
            &mut self.session,
            &mut self.peer.io,
            self.now,
            &mut self.core,
        );
    }

    /// Open a call whose head is `head`, answering the stream it opened.
    fn open(&mut self, head: &[u8]) -> u64 {
        let mut out = Reply::new();
        self.session
            .emit(0, E_HEAD, 0, &[head], self.now, &mut out)
            .expect("the head");
        let mut stream = None;
        for (tg, body) in read(&out) {
            if tg == WRITE && !body.is_empty() {
                self.peer.io.feed(&body);
            } else if tg == tag::STREAM_OPENED {
                stream = Some(stream_of(&body));
            }
        }
        stream.expect("STREAM_OPENED")
    }

    fn send(&mut self, stream: u64, piece: u32, bytes: &[u8]) {
        let mut out = Reply::new();
        self.session
            .emit(stream, piece, 0, &[bytes], self.now, &mut out)
            .expect("the piece");
        for (tg, body) in read(&out) {
            if tg == WRITE && !body.is_empty() {
                self.peer.io.feed(&body);
            }
        }
    }
}

/// A client E_HEAD as core writes it: the path, the head's lines, then the budget it computed.
fn dial_head(budget_ns: Option<u64>) -> Vec<u8> {
    head_bytes(|w| {
        w.put_text(generic::H_METHOD, "POST").unwrap();
        w.put_text(generic::H_PATH, "/svc.Echo/Call").unwrap();
        w.put_text(generic::H_AUTHORITY, "peer.test:80").unwrap();
        w.put_pair(generic::PAIR, "content-type", b"application/grpc")
            .unwrap();
        w.put_pair(generic::PAIR, "te", b"trailers").unwrap();
        if let Some(ns) = budget_ns {
            w.put_pod(generic::H_BUDGET_NS, &U64Rec { value: ns })
                .unwrap();
        }
    })
}

#[test]
fn a_dialled_call_carries_grpc_timeout_from_the_budget_core_states() {
    let mut wire = ClientWire::new(true);
    let budgeted = wire.open(&dial_head(Some(3_800_000_000)));
    wire.send(budgeted, E_BODY, &frame(b"ping"));
    wire.send(budgeted, E_END, b"");
    let plain = wire.open(&dial_head(None));
    wire.send(plain, E_END, b"");
    wire.settle();

    let seen = lock(&wire.peer.seen).clone();
    assert_eq!(seen.len(), 2);
    // Within the remaining budget and never above it: the finest unit that fits eight digits.
    let want = msg::timeout_value(3_800_000_000);
    assert_eq!(seen[0].get("grpc-timeout").unwrap().to_str().unwrap(), want);
    assert!(msg::timeout_ns(want.as_bytes()).unwrap() <= 3_800_000_000);
    // No budget, no `grpc-timeout`; each default line is on the wire exactly once.
    assert!(seen[1].get("grpc-timeout").is_none());
    for headers in &seen {
        assert_eq!(headers.get_all("content-type").iter().count(), 1);
        assert_eq!(headers.get_all("te").iter().count(), 1);
    }
}

#[test]
fn a_dialled_answer_reaches_core_as_a_head_trailers_and_an_end() {
    let mut wire = ClientWire::new(true);
    let stream = wire.open(&dial_head(None));
    wire.send(stream, E_END, b"");
    wire.settle();
    let told = &wire.core;
    assert_eq!(
        tags(told),
        [tag::STREAM_HEAD, tag::STREAM_TRAILERS, tag::STREAM_END]
    );
    let (id, head) = head_of(&told[0].1);
    assert_eq!(id, stream);
    let status = Rec {
        tag: generic::H_STATUS,
        body: &head
            .iter()
            .find(|(tg, _)| *tg == generic::H_STATUS)
            .unwrap()
            .1,
    }
    .pod::<U32Rec>()
    .unwrap();
    assert_eq!(status.value, 200);
    let (f, tail) = Rec {
        tag: tag::STREAM_TRAILERS,
        body: &told[1].1,
    }
    .pod_tail::<StreamFlow>()
    .unwrap();
    assert_eq!(f.stream, stream);
    assert_eq!(
        pair_of(&recs(tail), "grpc-status").as_deref(),
        Some(&b"0"[..])
    );
}

#[test]
fn a_dialled_call_with_no_answer_ends_deadline_exceeded_at_its_budget() {
    let mut wire = ClientWire::new(false);
    let stream = wire.open(&dial_head(Some(50_000_000)));
    wire.send(stream, E_END, b"");
    wire.settle();
    assert!(wire.core.is_empty(), "nothing to say before the deadline");
    wire.now += 100_000_000;
    wire.settle();
    let told = &wire.core;
    assert_eq!(
        tags(told),
        [tag::STREAM_HEAD, tag::STREAM_TRAILERS, tag::STREAM_END]
    );
    let (f, tail) = Rec {
        tag: tag::STREAM_TRAILERS,
        body: &told[1].1,
    }
    .pod_tail::<StreamFlow>()
    .unwrap();
    assert_eq!(f.stream, stream);
    assert_eq!(
        pair_of(&recs(tail), "grpc-status").as_deref(),
        Some(&b"4"[..])
    );
}

#[test]
fn a_dialled_request_with_a_head_that_is_not_grpc_is_failed_not_sent() {
    let mut wire = ClientWire::new(true);
    let head = head_bytes(|w| {
        w.put_text(generic::H_PATH, "/svc.Echo/Call").unwrap();
        w.put_pair(generic::PAIR, "content-type", b"application/json")
            .unwrap();
    });
    let stream = wire.open(&head);
    wire.settle();
    assert!(lock(&wire.peer.seen).is_empty());
    let told = &wire.core;
    assert_eq!(
        tags(told),
        [tag::STREAM_HEAD, tag::STREAM_TRAILERS, tag::STREAM_END]
    );
    let (f, tail) = Rec {
        tag: tag::STREAM_TRAILERS,
        body: &told[1].1,
    }
    .pod_tail::<StreamFlow>()
    .unwrap();
    assert_eq!(f.stream, stream);
    // INTERNAL: the call was unbuildable, which is not the far end's fault.
    assert_eq!(
        pair_of(&recs(tail), "grpc-status").as_deref(),
        Some(&b"13"[..])
    );
}

#[test]
fn a_piece_that_names_no_stream_is_refused() {
    let mut wire = ServerWire::new(posture());
    let e = wire.emit(99, E_BODY, 0, b"").unwrap_err();
    assert_eq!(e.code(), R_INVALID);
    let e = wire.emit(0, E_HEAD, 0, &status_head(200, &[])).unwrap_err();
    assert_eq!(e.code(), R_INVALID);
}
