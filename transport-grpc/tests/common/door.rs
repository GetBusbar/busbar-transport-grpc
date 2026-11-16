// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `door.rs`'s support, on the plugin test facade (SDK-SAFE-TEST-HOST): the linked door and this
//! product's cdylib, each admitted through the loader's real admission and opened on a real
//! dispatcher, and a host that drives one instance's framer ops through the dispatcher's crossing
//! with no `unsafe`. Every op's `in` is built from loans and its sink lent afresh to each crossing;
//! its answer is judged by the kind's own checks (the dispatcher's) and read through the answer's
//! getters while the instance's lease on it is held.

use busbar_contract::abi::host::service::{SCHEME_PLAIN, SCHEME_SECURE};
use busbar_contract::abi::mechanism::call::{Outcome, Span};
use busbar_contract::abi::transport::{
    slot, AcceptIn, AdoptIn, ArrivalIn, BeginIn, ConnFacts, ConnIn, DialIn, EmitIn, EncodeIn,
    FinishIn, FramePiece, FramerOut, FramerSink, FramingIn, HeadSlots, IngestIn, ListenIn,
    LocateIn, ReadIn, RefuseIn, ShutIn, WriteIn, PIECE_END, PIECE_END_OF_FRAME, PIECE_FIELDS,
    PIECE_HAS_CODE, PIECE_STREAM_FAILED, SIDE_ACCEPT_STREAM, YIELD_HAS_DEADLINE, YIELD_MORE,
};
use busbar_plugin_test::{Buf, Called, ConnTable, Image, Loans, Opened, Transport};

pub const SEC: u64 = 1_000_000_000;

/// This product's library, as the facade's host looks it up (`BUSBAR_PLUGIN_CDYLIB` in CI).
const LIB: &str = "busbar_transport_grpc_plugin";

/// The sink's capacities: wire bytes, frame bytes, pieces.
#[derive(Clone, Copy)]
pub struct Caps(pub usize, pub usize, pub usize);
pub const ROOMY: Caps = Caps(64 * 1024, 64 * 1024, 64);

/// Small enough that every answer overflows, so every op is re-called with `YIELD_MORE`.
pub const TIGHT: Caps = Caps(7, 5, 1);

/// The head slots lent with every sink.
const HEADS: usize = 4;

/// The compiled-in door.
pub fn linked() -> Image<Transport> {
    Image::linked(busbar_transport_grpc::door)
}

/// This product's freshly built cdylib, stating what the linked door states, so admission's
/// `StatementMismatch` also proves the two state the same thing. A missing artifact is a hard
/// failure (the facade's lookup names where it looked).
pub fn dropped() -> Image<Transport> {
    Image::cdylib(LIB, busbar_transport_grpc::door)
}

/// One frame piece as the host read it out of its sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Got {
    pub stream: u64,
    pub bytes: Vec<u8>,
    pub flags: u16,
    pub code: u32,
}

impl Got {
    /// The piece states the stream's status: the trailers, or a failure no trailers came with.
    pub fn coded(&self) -> bool {
        self.flags & PIECE_HAS_CODE != 0
    }
    pub fn failed(&self) -> bool {
        self.flags & PIECE_STREAM_FAILED != 0
    }
    /// A field block: the head, or the trailers.
    pub fn fields(&self) -> bool {
        self.flags & PIECE_FIELDS != 0
    }
    /// The stream's end (`PIECE_END`): no piece of it follows.
    pub fn end(&self) -> bool {
        self.flags & PIECE_END != 0
    }
}

/// What `locate` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub authority: String,
    pub name: String,
    pub secure: bool,
    pub offer: Vec<u8>,
    /// The framer's own head lines for a request (`LocateIn::defaults_buf`), as written.
    pub defaults: String,
}

/// What a `locate` lent its buffers at given sizes answered.
#[derive(Debug)]
pub enum Lent {
    /// READY, or FAILED stating no needed size: its outcome, the defaults it wrote, its text.
    Answered(Outcome, u64, String),
    /// SHORT: FAILED stating a needed size, which the dispatcher answers as its one re-call.
    Short,
}

/// The keys to one crossing's sink buffers.
struct Keys {
    wire: Buf<u8>,
    frame: Buf<u8>,
    pieces: Buf<FramePiece>,
}

/// What one framer crossing answered, copied while its lease was held.
struct Taken {
    outcome: Outcome,
    error: String,
    framing: u64,
    flags: u32,
    deadline: u64,
    wire: Vec<u8>,
    pieces: Vec<Got>,
}

/// The first `n` of `values`.
fn first<T>(values: &[T], n: u64) -> &[T] {
    &values[..usize::try_from(n).expect("a count").min(values.len())]
}

fn lossy(b: Option<&[u8]>) -> String {
    b.map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default()
}

/// The outcome and text of any op's answer (a SHORT answer fails the test).
fn text_of<In, Out>(called: Called<'_, In, Out>) -> (Outcome, String) {
    match called {
        Called::Ready(a) => (a.outcome(), lossy(a.error())),
        Called::Pending(p) => {
            p.leak_loans();
            panic!("the op answered SHORT");
        }
    }
}

/// Copies what a framer answer wrote, while its lease is held.
fn answered<In>(called: Called<'_, In, FramerOut>, keys: &Keys) -> Taken {
    let a = match called {
        Called::Ready(a) => a,
        Called::Pending(p) => {
            p.leak_loans();
            panic!("a framer op answered SHORT");
        }
    };
    let y = a.get(|o| o.yielded);
    let mut t = Taken {
        outcome: a.outcome(),
        error: lossy(a.error()),
        framing: a.get(|o| o.framing),
        flags: y.flags,
        deadline: y.next_deadline_ns,
        wire: Vec::new(),
        pieces: Vec::new(),
    };
    if t.outcome != Outcome::Ready {
        return t;
    }
    let frame = first(a.read(&keys.frame), y.frame_len);
    t.pieces = first(a.read(&keys.pieces), u64::from(y.pieces_len))
        .iter()
        .map(|p| Got {
            stream: p.stream,
            bytes: frame[p.offset as usize..(p.offset + p.len) as usize].to_vec(),
            flags: p.flags,
            code: p.code,
        })
        .collect();
    t.wire = first(a.read(&keys.wire), y.wire_len).to_vec();
    t
}

/// The sink a crossing is lent: the host's capacities and its clock.
#[derive(Clone, Copy)]
struct Lend {
    caps: Caps,
    now: u64,
}

impl Lend {
    fn sink(self, s: &mut Loans<FramerSink>) -> Keys {
        let keys = Keys {
            wire: s.wire(self.caps.0),
            frame: s.frame(self.caps.1),
            pieces: s.pieces(self.caps.2),
        };
        let _heads: Buf<HeadSlots> = s.heads(HEADS);
        s.now_monotonic_ns(self.now)
            .now_unix_ns(1_790_000_000 * SEC + self.now);
        keys
    }
}

/// THE TEST HOST: one door instance opened on the facade's host, its framing, and what every
/// framer op wrote.
pub struct Host {
    // Dropped first (CLOSE runs through the dispatcher), then the host that bound it.
    door: Opened<Transport>,
    _host: busbar_plugin_test::Host,
    pub now: u64,
    pub framing: u64,
    pub wire_log: Vec<u8>,
    pub got: Vec<Got>,
    /// What the last READY op yielded: its flags, and the deadline it asked for.
    yielded: (u32, u64),
    caps: Caps,
}

impl Host {
    /// `img` opened with `settings` (OPEN, then READY, through the dispatcher), its sink `caps`.
    pub fn open(img: &Image<Transport>, settings: &str, caps: Caps) -> Self {
        let host = busbar_plugin_test::Host::new(busbar_contract::services::test_caller_binding())
            .conns(ConnTable::NoNeeds);
        let door = host
            .open(img.clone(), "grpc-test-host", settings.as_bytes())
            .unwrap_or_else(|e| panic!("the grpc door opens: {e:?}"));
        Self {
            door,
            _host: host,
            now: 7 * SEC,
            framing: 0,
            wire_log: Vec::new(),
            got: Vec::new(),
            yielded: (0, 0),
            caps,
        }
    }

    /// CLOSE, through the dispatcher.
    pub fn close(self) {
        drop(self);
    }

    fn lend(&self) -> Lend {
        Lend {
            caps: self.caps,
            now: self.now,
        }
    }

    /// Take an op's answer: its wire bytes and pieces kept, its yield remembered.
    fn take(&mut self, t: Taken) -> (Outcome, String) {
        if t.outcome == Outcome::Ready {
            self.wire_log.extend_from_slice(&t.wire);
            self.got.extend(t.pieces);
            self.yielded = (t.flags, t.deadline);
        }
        (t.outcome, t.error)
    }

    /// Re-call a framing op that answered `YIELD_MORE`, with NO new bytes, until it stops.
    fn drain(&mut self, index: u32, stream: u64) -> Outcome {
        let mut calls = 0_u32;
        while self.yielded.0 & YIELD_MORE != 0 {
            calls += 1;
            assert!(calls < 100_000, "a YIELD_MORE re-call never ran dry");
            let (lend, mut keys) = (self.lend(), None);
            let t = match index {
                slot::EMIT => {
                    let mut i = Loans::<EmitIn>::new();
                    i.framing(self.framing)
                        .stream(stream)
                        .sink(|s| keys = Some(lend.sink(s)));
                    let keys = keys.expect("the sink was built");
                    answered(self.door.call::<{ slot::EMIT }>(i), &keys)
                }
                slot::REFUSE => {
                    let mut i = Loans::<RefuseIn>::new();
                    i.framing(self.framing)
                        .stream(stream)
                        .has_stream(1)
                        .sink(|s| keys = Some(lend.sink(s)));
                    let keys = keys.expect("the sink was built");
                    answered(self.door.call::<{ slot::REFUSE }>(i), &keys)
                }
                slot::INGEST => {
                    let mut i = Loans::<IngestIn>::new();
                    i.framing(self.framing).sink(|s| keys = Some(lend.sink(s)));
                    let keys = keys.expect("the sink was built");
                    answered(self.door.call::<{ slot::INGEST }>(i), &keys)
                }
                slot::FINISH => {
                    let mut i = Loans::<FinishIn>::new();
                    i.framing(self.framing).sink(|s| keys = Some(lend.sink(s)));
                    let keys = keys.expect("the sink was built");
                    answered(self.door.call::<{ slot::FINISH }>(i), &keys)
                }
                _ => {
                    // Begin's remaining initial fields drain through Timer, as the connector does.
                    let mut i = Loans::<FramingIn>::new();
                    i.framing(self.framing).sink(|s| keys = Some(lend.sink(s)));
                    let keys = keys.expect("the sink was built");
                    answered(self.door.call::<{ slot::TIMER }>(i), &keys)
                }
            };
            let (r, _) = self.take(t);
            if r != Outcome::Ready {
                return r;
            }
        }
        Outcome::Ready
    }

    /// `begin` a connection on `side` at `target` (its scheme as the target states it), with
    /// `agreed` the protocol connection security agreed, answering its outcome.
    pub fn try_begin(&mut self, side: u32, target: &str, agreed: &str) -> Outcome {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<BeginIn>::new();
        i.side(side)
            .scheme(if target.starts_with("https://") {
                SCHEME_SECURE
            } else {
                SCHEME_PLAIN
            })
            .target(target)
            .sink(|s| keys = Some(lend.sink(s)));
        let size = u32::try_from(std::mem::size_of::<ConnFacts>()).expect("ConnFacts is small");
        i.facts(|l| {
            l.push(|f| {
                f.size(size);
                if !agreed.is_empty() {
                    f.agreed_protocol(agreed);
                }
            });
        });
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::BEGIN }>(i), &keys);
        self.framing = t.framing;
        let (r, _) = self.take(t);
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::TIMER, 0)
    }

    /// `begin` ONE STREAM (`SIDE_ACCEPT_STREAM`) at `target` with its head `fields`.
    pub fn begin_stream(&mut self, target: &str, fields: &[(&str, &str)]) -> Outcome {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<BeginIn>::new();
        i.side(SIDE_ACCEPT_STREAM)
            .scheme(SCHEME_PLAIN)
            .target(target)
            .sink(|s| keys = Some(lend.sink(s)));
        i.fields(|l| {
            for (n, v) in fields {
                l.push(|f| {
                    f.name(n).value(v);
                });
            }
        });
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::BEGIN }>(i), &keys);
        self.framing = t.framing;
        let (r, _) = self.take(t);
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::TIMER, 0)
    }

    /// `begin` over an `in` that `set` fills (no sink lent, the scheme plain unless `set` says
    /// otherwise): its outcome and its text.
    pub fn begin_text(&mut self, set: impl FnOnce(&mut Loans<BeginIn>)) -> (Outcome, String) {
        let mut i = Loans::<BeginIn>::new();
        i.scheme(SCHEME_PLAIN);
        set(&mut i);
        text_of(self.door.call::<{ slot::BEGIN }>(i))
    }

    /// `ingest` on `framing`, no bytes and no sink: its outcome and its text.
    pub fn ingest_text(&mut self, framing: u64) -> (Outcome, String) {
        let mut i = Loans::<IngestIn>::new();
        i.framing(framing);
        text_of(self.door.call::<{ slot::INGEST }>(i))
    }

    /// `timer` on `framing`, no sink: its outcome and its text.
    pub fn timer_text(&mut self, framing: u64) -> (Outcome, String) {
        let mut i = Loans::<FramingIn>::new();
        i.framing(framing);
        text_of(self.door.call::<{ slot::TIMER }>(i))
    }

    /// Every op of the carrier role, and `detach` and `adopt`, over an all-zero `in`: each one's
    /// outcome and text, in slot order (listen, accept, dial, read, write, flush, shut, arrival,
    /// detach, adopt).
    pub fn unserved(&mut self) -> [(Outcome, String); 10] {
        let t = &mut self.door;
        [
            text_of(t.call::<{ slot::LISTEN }>(Loans::<ListenIn>::new())),
            text_of(t.call::<{ slot::ACCEPT }>(Loans::<AcceptIn>::new())),
            text_of(t.call::<{ slot::DIAL }>(Loans::<DialIn>::new())),
            text_of(t.call::<{ slot::READ }>(Loans::<ReadIn>::new())),
            text_of(t.call::<{ slot::WRITE }>(Loans::<WriteIn>::new())),
            text_of(t.call::<{ slot::FLUSH }>(Loans::<ConnIn>::new())),
            text_of(t.call::<{ slot::SHUT }>(Loans::<ShutIn>::new())),
            text_of(t.call::<{ slot::ARRIVAL }>(Loans::<ArrivalIn>::new())),
            text_of(t.call::<{ slot::DETACH }>(Loans::<FramingIn>::new())),
            text_of(t.call::<{ slot::ADOPT }>(Loans::<AdoptIn>::new())),
        ]
    }

    /// `ingest` `bytes` (`end` = the far side's last), drained to the end of every `YIELD_MORE`.
    pub fn feed(&mut self, bytes: &[u8], end: bool) -> Outcome {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<IngestIn>::new();
        i.framing(self.framing)
            .end(u32::from(end))
            .sink(|s| keys = Some(lend.sink(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::INGEST }>(i), &keys);
        let (r, _) = self.take(t);
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::INGEST, 0)
    }

    /// `emit` `bytes` on `stream` ONCE: its outcome, its yield flags and its text.
    fn emit_once(
        &mut self,
        stream: u64,
        bytes: &[u8],
        end: bool,
        deadline_ns: u64,
    ) -> (Outcome, u32, String) {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<EmitIn>::new();
        i.framing(self.framing)
            .stream(stream)
            .end_of_frame(u32::from(end))
            .deadline_ns(deadline_ns)
            .sink(|s| keys = Some(lend.sink(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::EMIT }>(i), &keys);
        let flags = t.flags;
        let (r, why) = self.take(t);
        (r, flags, why)
    }

    /// `emit` `bytes` on `stream`, drained to the end of every `YIELD_MORE`.
    pub fn emit(&mut self, stream: u64, bytes: &[u8], end: bool, deadline_ns: u64) -> Outcome {
        let (r, _, _) = self.emit_once(stream, bytes, end, deadline_ns);
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::EMIT, stream)
    }

    /// `emit` `bytes` on `stream` ONCE, as a host whose far end is not reading does: no `YIELD_MORE`
    /// re-call drains what the sink could not take.
    pub fn emit_held(&mut self, stream: u64, bytes: &[u8], end: bool) -> (Outcome, u32, String) {
        self.emit_once(stream, bytes, end, 0)
    }

    /// Re-call `emit` on `stream` with no new bytes until it has nothing more: the far end reads
    /// again.
    pub fn emit_drain(&mut self, stream: u64) -> Outcome {
        self.drain(slot::EMIT, stream)
    }

    /// `refuse` accepted `stream` with the trailer block `bytes` and the neutral `status`.
    pub fn refuse_as(&mut self, stream: u64, bytes: &[u8], status: u32) -> Outcome {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<RefuseIn>::new();
        i.framing(self.framing)
            .stream(stream)
            .has_stream(1)
            .status(status)
            .sink(|s| keys = Some(lend.sink(s)));
        i.bytes(bytes);
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::REFUSE }>(i), &keys);
        let (r, _) = self.take(t);
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::REFUSE, stream)
    }

    /// `finish` with a final tail stated by hand: `bytes`, and the `message` and `details` spans
    /// into them, whatever they say. Once, no re-call: its outcome and its text.
    pub fn finish_spans(
        &mut self,
        status: u32,
        bytes: &[u8],
        message: Span,
        details: Span,
    ) -> (Outcome, String) {
        let (lend, mut keys) = (self.lend(), None);
        let mut i = Loans::<FinishIn>::new();
        i.framing(self.framing)
            .final_status(status)
            .final_message(message)
            .final_details(details)
            .sink(|s| keys = Some(lend.sink(s)));
        i.final_bytes(bytes);
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::FINISH }>(i), &keys);
        self.take(t)
    }

    /// `finish` the framing with the close's FINAL TAIL: `status`, its `message` and `details`.
    pub fn finish_final(&mut self, status: u32, message: &[u8], details: &[u8]) -> Outcome {
        let bytes = [message, details].concat();
        let span = |offset: usize, len: usize| Span {
            offset: u32::try_from(offset).expect("a short tail"),
            len: u32::try_from(len).expect("a short tail"),
        };
        let (r, _) = self.finish_spans(
            status,
            &bytes,
            span(0, message.len()),
            span(message.len(), details.len()),
        );
        if r != Outcome::Ready {
            return r;
        }
        self.drain(slot::FINISH, 0)
    }

    /// Move the clock to `at` and call `timer` if the framer asked for a deadline by then.
    pub fn advance(&mut self, at: u64) -> Outcome {
        self.now = at;
        if self.next_deadline().is_some_and(|d| d <= at) {
            let (lend, mut keys) = (self.lend(), None);
            let mut i = Loans::<FramingIn>::new();
            i.framing(self.framing).sink(|s| keys = Some(lend.sink(s)));
            let keys = keys.expect("the sink was built");
            let t = answered(self.door.call::<{ slot::TIMER }>(i), &keys);
            let (r, _) = self.take(t);
            if r != Outcome::Ready {
                return r;
            }
            return self.drain(slot::TIMER, 0);
        }
        Outcome::Ready
    }

    pub fn next_deadline(&self) -> Option<u64> {
        (self.yielded.0 & YIELD_HAS_DEADLINE != 0).then_some(self.yielded.1)
    }

    /// `locate` `target`.
    pub fn locate(&mut self, target: &str) -> Result<Located, Outcome> {
        self.locate_as(target, false)
    }

    /// `locate` as the connector asks it for an ACCEPTING listener (`LocateIn::accept`, an empty
    /// target: a listener names no far end).
    pub fn locate_listener(&mut self) -> Result<Located, Outcome> {
        self.locate_as("", true)
    }

    fn locate_as(&mut self, target: &str, accept: bool) -> Result<Located, Outcome> {
        let mut i = Loans::<LocateIn>::new();
        i.target(target).accept(u32::from(accept));
        let (a, n, p, d) = (
            i.authority_buf(256),
            i.name_buf(256),
            i.alpn_buf(64),
            i.defaults_buf(256),
        );
        let answer = match self.door.call::<{ slot::LOCATE }>(i) {
            Called::Ready(answer) => answer,
            Called::Pending(p) => {
                p.leak_loans();
                panic!("locate answered SHORT at roomy buffers");
            }
        };
        if answer.outcome() != Outcome::Ready {
            return Err(answer.outcome());
        }
        let text = |key: &Buf<u8>, written: u64| {
            String::from_utf8_lossy(first(answer.read(key), written)).into_owned()
        };
        Ok(Located {
            authority: text(&a, answer.get(|o| o.authority_written)),
            name: text(&n, answer.get(|o| o.name_written)),
            secure: answer.get(|o| o.secure) != 0,
            offer: first(answer.read(&p), answer.get(|o| o.alpn_written)).to_vec(),
            defaults: text(&d, answer.get(|o| o.defaults_written)),
        })
    }

    /// `locate` with the buffers lent at the given sizes (`authority`, `name`, `alpn`, `defaults`),
    /// as a host with less room does.
    pub fn locate_lent(&mut self, target: &str, accept: bool, caps: [usize; 4]) -> Lent {
        let mut i = Loans::<LocateIn>::new();
        i.target(target).accept(u32::from(accept));
        let _ = (
            i.authority_buf(caps[0]),
            i.name_buf(caps[1]),
            i.alpn_buf(caps[2]),
            i.defaults_buf(caps[3]),
        );
        match self.door.call::<{ slot::LOCATE }>(i) {
            Called::Ready(a) => {
                Lent::Answered(a.outcome(), a.get(|o| o.defaults_written), lossy(a.error()))
            }
            Called::Pending(p) => {
                p.leak_loans();
                Lent::Short
            }
        }
    }

    /// `encode` an envelope: `path` as the target head word, then `fields`, then the one message
    /// `body`; the wire it wrote.
    pub fn encode(&mut self, path: &str, fields: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let lend = Lend {
            caps: Caps(self.caps.0.max(4096), self.caps.1, self.caps.2),
            now: self.now,
        };
        let mut keys = None;
        let mut i = Loans::<EncodeIn>::new();
        i.target(path).sink(|s| keys = Some(lend.sink(s)));
        i.fields(|l| {
            for (n, v) in fields {
                l.push(|f| {
                    f.name(n).value(v);
                });
            }
        });
        i.body(body);
        let keys = keys.expect("the sink was built");
        let t = answered(self.door.call::<{ slot::ENCODE }>(i), &keys);
        assert_eq!(t.outcome, Outcome::Ready, "{}", t.error);
        t.wire
    }

    /// `encode` `fields` at `target` into a wire buffer of `wire_cap` bytes (nothing else lent):
    /// its outcome and its text.
    pub fn encode_text(
        &mut self,
        target: &str,
        fields: &[(&[u8], &[u8])],
        wire_cap: usize,
    ) -> (Outcome, String) {
        let mut i = Loans::<EncodeIn>::new();
        i.target(target).sink(|s| {
            let _: Buf<u8> = s.wire(wire_cap);
        });
        i.fields(|l| {
            for (n, v) in fields {
                l.push(|f| {
                    f.name(n).value(v);
                });
            }
        });
        text_of(self.door.call::<{ slot::ENCODE }>(i))
    }

    /// Stream `stream`'s whole frames (pieces joined up to each end-of-frame) up to its status:
    /// the head, the messages and (on an accepted stream) the far end's empty last.
    pub fn frames(&self, stream: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = Vec::new();
        for g in self.got.iter().filter(|g| g.stream == stream) {
            if g.coded() {
                break;
            }
            cur.extend_from_slice(&g.bytes);
            if g.flags & PIECE_END_OF_FRAME != 0 {
                out.push(std::mem::take(&mut cur));
            }
        }
        out
    }
}

/// `payload` as one length-prefixed message.
pub fn lpm(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}
