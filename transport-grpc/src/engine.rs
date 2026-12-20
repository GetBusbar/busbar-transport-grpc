// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The engine: gRPC over `hyper`'s HTTP/2, both sides, run over the SDK's `MemIo` (IF §9). Core owns the
//! socket, TLS, routing and admission; this is the framer. Bytes arrive through `ingest`, tasks run inside
//! `pump` with the time the host states, and everything the tasks produced leaves as records: WRITE bytes
//! and one WAKE_AT (from `MemIo::flush`), and the streams' events (STREAM_HEAD, STREAM_BODY,
//! STREAM_TRAILERS, STREAM_END, STREAM_RESET) from the shared event queue.
//!
//! The engine is generic over the typed record sink (`Answer`), so the plugin's `Wire` and a test's `Reply` drive the
//! same code; it names no host and takes the monotonic time as an argument.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::{poll_fn, Future};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::{failed, refused, Fail};
use busbar_plugin_sdk::memio::records::RecordPut;
use busbar_plugin_sdk::memio::{Ended, MemExec, MemIo, MemLabels, MemTimer, Output, Ran};
use busbar_plugin_sdk::secure::SecureVec;
use busbar_plugin_sdk::typed::transport::close::{
    GRACEFUL as CLOSE_GRACEFUL, REVOKED as CR_REVOKED,
};
use busbar_plugin_sdk::typed::transport::piece::{
    BODY as E_BODY, CLOSE as E_CLOSE, END as E_END, END_STREAM as SH_END_STREAM, HEAD as E_HEAD,
    REFUSE as E_REFUSE, RESET as E_RESET, RESET_STALLED, TOGETHER as E_TOGETHER,
    TRAILERS as E_TRAILERS,
};
use busbar_plugin_sdk::typed::transport::{
    Field, Head as HeadView, HeadBuf, HeadWrite, Name, Sink as WireSink,
};
use busbar_plugin_sdk::typed::Full;
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client;
use hyper::rt::{Executor, Sleep, Timer};
use hyper::server::conn::http2 as server;

use crate::chan::{Chan, ChanBody, ReplyFut, STREAM_HIGH_WATER};
use crate::msg::{self, FrameCheck};

/// What a session answers into: the typed record sink, and the SDK's output state writes into the same answer.
pub trait Answer: WireSink + RecordPut {}
impl<T: WireSink + RecordPut> Answer for T {}

/// HTTP/2 flow-control windows a connection declares, in bytes: `SETTINGS_INITIAL_WINDOW_SIZE` per
/// stream, and the connection window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Windows {
    /// The per-stream window (`SETTINGS_INITIAL_WINDOW_SIZE`).
    pub stream: u32,
    /// The connection window (raised from 65 535 by one `WINDOW_UPDATE` on stream 0).
    pub conn: u32,
}

/// The connection posture every session carries, from the instance's settings.
#[derive(Debug, Clone, Copy)]
pub struct Posture {
    /// HTTP/2 keep-alive ping interval on a dialled connection (`None` = no pings).
    pub keep_alive_interval: Option<Duration>,
    /// How long a keep-alive ping may go unanswered.
    pub keep_alive_timeout: Duration,
    /// HTTP/2 static flow-control windows, both sides (no adaptive BDP window).
    pub windows: H2Windows,
    /// A dialled call's deadline when core states none (`H_BUDGET_NS` absent).
    pub timeout: Duration,
    /// The largest message payload, read from a far end or emitted by core.
    pub max_message_bytes: usize,
}

/// The `polls` one `pump` may spend on tasks before it asks to be called again.
const BUDGET: u32 = 256;

/// The payload bytes one STREAM_BODY record carries at most: a message is delivered in pieces, so one
/// answer's size never depends on a message's.
const CHUNK: usize = 32 * 1024;

/// THE CORE'S OWN BACKPRESSURE, the other way: what a session holds for core (events not yet written
/// into an answer), past which no stream's body is read until core's answers take them.
const INBOUND_HIGH_WATER: usize = STREAM_HIGH_WATER;

/// What one event held for core counts beside its bytes ([`INBOUND_HIGH_WATER`]).
const EVENT_COST: usize = 64;

/// The room a head block may take beside one whole message in a stream's outbound bound.
const HEAD_ALLOWANCE: usize = 64 * 1024;

/// HTTP/2's CANCEL, the code a reset core is told of carries when the framer ended the call itself.
const H2_CANCEL: u32 = 8;

/// HTTP/2's INTERNAL_ERROR.
const H2_INTERNAL: u32 = 2;

/// HTTP/2's ENHANCE_YOUR_CALM.
const H2_CALM: u32 = 11;

/// The most fields one head or one trailers block core writes may state: far above any peer's header
/// list limit, and low enough that a head and its trailers merged into one trailers-only frame stay
/// within what an `http::HeaderMap` holds (it panics past that).
const FIELDS_MAX: usize = 8192;

/// A stream's bound: the payload bytes it may queue for the far end before a core that keeps emitting
/// has it failed (the high-water mark, and one whole message with its head more).
fn stream_bound(max_message_bytes: usize) -> usize {
    STREAM_HIGH_WATER
        .saturating_add(max_message_bytes)
        .saturating_add(HEAD_ALLOWANCE)
}

/// One thing a task has to tell core, queued until an answer carries it.
enum Ev {
    /// A request head (accepted) or a response head (dialled): the stream and its nested head records.
    Head { stream: u64, tail: HeadBuf },
    /// Body bytes of a stream, from the far end (wiped as chunks advance and on drop).
    Body { stream: u64, data: SecureVec },
    /// The far end's trailers: nested PAIR records.
    Trailers { stream: u64, tail: HeadBuf },
    /// The far end's last byte on a stream.
    End { stream: u64 },
    /// The stream is over without an orderly end: the HTTP/2 error code.
    Reset { stream: u64, code: u32 },
}

impl Ev {
    fn cost(&self) -> usize {
        EVENT_COST
            + match self {
                Ev::Body { data, .. } => data.len(),
                Ev::Head { tail, .. } | Ev::Trailers { tail, .. } => tail.len(),
                Ev::End { .. } | Ev::Reset { .. } => 0,
            }
    }
}

/// Why a connection ended.
enum Finish {
    Clean,
    Failed(String),
}

/// An accepted call: its reply's channel and what core has stated of it.
struct Srv {
    chan: Chan,
    content_type: HeaderValue,
    /// The head core stated, held until the first body, trailers or end so that a call that fails
    /// before any message goes out as one trailers-only frame.
    staged: Option<(StatusCode, HeaderMap)>,
    /// The head went to `hyper`.
    committed: bool,
    /// The reply is over: ended, failed or cut.
    over: bool,
    /// The request side is over: its end, a failure or a reset was delivered to core.
    req_done: bool,
    /// Hyper finished encoding the reply (or reset it) via `Sink::end`.
    reply_done: bool,
    /// Core's reply bytes, judged as they pass.
    frames: FrameCheck,
    /// Absolute deadline on the same host clock as the timer task.
    deadline: Option<Instant>,
    /// The task watching this call's deadline, woken when the call is gone.
    watch: Option<Waker>,
    /// The task reading the call's request, woken when the call is gone.
    reader: Option<Waker>,
    /// The trailers core stated, kept until its E_END.
    trailers: Option<HeaderMap>,
    /// The wire stream hyper labels the reply by, where it states one.
    wire: Option<u32>,
    /// The committed HTTP status and the gRPC status fields reserved for final trailers.
    sent: Option<(StatusCode, HeaderMap)>,
}

impl Srv {
    /// Give `hyper` the head: the one core stated, else a plain 200.
    fn commit(&mut self) {
        if self.committed {
            return;
        }
        let (status, mut fields) = self
            .staged
            .take()
            .unwrap_or_else(|| (StatusCode::OK, HeaderMap::new()));
        let trailers = status_fields(&fields);
        for name in trailers.keys() {
            fields.remove(name);
        }
        self.sent = Some((status, trailers));
        fields.insert(http::header::CONTENT_TYPE, self.content_type.clone());
        self.chan.head(status, fields);
        self.committed = true;
    }

    /// End the reply with `trailers`: HTTP/2 trailers after a sent head, else one trailers-only frame
    /// (the staged head kept when `keep_head`, else a bare 200).
    fn close(&mut self, trailers: HeaderMap, keep_head: bool) {
        if self.committed {
            self.chan.push(Frame::trailers(trailers));
        } else {
            let staged = self.staged.take().filter(|_| keep_head);
            let (status, mut fields) = staged.unwrap_or_else(|| (StatusCode::OK, HeaderMap::new()));
            fields.extend(trailers);
            fields.insert(http::header::CONTENT_TYPE, self.content_type.clone());
            self.chan.head(status, fields);
            self.committed = true;
        }
        self.chan.end();
        self.over = true;
    }
}

/// A dialled call: its request body's channel.
struct Cli {
    chan: Chan,
    /// Core's request bytes, judged as they pass.
    frames: FrameCheck,
    /// Request bytes still owed when core stated the body's length (`H_BODY_LEN`).
    left: Option<u64>,
    /// The answer's head was queued for core: a failure from here on states no head of its own.
    answered: bool,
    /// The task carrying the call, woken when the call is gone.
    task: Option<Waker>,
    /// The answer hyper owes once the request is handed to it, kept here between the task's polls:
    /// retiring the call drops it at once, so hyper's dispatch, even when it runs before the task,
    /// finds the request cancelled and never sends it.
    answer: Option<Answering>,
}

/// The answer to a request handed to hyper.
type Answering = Pin<Box<dyn Future<Output = hyper::Result<Response<Incoming>>> + Send>>;

#[derive(Default)]
struct Inner {
    events: VecDeque<Ev>,
    /// What `events` holds, as [`Ev::cost`] counts it.
    held: usize,
    /// Tasks parked until core's answers take the events ([`INBOUND_HIGH_WATER`]).
    /// Keyed by call: a retired call takes its registration with it.
    gate: BTreeMap<u64, Waker>,
    servers: foldhash::HashMap<u64, Srv>,
    /// Wire stream id -> accepted call id, kept until `Sink::end` or retirement.
    wire_servers: foldhash::HashMap<u32, u64>,
    clients: foldhash::HashMap<u64, Cli>,
    /// The streams answered STREAM_FULL that may still owe a STREAM_WRITABLE: what a writability
    /// check walks, so its cost is the announced streams', not every open call's. A retired call
    /// takes its entry with it.
    announced: BTreeSet<u64>,
    /// The last stream id handed out.
    last: u64,
    /// The dialled connection's request handle, once its handshake is done.
    sender: Option<client::SendRequest<ChanBody>>,
    /// Calls waiting on the handshake.
    /// Keyed by call: a retired call takes its registration with it.
    sender_gate: BTreeMap<u64, Waker>,
    /// Core ended the dialled connection: no call starts.
    closing: bool,
    finished: Option<Finish>,
    /// The output state of every call (transport 2.0): which stream each labelled run leaves under, and
    /// every end mark. hyper labels by wire stream; this framer numbers its calls itself on both sides.
    out: Output,
    /// Wire streams whose reply the framer ended itself (core was told a reset, so it states no E_END):
    /// hyper's end for each is stated failed, and the stream leaves `out` there, not at the session's end.
    failed: foldhash::HashSet<u64>,
}

impl Inner {
    fn queue(&mut self, ev: Ev) {
        self.held += ev.cost();
        self.events.push_back(ev);
    }

    /// Whether `stream` now stands at its high-water mark, after the piece just taken.
    fn full(&mut self, stream: u64) -> bool {
        let full = flow_chan(&self.servers, &self.clients, stream).is_some_and(Chan::announce_full);
        if full {
            self.announced.insert(stream);
        }
        full
    }

    /// Whether a stream answered full has drained to its low-water mark: the streams
    /// `Session::writable` scans, without consuming the announcement.
    fn writable_ready(&self) -> bool {
        self.announced.iter().any(|&id| {
            flow_chan(&self.servers, &self.clients, id).is_some_and(Chan::writable_ready)
        })
    }

    fn alloc(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    /// The call `id` is retired: nothing more is expected of it.
    fn retire(&mut self, id: u64) {
        if let Some(call) = self.servers.remove(&id) {
            if let Some(wire) = call.wire {
                self.wire_servers.remove(&wire);
                self.failed.remove(&u64::from(wire));
            }
            // Its reader, woken below, no longer waits on the high-water gate.
            self.gate.remove(&id);
            self.announced.remove(&id);
            for waker in [call.watch, call.reader].into_iter().flatten() {
                waker.wake();
            }
        }
    }

    /// The dialled call `id` is retired: its task, parked on the far end or the connection, is woken
    /// to let the call go.
    fn retire_dialled(&mut self, id: u64) -> Option<Cli> {
        let mut call = self.clients.remove(&id)?;
        // Its task, woken below, no longer waits on the handshake or the high-water gate.
        self.sender_gate.remove(&id);
        self.gate.remove(&id);
        self.announced.remove(&id);
        if let Some(waker) = call.task.take() {
            waker.wake();
        }
        Some(call)
    }

    /// Retire the call once its reply is over, its request is over, and hyper finished the reply.
    fn reap(&mut self, id: u64) {
        if self.servers.get(&id).is_some_and(|call| {
            call.over && call.req_done && (call.reply_done || call.wire.is_none())
        }) {
            self.retire(id);
        }
    }

    /// The connection's credential was revoked (CR_REVOKED): every open accepted call ends UNAUTHENTICATED with
    /// the reason, so the far end can tell it from a drain, which lets a call finish. Core is closing the
    /// connection and is told nothing per call.
    fn revoke_calls(&mut self) {
        self.wire_servers.clear();
        self.failed.clear();
        for (id, mut call) in self.servers.drain() {
            self.gate.remove(&id);
            self.announced.remove(&id);
            if !call.over {
                call.chan.drop_queued();
                call.close(status_trailers(msg::UNAUTHENTICATED, REVOKED), false);
            }
            for waker in [call.watch, call.reader].into_iter().flatten() {
                waker.wake();
            }
        }
    }

    /// The timer and an emit at the deadline can both observe expiry. Only the first closes the call.
    fn expire(&mut self, id: u64) {
        if self
            .servers
            .get_mut(&id)
            .and_then(|call| call.deadline.take())
            .is_some()
        {
            self.fail_call(id, msg::DEADLINE_EXCEEDED, DEADLINE_TEXT, H2_CANCEL);
        }
    }

    /// End accepted call `id` failed: gRPC `code` and `why` to the far end (trailers-only before any
    /// head), HTTP/2 error `reset` to core.
    fn fail_call(&mut self, id: u64, code: u16, why: &str, reset: u32) {
        let Some(call) = self.servers.get_mut(&id) else {
            return;
        };
        let was_open = !(call.over && call.req_done);
        if !call.over {
            call.chan.drop_queued();
            call.close(status_trailers(code, why), false);
            if let Some(wire) = call.wire {
                self.failed.insert(u64::from(wire));
            }
        } else if !call.reply_done {
            call.chan.reset();
        }
        call.req_done = true;
        let done = call.reply_done || call.wire.is_none();
        let reader = if done { None } else { call.reader.take() };
        if was_open {
            self.queue(Ev::Reset {
                stream: id,
                code: reset,
            });
        }
        if done {
            self.retire(id);
        } else {
            self.gate.remove(&id);
            self.announced.remove(&id);
            if let Some(waker) = reader {
                waker.wake();
            }
        }
    }

    /// The far end ended accepted call `id` (a reset, or its connection went): core hears the code, the
    /// reply is dropped.
    fn lose_call(&mut self, id: u64, reset: u32, labels: &MemLabels) {
        let Some(call) = self.servers.get(&id) else {
            return;
        };
        call.chan.let_go();
        let was_open = !(call.over && call.req_done);
        if let Some(label) = self.out.dropped(id) {
            labels.end(label, Ended::Failed(0));
        }
        if was_open {
            self.queue(Ev::Reset {
                stream: id,
                code: reset,
            });
        }
        self.retire(id);
    }

    /// End dialled call `id` failed, as a trailers-only answer carrying gRPC `code` and `why`: its head
    /// first when none was delivered. The request body is reset.
    fn fail_dialled(&mut self, id: u64, head_sent: bool, code: u16, why: &str) {
        // A call whose request never got a stream on the wire ends failed here; one that did ends with
        // the RST_STREAM hyper writes for it, or with the session.
        self.out.unsent(id);
        let Some(call) = self.retire_dialled(id) else {
            return;
        };
        call.chan.reset();
        if !(head_sent || call.answered) {
            if let Ok(tail) = status_head(StatusCode::OK, None) {
                self.queue(Ev::Head { stream: id, tail });
            }
        }
        if let Ok(tail) = pairs_of(&status_trailers(code, why)) {
            self.queue(Ev::Trailers { stream: id, tail });
        }
        self.queue(Ev::End { stream: id });
    }
}

/// The channel whose backpressure core hears of for stream `id`: a dialled request's, or an accepted
/// reply's while it is not over. `None` for a stream that is gone or owes core no STREAM_WRITABLE.
fn flow_chan<'a>(
    servers: &'a foldhash::HashMap<u64, Srv>,
    clients: &'a foldhash::HashMap<u64, Cli>,
    id: u64,
) -> Option<&'a Chan> {
    match servers.get(&id) {
        Some(call) => (!call.over).then_some(&call.chan),
        None => clients.get(&id).map(|call| &call.chan),
    }
}

/// What the tasks and the synchronous calls share.
pub(crate) struct Shared {
    inner: Mutex<Inner>,
    dropped_reply: AtomicBool,
    labels: MemLabels,
}

impl Shared {
    /// Called with the channel locked, including during call retirement while Inner is locked.
    pub(crate) fn reply_dropped(&self) {
        self.dropped_reply.store(true, Ordering::Release);
    }

    fn new(labels: MemLabels) -> Self {
        Self {
            dropped_reply: AtomicBool::new(false),
            labels,
            inner: Mutex::new(Inner {
                out: Output::translating(),
                ..Inner::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Ready once core's answers have taken enough of the events held for it; call `id` waits.
    fn gate(&self, id: u64, cx: &mut Context<'_>) -> Poll<()> {
        let mut g = self.lock();
        if g.held < INBOUND_HIGH_WATER {
            return Poll::Ready(());
        }
        g.gate.insert(id, cx.waker().clone());
        Poll::Pending
    }

    /// A pending read must pass the gate again each time the body wakes it.
    async fn next_frame<B: Body + Unpin>(
        &self,
        id: u64,
        body: &mut B,
    ) -> Option<Result<Frame<B::Data>, B::Error>> {
        poll_fn(|cx| {
            std::task::ready!(self.gate(id, cx));
            Pin::new(&mut *body).poll_frame(cx)
        })
        .await
    }

    /// The dialled connection's handle once its handshake is done; call `id` waits.
    fn sender(
        &self,
        id: u64,
        cx: &mut Context<'_>,
    ) -> Poll<Result<client::SendRequest<ChanBody>, String>> {
        let mut g = self.lock();
        if g.closing {
            return Poll::Ready(Err("the connection is closing".into()));
        }
        if let Some(sender) = &g.sender {
            return Poll::Ready(Ok(sender.clone()));
        }
        match &g.finished {
            Some(Finish::Failed(why)) => Poll::Ready(Err(why.clone())),
            Some(Finish::Clean) => Poll::Ready(Err("the connection ended before the call".into())),
            None => {
                g.sender_gate.insert(id, cx.waker().clone());
                Poll::Pending
            }
        }
    }

    /// The connection driver ended.
    fn finish(&self, result: hyper::Result<()>) {
        let wakers = {
            let mut g = self.lock();
            g.finished = Some(match result {
                Ok(()) => Finish::Clean,
                Err(e) => Finish::Failed(msg::words(format_args!(
                    "the connection to the far end was lost: {e}"
                ))),
            });
            g.sender = None;
            let mut wakers: Vec<Waker> = std::mem::take(&mut g.sender_gate).into_values().collect();
            wakers.extend(std::mem::take(&mut g.gate).into_values());
            wakers
        };
        for waker in wakers {
            waker.wake();
        }
    }

    /// Queue events for dialled call `id`, if it is still live; `false` when core let it go.
    fn dialled(&self, id: u64, events: impl IntoIterator<Item = Ev>) -> bool {
        let mut g = self.lock();
        if !g.clients.contains_key(&id) {
            return false;
        }
        let mut head = false;
        for ev in events {
            head |= matches!(ev, Ev::Head { .. });
            g.queue(ev);
        }
        if head {
            if let Some(call) = g.clients.get_mut(&id) {
                call.answered = true;
            }
        }
        true
    }

    /// Whether accepted call `id` is live and still reading its request; if so, `waker` is kept as its reader's.
    fn keep_reader(&self, id: u64, waker: &Waker) -> bool {
        let mut g = self.lock();
        let Some(call) = g.servers.get_mut(&id).filter(|call| !call.req_done) else {
            return false;
        };
        keep(&mut call.reader, waker);
        true
    }

    /// Whether dialled call `id` is live; if so, `waker` is kept as its task's.
    fn keep_dialled(&self, id: u64, waker: &Waker) -> bool {
        let mut g = self.lock();
        let Some(call) = g.clients.get_mut(&id) else {
            return false;
        };
        keep(&mut call.task, waker);
        true
    }

    /// Dialled call `id` ended in order: it takes no more of core's bytes.
    fn dialled_done(&self, id: u64) {
        // A request core has not ended goes no further: its stream is reset, so hyper's request pipe
        // is not left waiting on a body nobody will feed.
        let call = self.lock().retire_dialled(id);
        if let Some(call) = call {
            call.chan.cancel_if_open();
        }
    }
}

/// A future that yields once: it wakes itself, then completes on its next poll.
#[derive(Default)]
struct Yield(bool);

impl Future for Yield {
    type Output = ();
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            return Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        Poll::Pending
    }
}

/// `fut`, unless `sleep` passes first (`None`). The deadline is polled first: work that is ready once
/// it has passed is not taken.
async fn within<T>(sleep: &mut Pin<Box<dyn Sleep>>, fut: impl Future<Output = T>) -> Option<T> {
    let mut fut = std::pin::pin!(fut);
    poll_fn(|cx| {
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// `fut`, unless its call is retired first (`None`). `live` answers whether the call is still live and
/// keeps the task's waker where retiring the call wakes it.
async fn unless_retired<T>(
    live: impl Fn(&Waker) -> bool,
    fut: impl Future<Output = T>,
) -> Option<T> {
    let mut fut = std::pin::pin!(fut);
    poll_fn(|cx| {
        if !live(cx.waker()) {
            return Poll::Ready(None);
        }
        fut.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Keep `waker` in `slot`, unless the one there wakes the same task.
fn keep(slot: &mut Option<Waker>, waker: &Waker) {
    if slot.as_ref().is_none_or(|kept| !kept.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

/// The label sink hyper writes into: the connection's labels, and which call each wire stream is.
struct Sink {
    shared: Arc<Shared>,
    labels: MemLabels,
}

impl std::fmt::Debug for Sink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("GrpcLabels")
    }
}

impl hyper::serialization::Labels for Sink {
    /// HTTP/1 only: this framer speaks HTTP/2 alone.
    fn message(&self) -> u64 {
        0
    }

    /// A dial: the oldest call handed to hyper got wire stream `wire`, or none at all.
    fn request(&self, wire: Option<u32>) {
        self.shared.lock().out.assigned(wire);
    }

    fn span(&self, stream: u64, payload: bool, len: usize) {
        self.labels.span(stream, payload, len);
    }

    fn sealed(&self, stream: u64, slot: u32, offset: u32, len: u32) {
        self.labels.sealed(stream, slot, offset, len);
    }

    fn end(&self, stream: u64, how: hyper::serialization::End) {
        let how = match how {
            hyper::serialization::End::Flush => Ended::Flush,
            hyper::serialization::End::Shutdown => Ended::Shutdown,
            hyper::serialization::End::Failed(code) => Ended::Failed(code),
        };
        let how = {
            let mut g = self.shared.lock();
            g.out.finished(stream);
            // A reply the framer ended itself is no end core asked for (rule L5): it ends failed.
            // Read before the reap below: retiring the call clears its `failed` mark.
            let how = if g.failed.remove(&stream) && !matches!(how, Ended::Failed(_)) {
                Ended::Failed(0)
            } else {
                how
            };
            if let Some(id) = u32::try_from(stream)
                .ok()
                .and_then(|wire| g.wire_servers.remove(&wire))
            {
                if let Some(call) = g.servers.get_mut(&id) {
                    call.reply_done = true;
                }
                g.reap(id);
            }
            how
        };
        self.labels.end(stream, how);
    }
}

/// How a call to the engine may answer (IF §8.7: which records each method's answer admits).
#[derive(Clone, Copy)]
enum Flow {
    /// `ingest`, `timer`: the streams' events, STREAM_WRITABLE.
    Events,
    /// `emit` on a stream: STREAM_FULL for that stream only; events wait for a later call.
    Emit(u64),
    /// `emit(E_CLOSE)`: WRITE* then CLOSE, running up to this many poll rounds to drain woken tasks.
    Close(usize),
}

/// Which side of the wire this session is.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Core accepted the connection: gRPC calls arrive.
    Server,
    /// Core dialled the connection: gRPC calls leave.
    Client,
}

/// What a dialled call's head states about the connection when core's own head does not.
#[derive(Clone)]
pub struct Origin {
    /// `http` or `https`.
    pub scheme: &'static str,
    /// The peer, `host:port`.
    pub authority: String,
}

/// The control the connection driver reads: core's E_CLOSE on an accepted connection.
struct Ctl {
    shutdown: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl Ctl {
    fn ask(&self) {
        self.shutdown.store(true, Ordering::Release);
        let waker = self
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(waker) = waker {
            waker.wake();
        }
    }
}

/// An accepted connection's driver, and the graceful shutdown core's E_CLOSE asks for.
struct Serving<C> {
    conn: Pin<Box<C>>,
    ctl: Arc<Ctl>,
    asked: bool,
    graceful: fn(Pin<&mut C>),
}

impl<C> Serving<C> {
    fn new(conn: C, ctl: Arc<Ctl>, graceful: fn(Pin<&mut C>)) -> Self {
        Self {
            conn: Box::pin(conn),
            ctl,
            asked: false,
            graceful,
        }
    }
}

impl<C: Future<Output = hyper::Result<()>>> Future for Serving<C> {
    type Output = hyper::Result<()>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = &mut *self;
        *this
            .ctl
            .waker
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(cx.waker().clone());
        if this.ctl.shutdown.load(Ordering::Acquire) && !this.asked {
            this.asked = true;
            (this.graceful)(this.conn.as_mut());
        }
        this.conn.as_mut().poll(cx)
    }
}

/// One connection's gRPC machine.
pub struct Session {
    io: MemIo,
    shared: Arc<Shared>,
    role: Role,
    posture: Posture,
    origin: Origin,
    ctl: Arc<Ctl>,
    exec: MemExec,
    timer: MemTimer,
    /// The connection's label queue: where this session states that a reply hyper let go of will not be
    /// completed, at that point of the encoding order.
    labels: MemLabels,
    /// CLOSE was written.
    closed: bool,
}

impl Session {
    /// An accepted connection.
    #[must_use]
    pub fn accept(posture: Posture, origin: Origin) -> Self {
        let mut io = MemIo::new();
        let labels = io.labels();
        let shared = Arc::new(Shared::new(labels.clone()));
        let ctl = Arc::new(Ctl {
            shutdown: AtomicBool::new(false),
            waker: Mutex::new(None),
        });
        let (exec, timer) = (io.executor(), io.timer());
        let ctx = Ctx {
            shared: shared.clone(),
            exec: exec.clone(),
            timer: timer.clone(),
            max: posture.max_message_bytes,
        };
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| ctx.accept_call(req));
        let mut b = server::Builder::new(exec.clone());
        b.labels(Arc::new(Sink {
            shared: shared.clone(),
            labels: labels.clone(),
        }));
        // `adaptive_window(false)` first: `adaptive_window(true)` after the sizes would reset both to
        // 65 535.
        b.timer(timer.clone())
            .adaptive_window(false)
            .initial_stream_window_size(posture.windows.stream)
            .initial_connection_window_size(posture.windows.conn);
        let conn = b.serve_connection(io.io(), svc);
        let serving = Serving::new(conn, ctl.clone(), |c| c.graceful_shutdown());
        let watch = shared.clone();
        io.spawn(async move {
            let result = serving.await;
            watch.finish(result);
        });
        Self {
            io,
            shared,
            role: Role::Server,
            posture,
            origin,
            ctl,
            exec,
            timer,
            labels,
            closed: false,
        }
    }

    /// A dialled connection.
    #[must_use]
    pub fn dial(posture: Posture, origin: Origin) -> Self {
        let mut io = MemIo::new();
        let labels = io.labels();
        let shared = Arc::new(Shared::new(labels.clone()));
        let (exec, timer) = (io.executor(), io.timer());
        let mut b = client::Builder::new(exec.clone());
        b.labels(Arc::new(Sink {
            shared: shared.clone(),
            labels: labels.clone(),
        }));
        b.timer(timer.clone())
            .adaptive_window(false)
            .initial_stream_window_size(posture.windows.stream)
            .initial_connection_window_size(posture.windows.conn);
        if let Some(every) = posture.keep_alive_interval {
            b.keep_alive_interval(every)
                .keep_alive_timeout(posture.keep_alive_timeout);
        }
        let stream = io.io();
        let handle = shared.clone();
        io.spawn(async move {
            match b.handshake::<_, ChanBody>(stream).await {
                Ok((sender, conn)) => {
                    let wakers = {
                        let mut g = handle.lock();
                        if !g.closing {
                            g.sender = Some(sender);
                        }
                        std::mem::take(&mut g.sender_gate).into_values()
                    };
                    for waker in wakers {
                        waker.wake();
                    }
                    handle.finish(conn.await);
                }
                Err(e) => handle.finish(Err(e)),
            }
        });
        Self {
            io,
            shared,
            role: Role::Client,
            posture,
            origin,
            ctl: Arc::new(Ctl {
                shutdown: AtomicBool::new(false),
                waker: Mutex::new(None),
            }),
            exec,
            timer,
            labels,
            closed: false,
        }
    }

    /// The session's first answer: the connection preface.
    ///
    /// # Errors
    ///
    /// The answer does not fit the output buffer.
    pub fn open<W: Answer>(&mut self, bytes: &[u8], now: u64, out: &mut W) -> Result<(), Fail> {
        // SESSION first. No S_MULTIPLEX is stated: core bounds what it holds by not reading the socket,
        // and hyper reopens each window as a body is read. Credit per stream (S_MULTIPLEX with
        // E_CONSUMED, per the transport contract) arrives together or not at all.
        out.session(false, 0, 0)?;
        if !bytes.is_empty() {
            self.io.feed(bytes);
        }
        self.pump(now, out, Flow::Events)
    }

    /// Bytes read from the connection (empty = EOF).
    ///
    /// # Errors
    ///
    /// The answer does not fit the output buffer.
    pub fn ingest<W: Answer>(&mut self, bytes: &[u8], now: u64, out: &mut W) -> Result<(), Fail> {
        self.io.feed(bytes);
        self.pump(now, out, Flow::Events)
    }

    /// The WAKE_AT time passed.
    ///
    /// # Errors
    ///
    /// The answer does not fit the output buffer.
    pub fn timer<W: Answer>(&mut self, now: u64, out: &mut W) -> Result<(), Fail> {
        self.pump(now, out, Flow::Events)
    }

    /// Core sends `piece` on `stream` (IF §8.7 `emit`).
    ///
    /// Transport 2.0: `pieces` is a set. E_HEAD, E_BODY, E_TRAILERS and E_END may come together and are
    /// taken in that order, one entry of `parts` each (E_END's is empty); E_RESET, E_REFUSE and E_CLOSE
    /// come alone. `arg` is the body's flags when a body is in the set, else the head's. On a dial a head
    /// comes on stream 0 and the rest of its set is for the stream it opens. This session states no
    /// S_MULTIPLEX, so it is given no E_CONSUMED.
    ///
    /// # Errors
    ///
    /// A piece or head core's records may not state here, or an answer that does not fit.
    pub fn emit<W: Answer>(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        now: u64,
        out: &mut W,
    ) -> Result<(), Fail> {
        // The host's time first, polling nothing: a timer a piece arms (a dialled call's deadline) is
        // measured from now, not from the last call that ran the tasks.
        self.io.run(now, 0);
        if pieces == E_CLOSE {
            return self.close(arg, now, out);
        }
        if pieces & E_TOGETHER != 0 && pieces & !E_TOGETHER != 0 {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "emit: E_RESET, E_REFUSE, E_CLOSE and E_CONSUMED each come alone",
            ));
        }
        if stream == 0 && (self.role != Role::Client || pieces & E_HEAD == 0) {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                msg::words(format_args!("emit: piece {pieces} names no stream")),
            ));
        }
        let stream = match self.role {
            Role::Server => {
                self.answer(stream, pieces, arg, parts)?;
                stream
            }
            Role::Client => self.request(stream, pieces, arg, parts, out)?,
        };
        self.pump(now, out, Flow::Emit(stream))
    }

    /// Core is closing the connection by its own decision (E_CLOSE): the goodbye on the wire is an h2
    /// GOAWAY, written as WRITE*, then CLOSE.
    fn close<W: Answer>(&mut self, reason: u32, now: u64, out: &mut W) -> Result<(), Fail> {
        let open_calls = match self.role {
            Role::Server => {
                let mut g = self.shared.lock();
                let open = g.servers.len();
                if reason == CR_REVOKED {
                    g.revoke_calls();
                }
                drop(g);
                self.ctl.ask();
                open
            }
            Role::Client => {
                let mut g = self.shared.lock();
                let open = g.clients.len();
                g.closing = true;
                g.sender = None;
                let dialled: Vec<u64> = g.clients.keys().copied().collect();
                for id in dialled {
                    g.out.unsent(id);
                    if let Some(call) = g.retire_dialled(id) {
                        call.chan.reset();
                    }
                }
                let wakers: Vec<Waker> = std::mem::take(&mut g.sender_gate).into_values().collect();
                drop(g);
                for waker in wakers {
                    waker.wake();
                }
                open
            }
        };
        let close_runs = 4_usize.saturating_add(open_calls.saturating_mul(16) / (BUDGET as usize));
        self.pump(now, out, Flow::Close(close_runs))
    }

    /// The accepted call `stream`'s reply, as core states it.
    fn answer(&self, stream: u64, piece: u32, arg: u32, parts: &[&[u8]]) -> Result<(), Fail> {
        let mut g = self.shared.lock();
        let Some(call) = g.servers.get(&stream) else {
            return late(stream, g.last);
        };
        if call.deadline.is_some_and(|at| self.timer.now() >= at) {
            g.expire(stream);
            return Ok(());
        }
        if piece & E_TOGETHER != 0 {
            if call.over {
                return Ok(());
            }
            let set = EmitSet::parse(piece, arg, parts)?;
            return self.reply(&mut g, stream, set);
        }
        let over = call.over;
        if piece == E_RESET {
            g.out.engine_reset(stream);
        } else if piece == E_REFUSE && !over && (400..=599).contains(&(arg & 0xFFFF)) {
            g.out.engine_end(stream, true);
        }
        let Some(call) = g.servers.get_mut(&stream) else {
            return Ok(());
        };
        match piece {
            E_RESET => {
                let mut fail_wire = None;
                if arg == RESET_STALLED && !call.committed {
                    call.chan.drop_queued();
                    call.close(status_trailers(msg::RESOURCE_EXHAUSTED, STALLED), false);
                    fail_wire = call.wire;
                } else {
                    call.chan.reset();
                    call.over = true;
                }
                call.req_done = true;
                let done = call.reply_done || call.wire.is_none();
                let reader = if done { None } else { call.reader.take() };
                if let Some(wire) = fail_wire {
                    g.failed.insert(u64::from(wire));
                }
                if done {
                    g.retire(stream);
                } else {
                    g.gate.remove(&stream);
                    g.announced.remove(&stream);
                    if let Some(waker) = reader {
                        waker.wake();
                    }
                }
                Ok(())
            }
            E_REFUSE => {
                let status = arg & 0xFFFF;
                if !(400..=599).contains(&status) {
                    return Err(Fail::refused_because(
                        refused::R_INVALID,
                        "emit: a refusal's status is outside 400..=599",
                    ));
                }
                // Before any head is out this is a trailers-only frame, after it trailers: whatever
                // core believes (`E_REFUSE_HEAD_SENT`), the wire is judged by what went out.
                if !call.over {
                    call.chan.drop_queued();
                    let code = msg::status_of_refusal(status);
                    let bytes = parts.first().copied().unwrap_or_default();
                    call.close(status_trailers(code, &core_text(bytes)), false);
                }
                call.req_done = true;
                let done = call.reply_done || call.wire.is_none();
                let reader = if done { None } else { call.reader.take() };
                if done {
                    g.retire(stream);
                } else {
                    g.gate.remove(&stream);
                    g.announced.remove(&stream);
                    if let Some(waker) = reader {
                        waker.wake();
                    }
                }
                Ok(())
            }
            other => Err(Fail::refused_because(
                refused::R_INVALID,
                msg::words(format_args!(
                    "emit: piece {other} is not one a gRPC reply takes"
                )),
            )),
        }
    }

    /// Apply a complete reply set. A malformed head is refused before any part is committed.
    fn reply(&self, g: &mut Inner, stream: u64, set: EmitSet<'_>) -> Result<(), Fail> {
        let max = self.posture.max_message_bytes;
        let Some(call) = g.servers.get_mut(&stream) else {
            return Ok(());
        };
        if let Some(head) = set.head {
            let status = head.status.unwrap_or(200);
            let status = u16::try_from(status)
                .ok()
                .and_then(|s| StatusCode::from_u16(s).ok())
                .ok_or_else(|| {
                    Fail::refused_because(
                        refused::R_INVALID,
                        "emit: the head's status is not an HTTP status",
                    )
                })?;
            let mut fields = HeaderMap::new();
            for (name, value) in &head.pairs {
                if not_the_cores(name) {
                    continue;
                }
                let (n, v) = field(name, value)?;
                fields.append(n, v);
            }
            call.staged = Some((status, fields));
        }
        if let Some(bytes) = set.body {
            g.out.given(stream, bytes.len());
            let held = call.chan.queued();
            // Failed here, the call is retired at once (as `fail_call` does): core, told of the
            // reset, hears nothing more of the stream.
            if held.saturating_add(bytes.len()) > stream_bound(max) {
                g.fail_call(stream, msg::RESOURCE_EXHAUSTED, OVER_BOUND, H2_CALM);
                return Ok(());
            }
            if let Err(bad) = call.frames.push(bytes) {
                g.fail_call(stream, bad.status(), &bad.to_string(), H2_INTERNAL);
                return Ok(());
            }
            call.commit();
            if !bytes.is_empty() {
                call.chan
                    .push(Frame::data(crate::chan::secure_bytes(bytes)));
            }
        }
        if let Some(trailers) = set.trailers {
            // A reply's trailers carry END_STREAM on the wire, so wait for core's E_END (rule L8).
            call.trailers = Some(trailers);
        }
        if set.end {
            g.out.engine_end(stream, false);
            if call.frames.end().is_err() {
                g.fail_call(stream, msg::INTERNAL, REPLY_TRUNCATED, H2_INTERNAL);
                return Ok(());
            }
            let trailers = call.trailers.take();
            Self::finish(call, trailers);
            g.reap(stream);
        }
        Ok(())
    }

    /// End accepted call `call`'s reply: with `trailers` core stated, else the status its message
    /// bytes say. (Truncated bodies are caught via `fail_call` before calling `finish`.)
    fn finish(call: &mut Srv, trailers: Option<HeaderMap>) {
        let trailers = match trailers {
            Some(trailers) if trailers.contains_key(msg::GRPC_STATUS) => {
                call.close(trailers, true);
                return;
            }
            other => other,
        };
        // No trailers, or trailers that state no status: a gRPC answer without a status is one the
        // far end cannot read, so an orderly end states OK; a head that states another HTTP status is
        // no gRPC answer and is left as it is.
        // The head is read where it is: still staged, or already sent with a body.
        let (status, mut closing) = match &call.staged {
            Some((status, fields)) => (*status, status_fields(fields)),
            None => call
                .sent
                .take()
                .unwrap_or_else(|| (StatusCode::OK, HeaderMap::new())),
        };
        if status != StatusCode::OK && !closing.contains_key(msg::GRPC_STATUS) {
            if let Some(trailers) = trailers {
                call.close(trailers, true);
            } else {
                call.commit();
                call.chan.end();
                call.over = true;
            }
            return;
        }
        // A head that states its own grpc-status keeps it: a staged head closes as the trailers-only
        // answer it is, and a committed one sends its saved status in the trailers.
        closing
            .entry(msg::GRPC_STATUS)
            .or_insert(HeaderValue::from(msg::OK));
        // Core's own trailers go with the status.
        if let Some(trailers) = trailers {
            closing.extend(trailers);
        }
        call.close(closing, true);
    }

    /// Open a dialled call from core's E_HEAD: the request, its body channel, its deadline, and the
    /// task that carries it. Answers the new stream's id.
    fn open_call<W: Answer>(&self, head: &Head<'_>, out: &mut W) -> Result<u64, Fail> {
        let chan = Chan::default();
        let id = {
            let mut g = self.shared.lock();
            // Reserve the record before consuming an id, registering output or scheduling the request.
            let id = g.last + 1;
            out.opened(id)?;
            g.last = id;
            g.out.open(id);
            g.out.told(id);
            g.clients.insert(
                id,
                Cli {
                    chan: chan.clone(),
                    frames: FrameCheck::new(self.posture.max_message_bytes),
                    left: head.body_len,
                    answered: false,
                    task: None,
                    answer: None,
                },
            );
            id
        };
        let budget = head
            .budget_ns
            .map_or(self.posture.timeout, Duration::from_nanos);
        let sleep = self.timer.sleep(budget);
        let request = dialled_request(head, &chan, &self.origin);
        let shared = self.shared.clone();
        let max = self.posture.max_message_bytes;
        match request {
            Ok(request) => {
                self.exec
                    .execute(Box::pin(run_call(shared, id, request, sleep, max)));
            }
            Err(why) => {
                // Nothing was sent: the call was unbuildable, not the far end's fault.
                self.shared
                    .lock()
                    .fail_dialled(id, false, msg::INTERNAL, &why);
            }
        }
        Ok(id)
    }

    /// Validate the whole request set before opening a stream or accounting for any body bytes.
    fn request<W: Answer>(
        &self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        out: &mut W,
    ) -> Result<u64, Fail> {
        let mut left = None;
        if stream != 0 {
            let mut g = self.shared.lock();
            let Some(call) = g.clients.get(&stream) else {
                late(stream, g.last)?;
                // The answer may have retired the call before core acknowledged its wire end.
                if pieces & E_END != 0 {
                    g.out.engine_end(stream, false);
                } else if matches!(pieces, E_RESET | E_REFUSE) {
                    g.out.engine_reset(stream);
                }
                return Ok(stream);
            };
            if matches!(pieces, E_RESET | E_REFUSE) {
                g.out.engine_reset(stream);
                if let Some(call) = g.retire_dialled(stream) {
                    call.chan.reset();
                }
                return Ok(stream);
            }
            if pieces & E_HEAD != 0 || pieces & E_TOGETHER == 0 {
                return Err(bad_head("unexpected piece on an open gRPC request"));
            }
            if pieces & E_BODY != 0 && call.chan.ended() {
                return Err(bad_head("the request ended before its body"));
            }
            if pieces & E_TRAILERS != 0 && call.chan.ended() {
                return Err(bad_head("the request ended before its trailers"));
            }
            left = call.left;
        }
        let set = EmitSet::parse(pieces, arg, parts)?;
        if let Some(head) = &set.head {
            left = head.body_len;
        }
        if let (Some(owed), Some(body)) = (left, set.body) {
            left = Some(
                owed.checked_sub(body.len() as u64)
                    .ok_or_else(|| Fail::refused_because(refused::R_INVALID, BODY_PAST_LENGTH))?,
            );
        }
        if (set.end || set.trailers.is_some()) && left.is_some_and(|n| n != 0) {
            return Err(bad_head("the request ends before its stated body length"));
        }
        let stream = match &set.head {
            Some(head) => self.open_call(head, out)?,
            None => stream,
        };
        let mut g = self.shared.lock();
        let Inner { clients, out, .. } = &mut *g;
        let Some(call) = clients.get_mut(&stream) else {
            // An unbuildable request has already failed the call.
            return Ok(stream);
        };
        if let Some(bytes) = set.body {
            out.given(stream, bytes.len());
            if call.chan.queued().saturating_add(bytes.len())
                > stream_bound(self.posture.max_message_bytes)
            {
                g.fail_dialled(stream, false, msg::RESOURCE_EXHAUSTED, OVER_BOUND);
                return Ok(stream);
            }
            if let Err(bad) = call.frames.push(bytes) {
                g.fail_dialled(stream, false, bad.status(), &bad.to_string());
                return Ok(stream);
            }
            if !bytes.is_empty() {
                call.chan
                    .push(Frame::data(crate::chan::secure_bytes(bytes)));
            }
            call.left = left;
        }
        if set.end {
            out.engine_end(stream, false);
        }
        // Exact length closes the request only after any trailers in this set have been queued.
        if set.end || set.trailers.is_some() || (set.body.is_some() && left == Some(0)) {
            if let Err(bad) = call.frames.end() {
                g.fail_dialled(stream, false, bad.status(), &bad.to_string());
                return Ok(stream);
            }
            if let Some(trailers) = set.trailers {
                call.chan.push(Frame::trailers(trailers));
            }
            call.chan.end();
        }
        Ok(stream)
    }

    /// Run the tasks, then write what they produced.
    fn pump<W: Answer>(&mut self, now: u64, out: &mut W, flow: Flow) -> Result<(), Fail> {
        let mut ran = self.io.run(now, BUDGET);
        if let Flow::Close(max_runs) = flow {
            let mut runs = 1_usize;
            while ran == Ran::BudgetLeft && runs < max_runs {
                ran = self.io.run(now, BUDGET);
                runs += 1;
            }
        }
        self.reap(ran);
        let mut owes = false;
        match flow {
            Flow::Events => {
                owes = self.drain(out)?;
                owes |= self.writable(out);
            }
            Flow::Emit(stream) => {
                let mut g = self.shared.lock();
                owes = !g.events.is_empty();
                let full = g.full(stream);
                // The tasks this emit ran may have drained a stream answered full: STREAM_WRITABLE is
                // an ingest or timer answer's, so this one asks to be called again at once.
                if !owes {
                    owes = g.writable_ready();
                }
                drop(g);
                if full {
                    out.full(stream)?;
                }
            }
            Flow::Close(_) => {}
        }
        // Tasks the budget left unpolled may yet end their own calls (`reap` waits for them): the
        // session does not close itself before they ran, and asks to be called again at once. They
        // are queued in `self.io` already: no yield is spawned for them. Core's E_CLOSE closes as asked.
        let budget_left = ran == Ran::BudgetLeft && !matches!(flow, Flow::Close(_));
        if owes && !budget_left {
            // Answer again at once: a task that yields leaves work queued, which `flush` states as a
            // WAKE_AT of now.
            self.io.spawn(Yield::default());
            self.io.run(now, 1);
        }
        // The bytes the tasks wrote, each run under the label hyper stated for it, with the end marks hyper
        // reached; then the end marks this session states itself (a call that never reached the wire, an
        // end hyper reached before core's E_END). The goodbye ends every call still open, failed.
        let (left, ends_out) = {
            let mut g = self.shared.lock();
            let left = self.io.flush(out, &mut g.out);
            if matches!(flow, Flow::Close(_)) {
                g.out.fail_open();
            }
            (left, g.out.drain_ends(out))
        };
        if left.fault {
            return Err(Fail::failed_because(
                failed::F_PROTOCOL,
                "the serializer wrote a byte it stated no label for",
            ));
        }
        match flow {
            // The answer to E_CLOSE is parts, end marks, then CLOSE: no WAKE_AT.
            Flow::Close(_) => self.finish_close(out)?,
            _ => {
                let again = left.full || !ends_out || budget_left;
                let wake = if again {
                    Some(now)
                } else {
                    self.io.next_wake()
                };
                if let Some(mono_ns) = wake {
                    out.wake_at(mono_ns)?;
                }
                let done = self.shared.lock().finished.is_some();
                if (done || ran == Ran::Closed) && !owes && !again && left.held == 0 {
                    self.finish_close(out)?;
                }
            }
        }
        Ok(())
    }

    /// Write CLOSE once.
    fn finish_close<W: Answer>(&mut self, out: &mut W) -> Result<(), Fail> {
        if self.closed {
            return Ok(());
        }
        self.closed = true;
        out.close(CLOSE_GRACEFUL)?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn open_output_streams(&self) -> usize {
        self.shared.lock().out.open_streams()
    }

    #[cfg(test)]
    pub(crate) fn wire_servers_len(&self) -> usize {
        self.shared.lock().wire_servers.len()
    }

    #[cfg(test)]
    pub(crate) fn failed_len(&self) -> usize {
        self.shared.lock().failed.len()
    }

    /// Notice what the far end and the connection did: calls whose reply `hyper` let go of, and a
    /// connection that ended with calls still open.
    fn reap(&mut self, ran: Ran) {
        let mut g = self.shared.lock();
        // A clean body drop leaves no cancelled call. Every reply abandoned in this pump is reset,
        // in whatever order the table yields them.
        if self.shared.dropped_reply.load(Ordering::Acquire)
            && self.shared.dropped_reply.swap(false, Ordering::Acquire)
        {
            let gone: Vec<u64> = g
                .servers
                .iter()
                .filter(|(_, call)| !call.reply_done && call.chan.gone())
                .map(|(id, _)| *id)
                .collect();
            for id in gone {
                // hyper let the reply go before it was whole: nothing more of it will be encoded. Said here,
                // at this point of the encoding order, so the end mark follows every byte already encoded.
                g.lose_call(id, H2_CANCEL, &self.labels);
            }
        }
        if g.finished.is_none() || ran == Ran::BudgetLeft {
            // Tasks still owed a poll may yet end their own calls.
            return;
        }
        let open: Vec<u64> = g.servers.keys().copied().collect();
        for id in open {
            g.lose_call(id, H2_CANCEL, &self.labels);
        }
        if g.clients.is_empty() {
            return;
        }
        let why = match &g.finished {
            Some(Finish::Failed(why)) => why.clone(),
            _ => "the connection to the far end ended".to_owned(),
        };
        let dialled: Vec<u64> = g.clients.keys().copied().collect();
        for id in dialled {
            // A call whose task already ended it has gone from the table; the rest never got an
            // answer from a connection that is over.
            g.fail_dialled(id, false, msg::UNAVAILABLE, &why);
        }
    }

    /// Write the queued events into `out`, as many as fit. `true` when some are left, or when tasks
    /// parked on the high-water gate were woken and still owe a poll.
    fn drain<W: Answer>(&mut self, out: &mut W) -> Result<bool, Fail> {
        let mut g = self.shared.lock();
        let mut wrote = false;
        let backlog = loop {
            let Some(ev) = g.events.pop_front() else {
                break false;
            };
            let cost = ev.cost();
            let head = match &ev {
                Ev::Head { stream, .. } => Some(*stream),
                _ => None,
            };
            match write_event(out, ev) {
                Ok(()) => {
                    // Core now knows the stream: records may name it (rule L2).
                    if let Some(stream) = head {
                        g.out.told(stream);
                    }
                    wrote = true;
                    g.held = g.held.saturating_sub(cost);
                }
                Err((rest, wrote_part)) => {
                    // The first record of an empty answer not fitting is the host's limit, never
                    // ours to dodge; later ones wait for the next call.
                    wrote |= wrote_part;
                    g.held = g.held.saturating_sub(cost.saturating_sub(rest.cost()));
                    g.events.push_front(rest);
                    if !wrote {
                        return Err(Fail::failed_because(
                            failed::F_LIMIT,
                            "an event record does not fit the answer buffer",
                        ));
                    }
                    break true;
                }
            }
        };
        // Tasks woken here were not in the run that just ended: they are work left, so the answer asks
        // to be called again (WAKE_AT now) rather than leave them unpolled.
        let mut woke = false;
        if g.held < INBOUND_HIGH_WATER {
            for waker in std::mem::take(&mut g.gate).into_values() {
                woke = true;
                waker.wake();
            }
        }
        Ok(backlog || woke)
    }

    /// STREAM_WRITABLE for every stream whose queue drained since it was answered full, as many as
    /// fit. A stream's announcement is consumed only once its record is written: `true` when one did
    /// not fit, so it stands for the next answer, which this one asks for at once (as `drain` does).
    fn writable<W: Answer>(&self, out: &mut W) -> bool {
        let mut g = self.shared.lock();
        let Inner {
            announced,
            servers,
            clients,
            ..
        } = &mut *g;
        let mut left = false;
        // An entry stays while its stream may still owe core a STREAM_WRITABLE.
        announced.retain(|&id| {
            let Some(chan) = flow_chan(servers, clients, id) else {
                return false;
            };
            if left || !chan.writable_ready() {
                return true;
            }
            if out.writable(id).is_err() {
                left = true;
                return true;
            }
            chan.writable_told();
            false
        });
        left
    }
}

/// What the service closure needs to take a call in.
#[derive(Clone)]
struct Ctx {
    shared: Arc<Shared>,
    exec: MemExec,
    timer: MemTimer,
    max: usize,
}

impl Ctx {
    /// An accepted request: refused here when it is no gRPC call, else handed to core as a stream.
    fn accept_call(&self, req: Request<Incoming>) -> ReplyFut {
        let chan = Chan::accepted(&self.shared);
        let answer = ReplyFut {
            chan: chan.clone(),
            answered: false,
        };
        let refuse_with = |status: StatusCode, fields: HeaderMap| {
            chan.head(status, fields);
            chan.end();
        };
        if req.method() != http::Method::POST {
            // gRPC calls are POSTs (PROTOCOL-HTTP2.md): answered here, never handed up.
            let mut fields = HeaderMap::new();
            fields.insert(http::header::ALLOW, HeaderValue::from_static("POST"));
            refuse_with(StatusCode::METHOD_NOT_ALLOWED, fields);
            return answer;
        }
        let Some(content_type) = req
            .headers()
            .get(http::header::CONTENT_TYPE)
            .filter(|v| msg::is_grpc_content_type(v.as_bytes()))
            .cloned()
        else {
            refuse_with(StatusCode::UNSUPPORTED_MEDIA_TYPE, HeaderMap::new());
            return answer;
        };
        if let Some(bad) = req
            .headers()
            .get(msg::GRPC_ENCODING)
            .and_then(|v| msg::unsupported_encoding(v.as_bytes()))
        {
            let mut fields = status_trailers(bad.status(), &bad.to_string());
            fields.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static(msg::CONTENT_TYPE),
            );
            fields.insert(
                msg::GRPC_ACCEPT_ENCODING,
                HeaderValue::from_static(msg::ACCEPT_ENCODING),
            );
            refuse_with(StatusCode::OK, fields);
            return answer;
        }
        let timeout = match req.headers().get(msg::GRPC_TIMEOUT) {
            Some(value) => match msg::timeout_ns(value.as_bytes()) {
                Ok(ns) => Some(ns),
                Err(why) => {
                    refuse_with(StatusCode::OK, closed_fields(msg::INVALID_ARGUMENT, why));
                    return answer;
                }
            },
            None => None,
        };
        // Core has not taken what this session holds for it: a new call is refused here, before its head
        // adds to that, so a far end that opens calls faster than core takes them cannot grow it.
        if self.shared.lock().held >= INBOUND_HIGH_WATER {
            refuse_with(StatusCode::OK, closed_fields(msg::UNAVAILABLE, BACKLOGGED));
            return answer;
        }
        let tail = match request_head(&req) {
            Ok(tail) => tail,
            Err(Full) => {
                refuse_with(
                    StatusCode::OK,
                    closed_fields(msg::RESOURCE_EXHAUSTED, "the request head is too large"),
                );
                return answer;
            }
        };
        // The reply's frames are labelled by wire stream; core knows the call by the number given here.
        let wire = req.body().wire_stream();
        let expires = timeout.map(|ns| self.timer.now() + Duration::from_nanos(ns));
        let id = {
            let mut g = self.shared.lock();
            let id = g.alloc();
            g.out.open(id);
            if let Some(wire) = wire {
                g.out.bind(wire, id);
                g.wire_servers.insert(wire, id);
            }
            // hyper holds the reply from the start: it may reset the stream at any time.
            g.out.handed(id);
            g.servers.insert(
                id,
                Srv {
                    chan,
                    content_type,
                    staged: None,
                    committed: false,
                    over: false,
                    req_done: false,
                    reply_done: false,
                    frames: FrameCheck::new(self.max),
                    deadline: expires,
                    watch: None,
                    reader: None,
                    trailers: None,
                    wire,
                    sent: None,
                },
            );
            g.queue(Ev::Head { stream: id, tail });
            id
        };
        self.exec.execute(Box::pin(read_request(
            self.shared.clone(),
            id,
            req.into_body(),
            self.max,
        )));
        if let Some(at) = expires {
            let sleep = self.timer.sleep_until(at);
            self.exec
                .execute(Box::pin(deadline(self.shared.clone(), id, sleep)));
        }
        answer
    }
}

/// An accepted call's reply status as the fields a trailers-only answer carries, `content-type` first.
fn closed_fields(code: u16, why: &str) -> HeaderMap {
    let mut fields = HeaderMap::new();
    fields.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(msg::CONTENT_TYPE),
    );
    fields.extend(status_trailers(code, why));
    fields
}

/// The fields of `fields` that carry a call's status: `grpc-status`, `grpc-message` and
/// `grpc-status-details-bin`.
fn status_fields(fields: &HeaderMap) -> HeaderMap {
    let mut status = HeaderMap::new();
    for name in [msg::GRPC_STATUS, msg::GRPC_MESSAGE, GRPC_STATUS_DETAILS] {
        for value in fields.get_all(name) {
            status.append(HeaderName::from_static(name), value.clone());
        }
    }
    status
}

/// `grpc-status` and `grpc-message` for `code` and `why`, in tonic 0.14's order.
fn status_trailers(code: u16, why: &str) -> HeaderMap {
    let mut fields = HeaderMap::new();
    fields.insert(msg::GRPC_STATUS, HeaderValue::from(code));
    if !why.is_empty() {
        if let Ok(text) = HeaderValue::from_str(&msg::encode_status_message(why.as_bytes())) {
            fields.insert(msg::GRPC_MESSAGE, text);
        }
    }
    fields
}

/// The field a status's details (a `google.rpc.Status`, its message included) travel in.
const GRPC_STATUS_DETAILS: &str = "grpc-status-details-bin";

/// A dialled answer's `fields` (a head, or trailers) as core is told them: the far end's
/// `grpc-message` and `grpc-status-details-bin` are dropped, and a `grpc-status` it states is read
/// as its code and stated again with this framer's fixed sentence for it
/// ([`msg::far_status_text`]). No text a far end wrote as its status reaches core, so none reaches
/// another kind or a client (S-GRPC-MSG).
fn fixed_status(fields: &mut HeaderMap) {
    let code = fields
        .get(msg::GRPC_STATUS)
        .map(|v| msg::parse_status(v.as_bytes()));
    fields.remove(msg::GRPC_MESSAGE);
    fields.remove(GRPC_STATUS_DETAILS);
    if let Some(code) = code {
        fields.remove(msg::GRPC_STATUS);
        fields.extend(status_trailers(code, msg::far_status_text(code)));
    }
}

const ANSWER_HEAD_TOO_LARGE: &str = "the answer's head is too large";
const ANSWER_TRAILERS_TOO_LARGE: &str = "the answer's trailers are too large";
const DEADLINE_TEXT: &str = "deadline exceeded";
const OVER_BOUND: &str = "the stream's queue is past its bound: the far end is not reading";
const REVOKED: &str = "the connection's credential was revoked";
const STALLED: &str = "the stream stalled: the far end is not reading";
const BACKLOGGED: &str = "the server is not keeping up with the calls on this connection";
const REPLY_TRUNCATED: &str = "the reply ended inside a message";
const NOT_SENT: &str = "the call ended before it was sent";
const BODY_FLAGS: &str = "emit: a gRPC stream is a byte stream, so a body piece states no flags";
const BODY_PAST_LENGTH: &str = "emit: the body runs past the length its head stated";

/// One emit in wire order. Parse all fallible metadata before either direction takes any bytes.
struct EmitSet<'a> {
    head: Option<Head<'a>>,
    body: Option<&'a [u8]>,
    trailers: Option<HeaderMap>,
    end: bool,
}

impl<'a> EmitSet<'a> {
    fn parse(pieces: u32, arg: u32, parts: &[&'a [u8]]) -> Result<Self, Fail> {
        let mut parts = parts.iter().copied();
        let mut part = |piece: u32| (pieces & piece != 0).then(|| parts.next().unwrap_or_default());
        let head = part(E_HEAD).map(parse_head).transpose()?;
        let body = part(E_BODY);
        if body.is_some() && arg != 0 {
            return Err(Fail::refused_because(refused::R_INVALID, BODY_FLAGS));
        }
        let trailers = part(E_TRAILERS).map(parse_trailers).transpose()?;
        // With a body, arg carries body flags. Otherwise a head may state the end itself.
        let end =
            pieces & E_END != 0 || (head.is_some() && body.is_none() && arg & SH_END_STREAM != 0);
        Ok(Self {
            head,
            body,
            trailers,
            end,
        })
    }
}

/// `text` core wrote for a refusal, cut to what a `grpc-message` should carry: its lossy UTF-8 reading
/// (each invalid sequence one U+FFFD), cut at the last char boundary within [`msg::MESSAGE_TEXT_MAX`].
///
/// Only a bounded prefix is read. Each byte read gives at least one byte of text (an invalid sequence
/// of one to three bytes gives the three of U+FFFD), so every char the cut keeps, and the first one it
/// drops, starts within the first `MESSAGE_TEXT_MAX` bytes and is read whole within three bytes more.
fn core_text(bytes: &[u8]) -> String {
    const MAX: usize = msg::MESSAGE_TEXT_MAX;
    let bytes = bytes.get(..MAX + 3).unwrap_or(bytes);
    let mut text = String::with_capacity(bytes.len().min(MAX));
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        let room = MAX.saturating_sub(text.len());
        if valid.len() > room {
            let mut end = room;
            while !valid.is_char_boundary(end) {
                end -= 1;
            }
            text.push_str(&valid[..end]);
            return text;
        }
        text.push_str(valid);
        if !chunk.invalid().is_empty() {
            if MAX.saturating_sub(text.len()) < char::REPLACEMENT_CHARACTER.len_utf8() {
                return text;
            }
            text.push(char::REPLACEMENT_CHARACTER);
        }
    }
    text
}

/// A late piece: the call ended already (`last` stream ids have been handed out, so `stream` was one),
/// which is no fault, or core names a stream this session never opened.
fn late(stream: u64, last: u64) -> Result<(), Fail> {
    if stream <= last {
        Ok(())
    } else {
        Err(Fail::refused_because(
            refused::R_INVALID,
            msg::words(format_args!("emit: no such stream: {stream}")),
        ))
    }
}

/// A far end's header field `name`: lower case already as `http` holds it.
fn field(name: &str, value: &[u8]) -> Result<(HeaderName, HeaderValue), Fail> {
    let n = HeaderName::from_bytes(name.as_bytes()).map_err(|_| {
        Fail::refused_because(
            refused::R_INVALID,
            msg::words(format_args!("`{name}` is not a field name")),
        )
    })?;
    let v = HeaderValue::from_bytes(value).map_err(|_| {
        Fail::refused_because(
            refused::R_INVALID,
            msg::words(format_args!("`{name}`'s value is not a field value")),
        )
    })?;
    Ok((n, v))
}

/// Fields the transport owns or HTTP/2 forbids on an answer: `content-type`, `content-length` and the
/// connection-specific ones (RFC 9113 §8.2.2).
fn not_the_cores(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("content-length")
        || connection_specific(name)
}

/// The connection-specific field names HTTP/2 forbids in every field block (`te` aside, which may say
/// `trailers`).
fn connection_specific(name: &str) -> bool {
    [
        "connection",
        "proxy-connection",
        "keep-alive",
        "transfer-encoding",
        "upgrade",
        "host",
    ]
    .iter()
    .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
}

/// A head core wrote (E_HEAD's bytes): nested head records.
#[derive(Default)]
struct Head<'a> {
    status: Option<u32>,
    path: Option<&'a str>,
    authority: Option<&'a str>,
    scheme: Option<&'a str>,
    pairs: Vec<(&'a str, &'a [u8])>,
    budget_ns: Option<u64>,
    body_len: Option<u64>,
}

fn bad_head(why: &str) -> Fail {
    Fail::refused_because(refused::R_INVALID, msg::words(format_args!("emit: {why}")))
}

fn parse_head(bytes: &[u8]) -> Result<Head<'_>, Fail> {
    let mut head = Head::default();
    for field in HeadView::of(bytes).fields() {
        let Field { name, value } =
            field.map_err(|_| bad_head("the head is not well-formed records"))?;
        match name {
            Name::Path => {
                head.path = Some(value.text().map_err(|_| bad_head("the path is not text"))?)
            }
            Name::Authority => {
                head.authority = Some(
                    value
                        .text()
                        .map_err(|_| bad_head("the authority is not text"))?,
                );
            }
            Name::Scheme => {
                head.scheme = Some(
                    value
                        .text()
                        .map_err(|_| bad_head("the scheme is not text"))?,
                );
            }
            Name::Status => {
                head.status = Some(
                    value
                        .status()
                        .map_err(|_| bad_head("the status is not a number"))?,
                );
            }
            Name::BudgetNs => {
                head.budget_ns = Some(
                    value
                        .number()
                        .map_err(|_| bad_head("the budget is not a number"))?,
                );
            }
            Name::BodyLen => {
                head.body_len = Some(
                    value
                        .number()
                        .map_err(|_| bad_head("the body length is not a number"))?,
                );
            }
            Name::Pair => {
                if head.pairs.len() >= FIELDS_MAX {
                    return Err(bad_head("the head states too many fields"));
                }
                head.pairs.push(
                    value
                        .pair()
                        .map_err(|_| bad_head("a field is not a pair"))?,
                );
            }
            Name::SealedPair => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "emit: sealed header values are not supported on a gRPC call in this release",
                ));
            }
            Name::SealedQuery => {
                return Err(Fail::refused_because(
                    refused::R_UNSUPPORTED,
                    "emit: sealed query values are not supported on a gRPC call in this release",
                ));
            }
            // The method (a gRPC call is a POST, whatever is stated) and fields this transport does not
            // read.
            _ => {}
        }
    }
    Ok(head)
}

/// Trailers core wrote (E_TRAILERS' bytes): PAIR records.
fn parse_trailers(bytes: &[u8]) -> Result<HeaderMap, Fail> {
    let mut fields = HeaderMap::new();
    let mut count = 0_usize;
    for item in HeadView::of(bytes).fields() {
        let item = item.map_err(|_| bad_head("the trailers are not well-formed records"))?;
        if item.name != Name::Pair {
            return Err(bad_head("the trailers hold a record that is no pair"));
        }
        count += 1;
        if count > FIELDS_MAX {
            return Err(bad_head("the trailers state too many fields"));
        }
        let (name, value) = item
            .value
            .pair()
            .map_err(|_| bad_head("a trailer is not a pair"))?;
        if not_the_cores(name) {
            continue;
        }
        let (n, v) = field(name, value)?;
        fields.append(n, v);
    }
    Ok(fields)
}
/// A dialled call's request from core's head: POST, the connection's scheme and authority unless the
/// head states its own, `grpc-timeout` from the budget core wrote.
fn dialled_request(
    head: &Head<'_>,
    chan: &Chan,
    origin: &Origin,
) -> Result<Request<ChanBody>, String> {
    let path = head.path.ok_or("the head names no path")?;
    if !path.starts_with('/') {
        return Err("the head's path is not absolute".into());
    }
    let uri = http::Uri::builder()
        .scheme(head.scheme.unwrap_or(origin.scheme))
        .authority(head.authority.unwrap_or(&origin.authority))
        .path_and_query(path)
        .build()
        .map_err(|e| msg::words(format_args!("request: {e}")))?;
    let mut builder = Request::builder()
        .method(http::Method::POST)
        .uri(uri)
        .version(http::Version::HTTP_2);
    let mut content_type = false;
    for (name, value) in &head.pairs {
        if name.eq_ignore_ascii_case("content-length")
            || (connection_specific(name))
            || (name.eq_ignore_ascii_case("te") && !value.eq_ignore_ascii_case(b"trailers"))
            // The wire's deadline line is the framer's alone, from core's budget: one core's head
            // states is never sent on, budget or none.
            || name.eq_ignore_ascii_case(msg::GRPC_TIMEOUT)
            // The encodings the answer may use are the framer's to state: it reads identity alone,
            // whatever the accepted client that core relays from takes.
            || name.eq_ignore_ascii_case(msg::GRPC_ACCEPT_ENCODING)
        {
            continue;
        }
        // The request body is never compressed: a head that says it is cannot be sent as it stands.
        if name.eq_ignore_ascii_case(msg::GRPC_ENCODING) {
            if let Some(bad) = msg::unsupported_encoding(value) {
                return Err(msg::words(format_args!("request: {bad}")));
            }
        }
        if name.eq_ignore_ascii_case("content-type") {
            if !msg::is_grpc_content_type(value) {
                return Err("content-type is not a gRPC content type".into());
            }
            content_type = true;
        }
        let n = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| msg::words(format_args!("`{name}` is not a field name")))?;
        let v = HeaderValue::from_bytes(value)
            .map_err(|_| msg::words(format_args!("`{name}`'s value is not a field value")))?;
        builder = builder.header(n, v);
    }
    if !content_type {
        builder = builder.header(http::header::CONTENT_TYPE, msg::CONTENT_TYPE);
    }
    builder = builder.header(msg::GRPC_ACCEPT_ENCODING, msg::ACCEPT_ENCODING);
    if let Some(ns) = head.budget_ns {
        // The wire's deadline line, from core's fact: added after auth, outside every signed set.
        builder = builder.header(msg::GRPC_TIMEOUT, msg::timeout_value(ns));
    }
    builder
        .body(chan.body())
        .map_err(|e| msg::words(format_args!("request: {e}")))
}

/// The request head of an accepted call as head fields.
fn request_head(req: &Request<Incoming>) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::new();
    w.method("POST")?;
    let target = req.uri().path_and_query().map_or("/", |p| p.as_str());
    w.path(target)?;
    let authority = req.uri().authority().map_or_else(
        || {
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        },
        http::uri::Authority::as_str,
    );
    w.authority(authority)?;
    w.scheme(req.uri().scheme_str().unwrap_or("http"))?;
    for (name, value) in req.headers() {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}

/// A response head's fields: the status and, where `fields` are stated, each as a pair.
fn status_head(status: StatusCode, fields: Option<&HeaderMap>) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::new();
    w.status(u32::from(status.as_u16()))?;
    if let Some(fields) = fields {
        for (name, value) in fields {
            w.pair(name.as_str(), value.as_bytes())?;
        }
    }
    Ok(w)
}

/// `fields` as pairs.
fn pairs_of(fields: &HeaderMap) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::new();
    for (name, value) in fields {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}
/// Write `ev` as its record(s). On a record that does not fit: what is left of the event to try again,
/// and whether part of it was written.
fn write_event<W: Answer>(out: &mut W, ev: Ev) -> Result<(), (Ev, bool)> {
    match ev {
        Ev::Head { stream, tail } => out
            .head(stream, false, &tail)
            .map_err(|Full| (Ev::Head { stream, tail }, false)),
        Ev::Body { stream, mut data } => {
            let mut wrote = false;
            while !data.is_empty() {
                let n = data.len().min(CHUNK);
                if out.body(stream, 0, &data.as_slice()[..n]).is_err() {
                    return Err((Ev::Body { stream, data }, wrote));
                }
                wrote = true;
                data.consume(n);
            }
            Ok(())
        }
        Ev::Trailers { stream, tail } => out
            .trailers(stream, &tail)
            .map_err(|Full| (Ev::Trailers { stream, tail }, false)),
        Ev::End { stream } => out
            .stream_end(stream)
            .map_err(|Full| (Ev::End { stream }, false)),
        Ev::Reset { stream, code } => out
            .reset(stream, code, 0)
            .map_err(|Full| (Ev::Reset { stream, code }, false)),
    }
}

/// The HTTP/2 error code behind `e`, where it names one; CANCEL else.
fn reset_code(e: &(dyn std::error::Error + 'static)) -> u32 {
    let mut at = Some(e);
    while let Some(err) = at {
        if let Some(h) = err.downcast_ref::<h2::Error>() {
            return h.reason().map_or(H2_CANCEL, u32::from);
        }
        at = err.source();
    }
    H2_CANCEL
}

/// A STREAM'S FAILURE BELOW gRPC, as the status it stands for and this framer's own text for it.
fn wire_failure(e: &(dyn std::error::Error + 'static)) -> (u16, String) {
    let mut at = Some(e);
    while let Some(err) = at {
        if let Some(h) = err.downcast_ref::<h2::Error>() {
            if let Some(reason) = h.reason() {
                let code = u32::from(reason);
                let what = if h.is_go_away() {
                    "the connection went away"
                } else {
                    "the stream was reset"
                };
                let status = if h.is_go_away() && h.is_remote() && code == 0 {
                    msg::UNAVAILABLE
                } else {
                    msg::status_of_reset(code)
                };
                return (
                    status,
                    msg::words(format_args!("{what}: {}", msg::reset_name(code))),
                );
            }
            break;
        }
        at = err.source();
    }
    (
        msg::UNAVAILABLE,
        msg::words(format_args!("the connection to the far end was lost: {e}")),
    )
}

/// Copy inbound `hyper`/`h2` payload bytes into a wiping [`SecureVec`] and best-effort wipe the
/// source [`Bytes`] allocation when this plugin holds the sole reference. Shared buffers retained
/// by `h2` remain under `hyper`/`h2` ownership and cannot be wiped here.
fn take_payload(bytes: Bytes) -> SecureVec {
    let payload = SecureVec::from(bytes.as_ref());
    crate::chan::wipe_shared_bytes(bytes);
    payload
}

/// Read an accepted call's request body, handing core its bytes as they pass a frame check.
async fn read_request(shared: Arc<Shared>, id: u64, mut body: Incoming, max: usize) {
    let mut frames = FrameCheck::new(max);
    loop {
        // A call retired while this waits (core reset or refused it, or it failed) wakes it, and the
        // request is let go of.
        let read = unless_retired(
            |waker| shared.keep_reader(id, waker),
            shared.next_frame(id, &mut body),
        )
        .await;
        let Some(next) = read else {
            return;
        };
        let mut g = shared.lock();
        if g.servers.get(&id).is_none_or(|call| call.req_done) {
            if let Some(Ok(frame)) = next {
                crate::chan::wipe_frame(frame);
            }
            return;
        }
        match next {
            Some(Ok(frame)) => {
                let Ok(data) = frame.into_data() else {
                    // Request trailers: a gRPC request has none that mean anything.
                    continue;
                };
                let data = take_payload(data);
                if let Err(bad) = frames.push(data.as_slice()) {
                    g.fail_call(id, bad.status(), &bad.to_string(), H2_INTERNAL);
                    return;
                }
                if !data.is_empty() {
                    g.queue(Ev::Body { stream: id, data });
                }
            }
            Some(Err(e)) => {
                g.lose_call(id, reset_code(&e), &shared.labels);
                return;
            }
            None => {
                match frames.end() {
                    Ok(()) => {
                        g.queue(Ev::End { stream: id });
                        if let Some(call) = g.servers.get_mut(&id) {
                            call.req_done = true;
                        }
                        g.reap(id);
                    }
                    Err(bad) => g.fail_call(id, bad.status(), &bad.to_string(), H2_INTERNAL),
                }
                return;
            }
        }
    }
}

/// Fail an accepted call `DEADLINE_EXCEEDED` when `sleep` passes, unless the call is gone first.
async fn deadline(shared: Arc<Shared>, id: u64, mut sleep: Pin<Box<dyn Sleep>>) {
    let expired = poll_fn(|cx| {
        {
            let mut g = shared.lock();
            match g.servers.get_mut(&id) {
                None => return Poll::Ready(false),
                Some(call) => call.watch = Some(cx.waker().clone()),
            }
        }
        sleep.as_mut().poll(cx).map(|()| true)
    })
    .await;
    if expired {
        shared.lock().expire(id);
    }
}

/// Carry one dialled call: send its request, then hand core the answer's head, messages and trailers.
async fn run_call(
    shared: Arc<Shared>,
    id: u64,
    request: Request<ChanBody>,
    mut sleep: Pin<Box<dyn Sleep>>,
    max: usize,
) {
    // A call retired while its task waits (core reset it, or it was failed) is let go of at once.
    let live = |waker: &Waker| shared.keep_dialled(id, waker);
    let sent = within(&mut sleep, unless_retired(live, send(&shared, id, request))).await;
    let response = match sent {
        None => return give_up(&shared, id, false),
        Some(None) => return,
        Some(Some(Err((code, why)))) => {
            shared.lock().fail_dialled(id, false, code, &why);
            return;
        }
        Some(Some(Ok(response))) => response,
    };
    let (mut parts, mut body) = response.into_parts();
    let stated = parts.headers.contains_key(msg::GRPC_STATUS);
    if !stated {
        // A head that states no status carries none of the far end's status text either.
        fixed_status(&mut parts.headers);
    }
    let is_grpc = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|v| msg::is_grpc_content_type(v.as_bytes()));
    if !stated && parts.status != StatusCode::OK && (!is_grpc || body.is_end_stream()) {
        // A far end (or a proxy or auth wall in front of it) answering with an HTTP status and no
        // `grpc-status` (either non-gRPC or already ended with no trailers): its head, then the
        // status that HTTP status stands for.
        let code = parts.status.as_u16();
        let Ok(tail) = status_head(parts.status, Some(&parts.headers)) else {
            shared
                .lock()
                .fail_dialled(id, false, msg::INTERNAL, ANSWER_HEAD_TOO_LARGE);
            return;
        };
        let why = msg::words(format_args!("HTTP status {code}"));
        let Ok(trailers) = pairs_of(&status_trailers(msg::status_of_http(code), &why)) else {
            shared
                .lock()
                .fail_dialled(id, false, msg::INTERNAL, ANSWER_TRAILERS_TOO_LARGE);
            return;
        };
        shared.dialled(
            id,
            [
                Ev::Head { stream: id, tail },
                Ev::Trailers {
                    stream: id,
                    tail: trailers,
                },
                Ev::End { stream: id },
            ],
        );
        shared.dialled_done(id);
        return;
    }
    if !stated && !is_grpc {
        shared
            .lock()
            .fail_dialled(id, false, msg::UNKNOWN, "the answer is not gRPC");
        return;
    }
    let http_fallback = (!stated && parts.status != StatusCode::OK).then(|| parts.status.as_u16());
    let status = stated.then(|| {
        let mut status = HeaderMap::new();
        for name in [
            msg::GRPC_STATUS,
            msg::GRPC_MESSAGE,
            "grpc-status-details-bin",
        ] {
            if let Some(value) = parts.headers.remove(name) {
                status.insert(HeaderName::from_static(name), value);
            }
        }
        fixed_status(&mut status);
        status
    });
    let Ok(tail) = status_head(parts.status, Some(&parts.headers)) else {
        shared
            .lock()
            .fail_dialled(id, false, msg::INTERNAL, ANSWER_HEAD_TOO_LARGE);
        return;
    };
    drop(parts.headers);
    if !shared.dialled(id, [Ev::Head { stream: id, tail }]) {
        return;
    }
    if let Some(status) = status {
        // Trailers-only: the status travels in the head's own fields.
        if !body.is_end_stream() {
            shared.lock().fail_dialled(
                id,
                true,
                msg::INTERNAL,
                "the answer states grpc-status before its body ended",
            );
            return;
        }
        finish_dialled_trailers(&shared, id, true, &status);
        return;
    }
    let mut frames = FrameCheck::new(max);
    let mut non_grpc_body = false;
    let mut non_grpc_bytes = 0_usize;
    loop {
        let read = within(
            &mut sleep,
            unless_retired(live, shared.next_frame(id, &mut body)),
        )
        .await;
        let next = match read {
            None => return give_up(&shared, id, true),
            Some(None) => return,
            Some(Some(next)) => next,
        };
        match next {
            Some(Ok(frame)) => match frame.into_data() {
                Ok(data) => {
                    let data = take_payload(data);
                    if let Some(code) = http_fallback {
                        let data_len = data.len();
                        if !non_grpc_body {
                            if frames.push(data.as_slice()).is_err() {
                                non_grpc_body = true;
                            } else if !data.is_empty()
                                && !shared.dialled(id, [Ev::Body { stream: id, data }])
                            {
                                return;
                            }
                        }
                        if non_grpc_body {
                            non_grpc_bytes = non_grpc_bytes.saturating_add(data_len);
                            if non_grpc_bytes > max {
                                let why = msg::words(format_args!("HTTP status {code}"));
                                let fallback = status_trailers(msg::status_of_http(code), &why);
                                finish_dialled_trailers(&shared, id, true, &fallback);
                                return;
                            }
                        }
                        continue;
                    }
                    if let Err(bad) = frames.push(data.as_slice()) {
                        shared
                            .lock()
                            .fail_dialled(id, true, bad.status(), &dial_bad_text(&bad));
                        return;
                    }
                    if !data.is_empty() && !shared.dialled(id, [Ev::Body { stream: id, data }]) {
                        return;
                    }
                }
                Err(other) => {
                    let Ok(mut trailers) = other.into_trailers() else {
                        continue;
                    };
                    if !trailers.contains_key(msg::GRPC_STATUS) {
                        if let Some(code) = http_fallback {
                            let why = msg::words(format_args!("HTTP status {code}"));
                            let fallback = status_trailers(msg::status_of_http(code), &why);
                            finish_dialled_trailers(&shared, id, true, &fallback);
                            return;
                        }
                        // As an answer that ends with no trailers at all: no status, no gRPC answer.
                        shared.lock().fail_dialled(
                            id,
                            true,
                            msg::INTERNAL,
                            "the answer's trailers carry no grpc-status",
                        );
                        return;
                    }
                    let end_bad = frames.end().err();
                    if non_grpc_body || end_bad.is_some() {
                        // The far end truncated or malformed the message stream. The trailers' own
                        // status stands when it is not OK; a broken stream that claims success is
                        // the framer's INTERNAL, not the far end's OK.
                        let code = trailers
                            .get(msg::GRPC_STATUS)
                            .map_or(msg::UNKNOWN, |v| msg::parse_status(v.as_bytes()));
                        if code == msg::OK {
                            let (status, text) = match end_bad {
                                Some(bad) => (bad.status(), dial_bad_text(&bad)),
                                None => (
                                    msg::INTERNAL,
                                    "the answer body is not a gRPC message".to_owned(),
                                ),
                            };
                            shared.lock().fail_dialled(id, true, status, &text);
                            return;
                        }
                    }
                    fixed_status(&mut trailers);
                    finish_dialled_trailers(&shared, id, true, &trailers);
                    return;
                }
            },
            Some(Err(e)) => {
                let (code, why) = wire_failure(&e);
                shared.lock().fail_dialled(id, true, code, &why);
                return;
            }
            None => {
                if let Some(code) = http_fallback {
                    let why = msg::words(format_args!("HTTP status {code}"));
                    let fallback = status_trailers(msg::status_of_http(code), &why);
                    finish_dialled_trailers(&shared, id, true, &fallback);
                    return;
                }
                let why = if frames.end().is_err() {
                    "the answer ended inside a message, with no grpc-status"
                } else {
                    "the answer ended without a grpc-status"
                };
                shared.lock().fail_dialled(id, true, msg::INTERNAL, why);
                return;
            }
        }
    }
}

/// Deliver `trailers` on dialled stream `id` and mark it done, or fail the call with `INTERNAL`
/// when encoding `trailers` exceeds `HeadBuf` so `grpc-status` is never silently dropped.
fn finish_dialled_trailers(shared: &Shared, id: u64, head_sent: bool, trailers: &HeaderMap) {
    let Ok(tail) = pairs_of(trailers) else {
        shared
            .lock()
            .fail_dialled(id, head_sent, msg::INTERNAL, ANSWER_TRAILERS_TOO_LARGE);
        return;
    };
    shared.dialled(
        id,
        [Ev::Trailers { stream: id, tail }, Ev::End { stream: id }],
    );
    shared.dialled_done(id);
}

/// A dialled call's deadline passed.
fn give_up(shared: &Shared, id: u64, head_sent: bool) {
    shared
        .lock()
        .fail_dialled(id, head_sent, msg::DEADLINE_EXCEEDED, DEADLINE_TEXT);
}

/// Wait for the connection, then send `request` and wait for the answer's head.
async fn send(
    shared: &Shared,
    id: u64,
    request: Request<ChanBody>,
) -> Result<Response<Incoming>, (u16, String)> {
    let mut sender = poll_fn(|cx| shared.sender(id, cx))
        .await
        .map_err(|why| (msg::UNAVAILABLE, why))?;
    poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(|e| (msg::UNAVAILABLE, msg::words(format_args!("{e}"))))?;
    // Handed to hyper in this order: the label sink is told the wire stream of each call, in order. The
    // call is checked live and handed over under one lock: a call retired while it waited for the
    // connection is never sent. The answer is kept on the call, so a call retired from here on drops it
    // at once (see `Cli::answer`).
    {
        let mut g = shared.lock();
        if !g.clients.contains_key(&id) {
            return Err((msg::UNAVAILABLE, NOT_SENT.into()));
        }
        g.out.submit(id);
        let answer: Answering = Box::pin(sender.send_request(request));
        if let Some(call) = g.clients.get_mut(&id) {
            call.answer = Some(answer);
        }
    }
    match poll_fn(|cx| poll_answer(shared, id, cx)).await {
        Some(answer) => answer.map_err(|e| wire_failure(&e)),
        // Retired while it waited: the answer went with the call, and core hears no more of it.
        None => Err((msg::UNAVAILABLE, NOT_SENT.into())),
    }
}

/// Poll dialled call `id`'s answer, taken off the call for the poll (unlocked) and put back while it is
/// still owed; `None` once the call is retired, its answer dropped with it.
fn poll_answer(
    shared: &Shared,
    id: u64,
    cx: &mut Context<'_>,
) -> Poll<Option<hyper::Result<Response<Incoming>>>> {
    let answer = shared
        .lock()
        .clients
        .get_mut(&id)
        .and_then(|call| call.answer.take());
    let Some(mut answer) = answer else {
        return Poll::Ready(None);
    };
    let polled = answer.as_mut().poll(cx);
    if polled.is_pending() {
        // A call retired during the poll drops its answer here.
        if let Some(call) = shared.lock().clients.get_mut(&id) {
            call.answer = Some(answer);
        }
    }
    polled.map(Some)
}

/// What a dialled answer that is no message stream is called, in this framer's own words.
fn dial_bad_text(e: &msg::Bad) -> String {
    match e {
        msg::Bad::TooLarge(n, limit) => msg::words(format_args!(
            "the answer's message is {n} bytes, over the limit of {limit} bytes ({})",
            crate::meta::setting::BODY_MAX_BYTES
        )),
        other => msg::words(format_args!("{other}")),
    }
}

#[cfg(test)]
mod dialled_trailer_tests {
    use super::*;

    #[test]
    fn a_pending_frame_read_rechecks_the_gate_when_woken() {
        let shared = Shared::new(MemIo::new().labels());
        let chan = Chan::default();
        let mut body = chan.body();
        let mut read = std::pin::pin!(shared.next_frame(1, &mut body));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(read.as_mut().poll(&mut cx).is_pending());
        shared.lock().held = INBOUND_HIGH_WATER;
        chan.push(Frame::data(Bytes::from_static(b"ready")));
        assert!(read.as_mut().poll(&mut cx).is_pending());
        assert!(shared.lock().gate.contains_key(&1));
        shared.lock().held = 0;
        assert!(matches!(
            read.as_mut().poll(&mut cx),
            Poll::Ready(Some(Ok(_)))
        ));
    }

    fn insert_dialled(shared: &Shared, id: u64) {
        let mut g = shared.lock();
        g.out.open(id);
        g.out.told(id);
        g.clients.insert(
            id,
            Cli {
                chan: Chan::default(),
                frames: FrameCheck::new(1 << 20),
                left: None,
                answered: true,
                task: None,
                answer: None,
            },
        );
    }

    fn trailer_pairs(tail: &HeadBuf) -> Vec<(String, Vec<u8>)> {
        tail.head()
            .fields()
            .flatten()
            .filter(|f| f.name == Name::Pair)
            .filter_map(|f| f.value.pair().ok())
            .map(|(k, v)| (k.to_owned(), v.to_vec()))
            .collect()
    }

    #[test]
    fn oversized_dialled_trailers_fail_with_internal_instead_of_dropping_grpc_status() {
        let shared = Shared::new(MemIo::new().labels());
        insert_dialled(&shared, 1);

        let mut oversized = HeaderMap::new();
        oversized.insert(
            HeaderName::from_static(msg::GRPC_STATUS),
            HeaderValue::from_static("7"),
        );
        // Overflow `HeadBuf` (16 MiB `REPLY_CAP`) so `pairs_of` returns `Err(Full)`.
        let pad = HeaderValue::from_str(&"x".repeat(16_384)).expect("ascii");
        for i in 0..1_050 {
            oversized.insert(
                HeaderName::from_bytes(format!("x-pad-{i}").as_bytes()).expect("header name"),
                pad.clone(),
            );
        }
        assert!(
            pairs_of(&oversized).is_err(),
            "fixture must overflow HeadBuf"
        );

        finish_dialled_trailers(&shared, 1, true, &oversized);

        let g = shared.lock();
        assert!(!g.clients.contains_key(&1));
        assert_eq!(g.events.len(), 2);
        let Ev::Trailers { stream, tail } = &g.events[0] else {
            panic!("expected Ev::Trailers");
        };
        assert_eq!(*stream, 1);
        let pairs = trailer_pairs(tail);
        assert!(
            pairs
                .iter()
                .any(|(k, v)| k == msg::GRPC_STATUS && v == b"13"),
            "oversized trailers must fail dialled call with INTERNAL (13), got {pairs:?}"
        );
        assert!(matches!(g.events[1], Ev::End { stream: 1 }));
    }
}

#[cfg(test)]
mod writable_tests {
    use busbar_plugin_sdk::typed::transport::Backlog;

    use super::*;

    fn session() -> Session {
        let posture = Posture {
            keep_alive_interval: None,
            keep_alive_timeout: Duration::from_secs(10),
            windows: H2Windows {
                stream: 1 << 20,
                conn: 4 << 20,
            },
            timeout: Duration::from_secs(300),
            max_message_bytes: 1 << 20,
        };
        let origin = Origin {
            scheme: "http",
            authority: "peer.test:80".to_owned(),
        };
        Session::dial(posture, origin)
    }

    /// Dialled call `id`, answered STREAM_FULL, whose queue has drained since: its channel.
    fn drained_after_full(session: &Session, id: u64) -> Chan {
        let chan = Chan::default();
        chan.push(Frame::data(Bytes::from(vec![0_u8; STREAM_HIGH_WATER])));
        let mut g = session.shared.lock();
        g.clients.insert(
            id,
            Cli {
                chan: chan.clone(),
                frames: FrameCheck::new(1 << 20),
                left: None,
                answered: false,
                task: None,
                answer: None,
            },
        );
        let full = g.full(id);
        assert!(full, "the stream stands at its high-water mark");
        drop(g);
        chan.drop_queued();
        chan
    }

    #[test]
    fn a_stream_writable_that_does_not_fit_keeps_its_announcement_for_the_next_answer() {
        // Guards: the announcement is consumed only once its STREAM_WRITABLE is written, and an answer
        // with no room for it asks to be called again rather than failing.
        let session = session();
        let chan = drained_after_full(&session, 1);

        // An answer with no room left for one more STREAM_WRITABLE.
        let mut full = Backlog::new();
        full.part(0, 0, &vec![0_u8; (16 << 20) - (64 << 10)])
            .expect("room for the filler");
        while full.writable(u64::MAX).is_ok() {}
        let before = full.len();
        assert!(session.writable(&mut full), "the answer owes another call");
        assert_eq!(full.len(), before);
        assert!(chan.writable_ready(), "the announcement still stands");
        assert!(session.shared.lock().announced.contains(&1));

        let mut room = Backlog::new();
        assert!(!session.writable(&mut room));
        assert!(!room.is_empty(), "STREAM_WRITABLE was written");
        assert!(!chan.writable_ready(), "the announcement was consumed");
        assert!(session.shared.lock().announced.is_empty());
    }

    #[test]
    fn a_retired_call_takes_its_announcement_with_it() {
        // Guards: the writability scan walks announced streams only, and a retired one leaves the set.
        let session = session();
        let _chan = drained_after_full(&session, 1);
        let mut g = session.shared.lock();
        assert!(g.writable_ready());
        g.retire_dialled(1);
        assert!(g.announced.is_empty());
        assert!(!g.writable_ready());
    }
}
