// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! gRPC-over-HTTP/2 session engine running `hyper` over `MemIo`.
//! Generic over [`Answer`] so production `Wire` and test sinks drive identical logic.

use std::borrow::Cow;
use std::collections::btree_map::Entry;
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
use busbar_plugin_sdk::typed::transport::end::NOT_PROCESSED as RESET_NOT_PROCESSED;
use busbar_plugin_sdk::typed::transport::piece::{
    BODY as E_BODY, CLOSE as E_CLOSE, CONSUMED as E_CONSUMED, END as E_END,
    END_STREAM as SH_END_STREAM, HEAD as E_HEAD, REFUSE as E_REFUSE, RESET as E_RESET,
    RESET_STALLED, TOGETHER as E_TOGETHER, TRAILERS as E_TRAILERS,
};
use busbar_plugin_sdk::typed::transport::{
    Field, Head as HeadView, HeadBuf, HeadWrite, Name, Sink as WireSink,
};
use busbar_plugin_sdk::typed::Full;
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode};
use http_body::{Body, Frame};
use hyper::body::Incoming;
use hyper::client::conn::http2 as client;
use hyper::rt::{Executor, Sleep, Timer};
use hyper::server::conn::http2 as server;

use crate::chan::{Chan, ChanBody, ReplyFut, STREAM_HIGH_WATER};
use crate::msg::{self, FrameCheck};

/// Typed record sink shared by production `Wire` and test harnesses.
pub trait Answer: WireSink + RecordPut {}
impl<T: WireSink + RecordPut> Answer for T {}

/// Static HTTP/2 flow-control windows (in bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Windows {
    /// Per-stream window (`SETTINGS_INITIAL_WINDOW_SIZE`).
    pub stream: u32,
    /// Connection-level window.
    pub conn: u32,
}

/// Connection configuration derived from plugin settings.
#[derive(Debug, Clone, Copy)]
pub struct Posture {
    /// HTTP/2 keep-alive PING interval on dialled connections (`None` disables pings).
    pub keep_alive_interval: Option<Duration>,
    /// Keep-alive PING acknowledgement timeout.
    pub keep_alive_timeout: Duration,
    /// Static HTTP/2 flow-control windows shared by both sides.
    pub windows: H2Windows,
    /// Default dialled call deadline when `H_BUDGET_NS` is absent.
    pub timeout: Duration,
    /// Maximum gRPC message payload size in bytes.
    pub max_message_bytes: usize,
}

/// Max task polls per pump before yielding back to the host via `WAKE_AT`.
const BUDGET: u32 = 256;

/// Max payload bytes per `STREAM_BODY` record so answer size stays bounded regardless of message size.
const CHUNK: usize = 32 * 1024;

/// Queued inbound event byte limit past which request/response body reads pause.
const INBOUND_HIGH_WATER: usize = STREAM_HIGH_WATER;

/// Per-event overhead charged against [`INBOUND_HIGH_WATER`] so many tiny events cannot bypass the bound.
const EVENT_COST: usize = 64;

/// Room one call woken at the gate may fill: the largest DATA frame the far end may send (this side states no other
/// `SETTINGS_MAX_FRAME_SIZE` than the default), as queued.
const GATE_SHARE: usize = 16 * 1024 + EVENT_COST;

const HEAD_ALLOWANCE: usize = 64 * 1024;

const H2_CANCEL: u32 = 8;
const H2_INTERNAL: u32 = 2;
const H2_CALM: u32 = 11;

/// Cap on header/trailer fields per block so merged trailers-only frames stay below `http::HeaderMap`'s panic limit.
const FIELDS_MAX: usize = 8192;

fn stream_bound(max_message_bytes: usize) -> usize {
    STREAM_HIGH_WATER
        .saturating_add(max_message_bytes)
        .saturating_add(HEAD_ALLOWANCE)
}

/// Inbound payload custody: transfers uniquely owned `BytesMut` without copying, falling back to `SecureVec` when shared.
enum InboundPayload {
    Owned { buf: BytesMut, head: usize },
    Copied(SecureVec),
}

impl InboundPayload {
    fn len(&self) -> usize {
        match self {
            Self::Owned { buf, head } => buf.len().saturating_sub(*head),
            Self::Copied(data) => data.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn as_slice(&self) -> &[u8] {
        match self {
            Self::Owned { buf, head } => &buf[*head..],
            Self::Copied(data) => data.as_slice(),
        }
    }

    fn consume(&mut self, n: usize) {
        match self {
            Self::Owned { buf, head } => {
                let take = n.min(buf.len().saturating_sub(*head));
                crate::chan::wipe_bytes(&mut buf[*head..*head + take]);
                *head += take;
            }
            Self::Copied(data) => data.consume(n),
        }
    }
}

impl Drop for InboundPayload {
    fn drop(&mut self) {
        if let Self::Owned { buf, head } = self {
            if *head < buf.len() {
                crate::chan::wipe_bytes(&mut buf[*head..]);
            }
        }
    }
}

enum Ev {
    Head { stream: u64, tail: HeadBuf },
    Body { stream: u64, data: InboundPayload },
    Trailers { stream: u64, tail: HeadBuf },
    End { stream: u64 },
    Reset { stream: u64, code: u32, flags: u32 },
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

enum Finish {
    Clean,
    Failed(String),
}

struct Srv {
    chan: Chan,
    content_type: HeaderValue,
    /// Held until first body/trailers/end so early errors send a single trailers-only frame.
    staged: Option<(StatusCode, HeaderMap)>,
    committed: bool,
    over: bool,
    req_done: bool,
    reply_done: bool,
    frames: FrameCheck,
    deadline: Option<Instant>,
    watch: Option<Waker>,
    reader: Option<Waker>,
    trailers: Option<HeaderMap>,
    wire: Option<u32>,
    /// Committed HTTP status and any gRPC status headers deferred to final trailers.
    sent: Option<(StatusCode, HeaderMap)>,
}

impl Srv {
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

    /// Sends final trailers after a committed head, or a single trailers-only head otherwise.
    fn close(&mut self, trailers: HeaderMap, keep_head: bool) {
        if self.committed {
            self.chan.push(Frame::trailers(trailers));
        } else {
            let staged = self.staged.take().filter(|_| keep_head);
            let (status, mut fields) = staged.unwrap_or_else(|| (StatusCode::OK, HeaderMap::new()));
            if trailers.contains_key(msg::GRPC_STATUS) {
                // The trailers' status replaces the head's whole: its text and details describe another code.
                for name in STATUS_FIELDS {
                    fields.remove(name);
                }
            }
            fields.extend(trailers);
            fields.insert(http::header::CONTENT_TYPE, self.content_type.clone());
            self.chan.head(status, fields);
            self.committed = true;
        }
        self.chan.end();
        self.over = true;
    }
}

struct Cli {
    chan: Chan,
    frames: FrameCheck,
    left: Option<u64>,
    /// True once response head was queued; subsequent errors omit a synthetic head.
    answered: bool,
    task: Option<Waker>,
    /// In-flight response future stored on the call so retirement drops it immediately,
    /// cancelling `hyper` dispatch before the task next polls.
    answer: Option<Answering>,
}

type Answering = Pin<Box<dyn Future<Output = hyper::Result<Response<Incoming>>> + Send>>;

/// Receive window core holds for one dialled answer, kept past the call's end: the last bytes may be consumed after it.
#[derive(Default)]
struct Credit {
    /// Body bytes queued for core that it has not stated consumed.
    owed: usize,
    /// Bytes core stated consumed, for the answer's task to reopen the window by.
    due: usize,
    task: Option<Waker>,
}

/// One call at the gate.
struct Place {
    /// Its place in line, kept if its turn comes to nothing.
    ticket: u64,
    /// Woken to read, and not polled since.
    chosen: bool,
}

/// The line of calls that wait to read while core holds [`INBOUND_HIGH_WATER`] of events. Oldest first, it wakes as many
/// as the room left has shares for. A turn is one read; the call then goes to the back of the line. While a call waits
/// and there is room, some chosen call has its turn still to come, so a turn that ends always hands on.
#[derive(Default)]
struct Gate {
    last: u64,
    waiting: BTreeMap<u64, (u64, Waker)>,
    calls: foldhash::HashMap<u64, Place>,
    chosen: usize,
}

impl Gate {
    /// True while call `id` waits, or was chosen and has not read yet.
    fn contains_key(&self, id: &u64) -> bool {
        self.calls.contains_key(id)
    }

    /// Wakes calls while `held` bytes of events leave a share of room for one more.
    fn open(&mut self, held: usize) {
        let room = INBOUND_HIGH_WATER.saturating_sub(held);
        while self.chosen.saturating_mul(GATE_SHARE) < room {
            let Some((_, (id, waker))) = self.waiting.pop_first() else {
                return;
            };
            if let Some(place) = self.calls.get_mut(&id) {
                place.chosen = true;
                self.chosen += 1;
            }
            waker.wake();
        }
    }

    /// Lets call `id` read, now or by waking it later. `Ready(true)` is a turn, which [`Self::leave`] ends.
    fn enter(&mut self, id: u64, held: usize, waker: &Waker) -> Poll<bool> {
        if self.calls.is_empty() && held < INBOUND_HIGH_WATER {
            return Poll::Ready(false);
        }
        self.open(held);
        let ticket = match self.calls.get_mut(&id) {
            Some(place) if place.chosen => {
                if held < INBOUND_HIGH_WATER {
                    return Poll::Ready(true);
                }
                place.chosen = false;
                self.chosen -= 1;
                place.ticket
            }
            Some(place) => place.ticket,
            None => {
                self.last += 1;
                let place = Place {
                    ticket: self.last,
                    chosen: false,
                };
                self.calls.insert(id, place);
                self.last
            }
        };
        self.waiting.insert(ticket, (id, waker.clone()));
        self.open(held);
        Poll::Pending
    }

    /// Takes call `id` out of the line. The caller then opens the gate for the next one.
    fn leave(&mut self, id: u64) {
        let Some(place) = self.calls.remove(&id) else {
            return;
        };
        if place.chosen {
            self.chosen -= 1;
        } else {
            self.waiting.remove(&place.ticket);
        }
    }
}

#[derive(Default)]
struct Inner {
    events: VecDeque<Ev>,
    held: usize,
    /// Calls parked on `INBOUND_HIGH_WATER`.
    gate: Gate,
    servers: foldhash::HashMap<u64, Srv>,
    wire_servers: foldhash::HashMap<u32, u64>,
    clients: foldhash::HashMap<u64, Cli>,
    /// Receive windows core holds, by dialled call.
    credits: foldhash::HashMap<u64, Credit>,
    /// Streams that emitted `STREAM_FULL`, avoiding an O(open calls) scan on writability checks.
    announced: BTreeSet<u64>,
    last: u64,
    sender: Option<client::SendRequest<ChanBody>>,
    /// Calls waiting on the client handshake, keyed by call id for cleanup on retirement.
    sender_gate: BTreeMap<u64, Waker>,
    no_new_streams: bool,
    closing: bool,
    finished: Option<Finish>,
    /// Translates `hyper` wire stream ids to framer call ids and tracks output end marks.
    out: Output,
    /// Wire streams ended by the framer itself; reported as `Ended::Failed` when `hyper` finishes them.
    failed: foldhash::HashSet<u64>,
    /// Calls whose output the framer reset. One `hyper` states no end for is ended by [`Inner::end_cut`].
    cut: Vec<u64>,
    /// Dialled calls handed to `hyper`, oldest first, until it assigns each a wire stream.
    submitted: VecDeque<u64>,
    /// Dialled calls by wire stream, until their output ends.
    wire_clients: foldhash::HashMap<u32, u64>,
    /// O(1) hint set when any stream in `announced` drains to `STREAM_LOW_WATER`.
    writable_hint: Arc<AtomicBool>,
    /// Reusable scratch for retiring/draining call id sets without per-call allocations.
    scratch_ids: Vec<u64>,
    /// Reusable scratch for UTF-8 truncation on core refusal text (`E_REFUSE`).
    scratch_text: String,
}

impl Inner {
    fn queue(&mut self, ev: Ev) {
        self.held += ev.cost();
        self.events.push_back(ev);
    }

    /// Call `id` reads no more. The next call takes the turn it may have had.
    fn leave_gate(&mut self, id: u64) {
        self.gate.leave(id);
        self.gate.open(self.held);
    }

    fn full(&mut self, stream: u64) -> bool {
        let full = flow_chan(&self.servers, &self.clients, stream)
            .is_some_and(|chan| chan.announce_full(&self.writable_hint));
        if full {
            self.announced.insert(stream);
        }
        full
    }

    fn writable_ready(&self) -> bool {
        !self.announced.is_empty() && self.writable_hint.load(Ordering::Acquire)
    }

    fn alloc(&mut self) -> u64 {
        self.last += 1;
        self.last
    }

    fn retire(&mut self, id: u64) {
        if let Some(call) = self.servers.remove(&id) {
            if let Some(wire) = call.wire {
                self.wire_servers.remove(&wire);
                self.failed.remove(&u64::from(wire));
            }
            self.leave_gate(id);
            self.announced.remove(&id);
            for waker in [call.watch, call.reader].into_iter().flatten() {
                waker.wake();
            }
        }
    }

    /// Core consumed `amount` body bytes of dialled call `id`. Credit past what core was handed counts for nothing.
    fn consumed(&mut self, id: u64, amount: u64) {
        let Some(credit) = self.credits.get_mut(&id) else {
            return;
        };
        let amount = usize::try_from(amount)
            .unwrap_or(usize::MAX)
            .min(credit.owed);
        credit.owed -= amount;
        credit.due += amount;
        if amount != 0 {
            if let Some(task) = credit.task.take() {
                task.wake();
            }
        }
    }

    /// Core takes no more of dialled call `id`: its task lets the body go, and `h2` takes the window back whole.
    fn cancel_credit(&mut self, id: u64) {
        if let Some(task) = self.credits.remove(&id).and_then(|credit| credit.task) {
            task.wake();
        }
    }

    fn retire_dialled(&mut self, id: u64) -> Option<Cli> {
        let mut call = self.clients.remove(&id)?;
        self.sender_gate.remove(&id);
        self.leave_gate(id);
        self.announced.remove(&id);
        if let Some(waker) = call.task.take() {
            waker.wake();
        }
        Some(call)
    }

    fn reap(&mut self, id: u64) {
        if self.servers.get(&id).is_some_and(|call| {
            call.over && call.req_done && (call.reply_done || call.wire.is_none())
        }) {
            self.retire(id);
        }
    }

    /// Ends open accepted calls with `UNAUTHENTICATED` so peers distinguish revocation from graceful drain.
    fn revoke_calls(&mut self) {
        self.wire_servers.clear();
        self.failed.clear();
        for (id, mut call) in self.servers.drain() {
            self.gate.leave(id);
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

    /// Both timer and emit may observe expiry; taking `deadline` ensures only the first closes the call.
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

    fn fail_call(&mut self, id: u64, code: u16, why: &str, reset: u32) {
        let Some(call) = self.servers.get_mut(&id) else {
            return;
        };
        let was_open = !(call.over && call.req_done);
        // Trailers cannot pass a message parked on the peer's window: past the deadline only a reset reaches it.
        let parked = code == msg::DEADLINE_EXCEEDED && call.committed && call.chan.parked();
        if !call.over && !parked {
            call.chan.drop_queued();
            call.close(status_trailers(code, why), false);
            if let Some(wire) = call.wire {
                self.failed.insert(u64::from(wire));
            }
        } else if !call.reply_done {
            call.chan.reset();
            call.over = true;
            self.cut.push(id);
        }
        call.req_done = true;
        let done = call.reply_done || call.wire.is_none();
        let reader = if done { None } else { call.reader.take() };
        if was_open {
            self.queue(Ev::Reset {
                stream: id,
                code: reset,
                flags: 0,
            });
        }
        if done {
            self.retire(id);
        } else {
            self.leave_gate(id);
            self.announced.remove(&id);
            if let Some(waker) = reader {
                waker.wake();
            }
        }
    }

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
                flags: 0,
            });
        }
        self.retire(id);
    }

    /// Ends the output of every reset stream `h2` stated no end for: one the far end reset (`resets`), or one whose
    /// tail `h2` still holds after `hyper` finished with it. Call once the tasks are idle, so a stated end is seen.
    fn end_cut(&mut self, resets: &mut Vec<u32>, labels: &MemLabels) {
        let mut cut = std::mem::take(&mut self.cut);
        cut.extend(resets.drain(..).filter_map(|wire| {
            let id = self.wire_servers.get(&wire);
            id.or_else(|| self.wire_clients.get(&wire)).copied()
        }));
        for id in cut.drain(..) {
            if self.servers.contains_key(&id) {
                self.lose_call(id, H2_CANCEL, labels);
            } else if let Some(label) = self.out.dropped(id) {
                if let Ok(wire) = u32::try_from(label) {
                    self.wire_clients.remove(&wire);
                }
                labels.end(label, Ended::Failed(0));
            }
        }
        self.cut = cut;
    }

    fn fail_dialled(&mut self, id: u64, head_sent: bool, code: u16, why: &str) {
        // Clears unsent stream tracking; sent streams finish via RST_STREAM, `end_cut` or session end.
        self.out.unsent(id);
        let Some(call) = self.retire_dialled(id) else {
            return;
        };
        call.chan.reset();
        self.cut.push(id);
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

    fn lose_dialled(&mut self, id: u64, code: u32, flags: u32) {
        self.out.unsent(id);
        let Some(call) = self.retire_dialled(id) else {
            return;
        };
        call.chan.reset();
        self.cut.push(id);
        self.queue(Ev::Reset {
            stream: id,
            code,
            flags,
        });
    }
}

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

/// What polling a body for its next frame gives.
type Read<B> = Option<Result<Frame<<B as Body>::Data>, <B as Body>::Error>>;

pub(crate) struct Shared {
    inner: Mutex<Inner>,
    dropped_reply: AtomicBool,
    labels: MemLabels,
    /// The stream whose task `hyper` spawns next (see [`StreamExec`]).
    spawning: Mutex<Option<Chan>>,
}

impl Shared {
    /// Called with channel locked (possibly while `Inner` is locked during retirement), so uses an atomic flag.
    pub(crate) fn reply_dropped(&self) {
        self.dropped_reply.store(true, Ordering::Release);
    }

    /// `hyper` is about to spawn the task sending `chan`'s stream. Takes no other lock.
    pub(crate) fn spawns(&self, chan: Chan) {
        *self.spawning.lock().unwrap_or_else(PoisonError::into_inner) = Some(chan);
    }

    fn spawned(&self) -> Option<Chan> {
        let mut spawning = self.spawning.lock().unwrap_or_else(PoisonError::into_inner);
        spawning.take()
    }

    fn new(labels: MemLabels) -> Self {
        Self {
            dropped_reply: AtomicBool::new(false),
            labels,
            spawning: Mutex::new(None),
            inner: Mutex::new(Inner {
                out: Output::translating(),
                ..Inner::default()
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn gate(&self, id: u64, cx: &mut Context<'_>) -> Poll<bool> {
        let mut g = self.lock();
        let held = g.held;
        g.gate.enter(id, held, cx.waker())
    }

    /// Reads `body` once the inbound high-water gate lets call `id`. A turn there ends with the read, and what is left
    /// of its room goes to the next call, all of it when there was nothing to read.
    fn poll_frame<B: Body + Unpin>(
        &self,
        id: u64,
        body: &mut B,
        cx: &mut Context<'_>,
    ) -> Poll<Read<B>> {
        let turn = std::task::ready!(self.gate(id, cx));
        let read = Pin::new(body).poll_frame(cx);
        if turn {
            // The caller queues this frame only after it is returned.
            let taken = match &read {
                Poll::Ready(Some(Ok(frame))) => frame
                    .data_ref()
                    .map_or(0, |data| EVENT_COST + data.remaining()),
                _ => 0,
            };
            let mut g = self.lock();
            let held = g.held + taken;
            g.gate.leave(id);
            g.gate.open(held);
        }
        read
    }

    /// Rechecks the inbound high-water gate on every wake before polling the body.
    async fn next_frame<B: Body + Unpin>(&self, id: u64, body: &mut B) -> Read<B> {
        poll_fn(|cx| self.poll_frame(id, body, cx)).await
    }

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
                keep_map_waker(&mut g.sender_gate, id, cx.waker());
                Poll::Pending
            }
        }
    }

    fn finish(&self, result: hyper::Result<()>) {
        let sender_gate = {
            let mut g = self.lock();
            g.finished = Some(match result {
                Ok(()) => Finish::Clean,
                Err(e) => Finish::Failed(msg::words(format_args!(
                    "the connection to the far end was lost: {e}"
                ))),
            });
            g.sender = None;
            // No window outlives the connection: an ended answer that waits for its credit goes.
            for credit in g.credits.values_mut() {
                if let Some(task) = credit.task.take() {
                    task.wake();
                }
            }
            std::mem::take(&mut g.sender_gate)
        };
        for waker in sender_gate.into_values() {
            waker.wake();
        }
    }

    fn dialled(&self, id: u64, events: impl IntoIterator<Item = Ev>) -> bool {
        let mut g = self.lock();
        if !g.clients.contains_key(&id) {
            return false;
        }
        let mut head = false;
        for ev in events {
            head |= matches!(ev, Ev::Head { .. });
            if let Ev::Body { data, .. } = &ev {
                g.credits.entry(id).or_default().owed += data.len();
            }
            g.queue(ev);
        }
        if head {
            if let Some(call) = g.clients.get_mut(&id) {
                call.answered = true;
            }
        }
        true
    }

    fn keep_reader(&self, id: u64, waker: &Waker) -> bool {
        let mut g = self.lock();
        let Some(call) = g.servers.get_mut(&id).filter(|call| !call.req_done) else {
            return false;
        };
        keep(&mut call.reader, waker);
        true
    }

    fn keep_dialled(&self, id: u64, waker: &Waker) -> bool {
        let mut g = self.lock();
        let Some(call) = g.clients.get_mut(&id) else {
            return false;
        };
        keep(&mut call.task, waker);
        true
    }

    fn dialled_done(&self, id: u64) {
        // Reset unfinished request body so hyper does not hang waiting for frames.
        let call = self.lock().retire_dialled(id);
        if call.is_some_and(|call| call.chan.cancel_if_open()) {
            self.lock().cut.push(id);
        }
    }
}

/// A dialled answer's body under core's flow control. Its window reopens by what core states consumed, and at once by
/// what never reaches core. Dropping it gives `h2` whatever is left of the window, whoever still held it.
struct Inflow<'a> {
    shared: &'a Shared,
    id: u64,
    body: Incoming,
}

impl<'a> Inflow<'a> {
    fn new(shared: &'a Shared, id: u64, mut body: Incoming) -> Self {
        body.manual_flow_control();
        Self { shared, id, body }
    }

    /// Reopens the window by what core has consumed; true while core still holds some of it.
    fn reopen(&mut self, waker: &Waker) -> bool {
        let mut g = self.shared.lock();
        let open = g.finished.is_none();
        let (due, held) = g.credits.get_mut(&self.id).map_or((0, false), |credit| {
            keep(&mut credit.task, waker);
            (std::mem::take(&mut credit.due), open && credit.owed != 0)
        });
        drop(g);
        if due != 0 {
            self.body.release_capacity(due);
        }
        held
    }

    async fn next(&mut self) -> Read<Incoming> {
        poll_fn(|cx| {
            self.reopen(cx.waker());
            self.shared.poll_frame(self.id, &mut self.body, cx)
        })
        .await
    }

    /// Reopens the window by `len` bytes read here and kept from core.
    fn discard(&mut self, len: usize) {
        self.body.release_capacity(len);
    }

    /// Holds an ended answer's window until core has consumed its body, or takes no more.
    async fn settle(&mut self) {
        poll_fn(|cx| {
            if self.reopen(cx.waker()) {
                Poll::Pending
            } else {
                Poll::Ready(())
            }
        })
        .await;
    }
}

impl Drop for Inflow<'_> {
    fn drop(&mut self) {
        self.shared.lock().credits.remove(&self.id);
    }
}

/// Spawns `hyper`'s stream tasks so that resetting a stream's [`Chan`] ends its task. `hyper` polls no body while it
/// waits on the far end's window, so a reset the body reports would wait for a far end that is not reading. Dropping
/// the task instead has `h2` send RST_STREAM.
#[derive(Clone)]
struct StreamExec {
    exec: MemExec,
    shared: Arc<Shared>,
}

impl<F> Executor<F> for StreamExec
where
    F: Future<Output = ()> + Send + 'static,
{
    fn execute(&self, fut: F) {
        let Some(chan) = self.shared.spawned() else {
            self.exec.execute(fut);
            return;
        };
        self.exec.execute(async move {
            let mut fut = std::pin::pin!(fut);
            poll_fn(|cx| {
                if fut.as_mut().poll(cx).is_ready() || chan.stopped(cx.waker()) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
        });
    }
}

/// Follows inbound HTTP/2 frame boundaries to see each RST_STREAM. `hyper` reports a peer's reset only to a stream
/// task still running, and `h2` states no end for what it then drops.
struct ResetScan {
    /// Bytes left of the connection preface or of a frame's payload.
    skip: usize,
    head: [u8; 9],
    have: usize,
    /// The stream of the RST_STREAM frame being read.
    reset: Option<u32>,
    /// Streams reset since the last [`Inner::end_cut`].
    seen: Vec<u32>,
    /// True once an inbound GOAWAY frame has been observed.
    goaway: bool,
}

impl ResetScan {
    const PREFACE: usize = 24;
    const RST_STREAM: u8 = 0x3;
    const GOAWAY: u8 = 0x7;

    fn new(skip: usize) -> Self {
        Self {
            skip,
            head: [0; 9],
            have: 0,
            reset: None,
            seen: Vec::new(),
            goaway: false,
        }
    }

    fn feed(&mut self, mut bytes: &[u8]) {
        loop {
            let skipped = self.skip.min(bytes.len());
            self.skip -= skipped;
            bytes = &bytes[skipped..];
            if self.skip == 0 {
                self.seen.extend(self.reset.take());
            }
            if bytes.is_empty() {
                return;
            }
            let taken = (self.head.len() - self.have).min(bytes.len());
            self.head[self.have..self.have + taken].copy_from_slice(&bytes[..taken]);
            self.have += taken;
            bytes = &bytes[taken..];
            if self.have < self.head.len() {
                return;
            }
            self.have = 0;
            let [a, b, c, kind, _, stream @ ..] = self.head;
            self.skip = u32::from_be_bytes([0, a, b, c]) as usize;
            if kind == Self::RST_STREAM {
                self.reset = Some(u32::from_be_bytes(stream) & 0x7FFF_FFFF);
            } else if kind == Self::GOAWAY {
                self.goaway = true;
            }
        }
    }
}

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

/// Polls `sleep` before `fut` so work completing after expiry is discarded.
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

fn keep(slot: &mut Option<Waker>, waker: &Waker) {
    if slot.as_ref().is_none_or(|kept| !kept.will_wake(waker)) {
        *slot = Some(waker.clone());
    }
}

fn keep_map_waker(map: &mut BTreeMap<u64, Waker>, id: u64, waker: &Waker) {
    match map.entry(id) {
        Entry::Occupied(mut entry) => {
            if !entry.get().will_wake(waker) {
                entry.insert(waker.clone());
            }
        }
        Entry::Vacant(entry) => {
            entry.insert(waker.clone());
        }
    }
}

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
    fn message(&self) -> u64 {
        0
    }

    fn request(&self, wire: Option<u32>) {
        let mut g = self.shared.lock();
        g.out.assigned(wire);
        let id = g.submitted.pop_front();
        if let (Some(wire), Some(id)) = (wire, id) {
            g.wire_clients.insert(wire, id);
        }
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
            // Framer-initiated replies end as Failed; check before reap removes the wire entry.
            let how = if g.failed.remove(&stream) && !matches!(how, Ended::Failed(_)) {
                Ended::Failed(0)
            } else {
                how
            };
            let wire = u32::try_from(stream).ok();
            if let Some(wire) = wire {
                g.wire_clients.remove(&wire);
            }
            if let Some(id) = wire.and_then(|wire| g.wire_servers.remove(&wire)) {
                let mut reset = None;
                if let Some(call) = g.servers.get_mut(&id) {
                    call.reply_done = true;
                    if let Ended::Failed(code) = how {
                        reset = (!call.over).then_some(code);
                    }
                }
                if let Some(code) = reset {
                    // `h2` reset a call neither side had ended; nothing later would tell core.
                    g.queue(Ev::Reset {
                        stream: id,
                        code,
                        flags: 0,
                    });
                    g.retire(id);
                } else {
                    g.reap(id);
                }
            }
            how
        };
        self.labels.end(stream, how);
    }
}

/// Controls which record types `pump` emits for the current entrypoint.
#[derive(Clone, Copy)]
enum Flow {
    Events,
    Emit(u64),
    Close(usize),
}

/// Connection side served by a [`Session`].
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// Accepted inbound connection.
    Server,
    /// Dialled outbound connection.
    Client,
}

/// Default scheme and authority for dialled requests when omitted from `E_HEAD`.
#[derive(Clone)]
pub struct Origin {
    /// URI scheme (`http` or `https`).
    pub scheme: &'static str,
    /// Peer authority (`host:port`).
    pub authority: String,
}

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
        keep(
            &mut this
                .ctl
                .waker
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
            cx.waker(),
        );
        if this.ctl.shutdown.load(Ordering::Acquire) && !this.asked {
            this.asked = true;
            (this.graceful)(this.conn.as_mut());
        }
        this.conn.as_mut().poll(cx)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum NoNewStreams {
    Unsent,
    Pending,
    Sent,
}

/// Single-connection gRPC-over-HTTP/2 session.
pub struct Session {
    io: MemIo,
    shared: Arc<Shared>,
    role: Role,
    posture: Posture,
    origin: Origin,
    ctl: Arc<Ctl>,
    exec: MemExec,
    timer: MemTimer,
    labels: MemLabels,
    resets: ResetScan,
    no_new_streams: NoNewStreams,
    closed: bool,
}

impl Session {
    /// Creates a server-side gRPC session.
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
        let mut b = server::Builder::new(StreamExec {
            exec: exec.clone(),
            shared: shared.clone(),
        });
        b.labels(Arc::new(Sink {
            shared: shared.clone(),
            labels: labels.clone(),
        }));
        // Set adaptive_window(false) before window sizes; enabling it afterwards resets both to 65535.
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
            resets: ResetScan::new(ResetScan::PREFACE),
            no_new_streams: NoNewStreams::Unsent,
            closed: false,
        }
    }

    /// Creates a client-side gRPC session.
    #[must_use]
    pub fn dial(posture: Posture, origin: Origin) -> Self {
        let mut io = MemIo::new();
        let labels = io.labels();
        let shared = Arc::new(Shared::new(labels.clone()));
        let (exec, timer) = (io.executor(), io.timer());
        let mut b = client::Builder::new(StreamExec {
            exec: exec.clone(),
            shared: shared.clone(),
        });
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
            resets: ResetScan::new(0),
            no_new_streams: NoNewStreams::Unsent,
            closed: false,
        }
    }

    fn note_goaway(&mut self) {
        if self.role == Role::Client
            && self.resets.goaway
            && self.no_new_streams == NoNewStreams::Unsent
        {
            self.no_new_streams = NoNewStreams::Pending;
            self.shared.lock().no_new_streams = true;
        }
    }

    /// Emits initial session metadata, feeds leftover bytes, and pumps tasks.
    ///
    /// # Errors
    ///
    /// Returns `F_LIMIT` if the output buffer overflows.
    pub fn open<W: Answer>(&mut self, bytes: &[u8], now: u64, out: &mut W) -> Result<(), Fail> {
        out.session(true, self.posture.windows.stream, self.posture.windows.conn)?;
        if !bytes.is_empty() {
            self.resets.feed(bytes);
            self.note_goaway();
            self.io.feed(bytes);
        }
        self.pump(now, out, Flow::Events)
    }

    /// Feeds inbound connection bytes (empty slice signals EOF) and pumps tasks.
    ///
    /// # Errors
    ///
    /// Returns `F_LIMIT` if the output buffer overflows.
    pub fn ingest<W: Answer>(&mut self, bytes: &[u8], now: u64, out: &mut W) -> Result<(), Fail> {
        self.resets.feed(bytes);
        self.note_goaway();
        self.io.feed(bytes);
        self.pump(now, out, Flow::Events)
    }

    /// Advances session timers to `now` and pumps tasks.
    ///
    /// # Errors
    ///
    /// Returns `F_LIMIT` if the output buffer overflows.
    pub fn timer<W: Answer>(&mut self, now: u64, out: &mut W) -> Result<(), Fail> {
        self.pump(now, out, Flow::Events)
    }

    /// Credits `bytes` of dialled `stream`'s answer that core has consumed. The next pump reopens the receive window by
    /// them. An accepted stream's window follows what this session reads, so there is nothing to credit.
    pub fn consumed(&mut self, stream: u64, bytes: u64) {
        self.shared.lock().consumed(stream, bytes);
    }

    /// Emits one or more pieces (`E_HEAD`, `E_BODY`, `E_TRAILERS`, `E_END`, or a standalone control piece) on `stream`.
    ///
    /// # Errors
    ///
    /// Returns `R_INVALID` or `R_UNSUPPORTED` for malformed records or illegal piece combinations, or `F_LIMIT` if output overflows.
    pub fn emit<W: Answer>(
        &mut self,
        stream: u64,
        pieces: u32,
        arg: u32,
        parts: &[&[u8]],
        now: u64,
        out: &mut W,
    ) -> Result<(), Fail> {
        // Advance host clock without polling so newly armed deadlines measure from `now`.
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
        if pieces == E_CONSUMED {
            let last = self.shared.lock().last;
            late(stream, last)?;
            return self.pump(now, out, Flow::Emit(stream));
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
                let (open, clients, credits, sender_gate) = {
                    let mut g = self.shared.lock();
                    let open = g.clients.len().saturating_add(g.credits.len());
                    g.closing = true;
                    g.sender = None;
                    let clients = std::mem::take(&mut g.clients);
                    let credits = std::mem::take(&mut g.credits);
                    let sender_gate = std::mem::take(&mut g.sender_gate);
                    g.gate = Gate::default();
                    g.announced.clear();
                    for &id in clients.keys() {
                        g.out.unsent(id);
                    }
                    (open, clients, credits, sender_gate)
                };
                for (_, mut call) in clients {
                    if let Some(waker) = call.task.take() {
                        waker.wake();
                    }
                    call.chan.reset();
                }
                // An ended answer core still holds the window of would keep `h2` from closing.
                for task in credits.into_values().filter_map(|credit| credit.task) {
                    task.wake();
                }
                for waker in sender_gate.into_values() {
                    waker.wake();
                }
                open
            }
        };
        let close_runs = 4_usize.saturating_add(open_calls.saturating_mul(16) / (BUDGET as usize));
        self.pump(now, out, Flow::Close(close_runs))
    }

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
                let mut cut = false;
                if arg == RESET_STALLED && !call.committed {
                    call.chan.drop_queued();
                    call.close(status_trailers(msg::RESOURCE_EXHAUSTED, STALLED), false);
                    fail_wire = call.wire;
                } else {
                    call.chan.reset();
                    call.over = true;
                    cut = true;
                }
                call.req_done = true;
                let done = call.reply_done || call.wire.is_none();
                let reader = if done { None } else { call.reader.take() };
                if let Some(wire) = fail_wire {
                    g.failed.insert(u64::from(wire));
                }
                if cut {
                    g.cut.push(stream);
                }
                if done {
                    g.retire(stream);
                } else {
                    g.leave_gate(stream);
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
                let mut text = std::mem::take(&mut g.scratch_text);
                // Judge trailers-only vs trailers by whether a head actually went out, ignoring E_REFUSE_HEAD_SENT.
                let (done, reader) = {
                    let Some(call) = g.servers.get_mut(&stream) else {
                        text.clear();
                        g.scratch_text = text;
                        return Ok(());
                    };
                    if !call.over {
                        call.chan.drop_queued();
                        let code = msg::status_of_refusal(status);
                        let bytes = parts.first().copied().unwrap_or_default();
                        core_text_into(bytes, &mut text);
                        call.close(status_trailers(code, &text), false);
                    }
                    call.req_done = true;
                    let done = call.reply_done || call.wire.is_none();
                    let reader = if done { None } else { call.reader.take() };
                    (done, reader)
                };
                text.clear();
                g.scratch_text = text;
                if done {
                    g.retire(stream);
                } else {
                    g.leave_gate(stream);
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
            if call.committed || call.staged.is_some() {
                return Err(bad_head("a reply head was already stated"));
            }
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
            if held.saturating_add(bytes.len()) > stream_bound(max) {
                g.fail_call(stream, msg::RESOURCE_EXHAUSTED, OVER_BOUND, H2_CALM);
                return Ok(());
            }
            if let Err(bad) = call.frames.push(bytes) {
                g.fail_call(
                    stream,
                    bad.status(),
                    &msg::words(format_args!("{bad}")),
                    H2_INTERNAL,
                );
                return Ok(());
            }
            call.commit();
            if !bytes.is_empty() {
                call.chan
                    .push(Frame::data(crate::chan::secure_bytes(bytes)));
            }
        }
        if let Some(trailers) = set.trailers {
            // Defer reply trailers until E_END because HTTP/2 trailers carry END_STREAM.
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

    fn finish(call: &mut Srv, trailers: Option<HeaderMap>) {
        let trailers = match trailers {
            Some(trailers) if trailers.contains_key(msg::GRPC_STATUS) => {
                call.close(trailers, true);
                return;
            }
            other => other,
        };
        // Preserve non-200 HTTP replies without grpc-status; otherwise default missing status to OK.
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
        closing
            .entry(msg::GRPC_STATUS)
            .or_insert_with(|| msg::status_header(msg::OK));
        if let Some(trailers) = trailers {
            closing.extend(trailers);
        }
        call.close(closing, true);
    }

    fn open_call<W: Answer>(&self, head: &Head<'_>, out: &mut W) -> Result<u64, Fail> {
        let chan = Chan::dialled(&self.shared);
        let id = {
            let mut g = self.shared.lock();
            if g.no_new_streams || g.closing || g.finished.is_some() {
                out.busy()?;
                return Ok(0);
            }
            // Emit OPENED before allocating stream state so output overflow leaves no orphan call.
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
                    g.cancel_credit(stream);
                }
                return Ok(stream);
            };
            if matches!(pieces, E_RESET | E_REFUSE) {
                g.out.engine_reset(stream);
                if let Some(call) = g.retire_dialled(stream) {
                    call.chan.reset();
                    g.cut.push(stream);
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
            Some(head) => {
                let id = self.open_call(head, out)?;
                if id == 0 {
                    return Ok(0);
                }
                id
            }
            None => stream,
        };
        let mut g = self.shared.lock();
        let Inner { clients, out, .. } = &mut *g;
        let Some(call) = clients.get_mut(&stream) else {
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
                g.fail_dialled(
                    stream,
                    false,
                    bad.status(),
                    &msg::words(format_args!("{bad}")),
                );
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
                g.fail_dialled(
                    stream,
                    false,
                    bad.status(),
                    &msg::words(format_args!("{bad}")),
                );
                return Ok(stream);
            }
            if let Some(trailers) = set.trailers {
                call.chan.push(Frame::trailers(trailers));
            }
            call.chan.end();
        }
        Ok(stream)
    }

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
                if self.no_new_streams == NoNewStreams::Pending {
                    if out.no_new_streams().is_ok() {
                        self.no_new_streams = NoNewStreams::Sent;
                    } else {
                        owes = true;
                    }
                }
            }
            Flow::Emit(stream) => {
                let mut g = self.shared.lock();
                owes = !g.events.is_empty() || g.gate.chosen != 0;
                let full = g.full(stream);
                // Emit cannot carry STREAM_WRITABLE; schedule an immediate re-poll if a stream drained.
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
        // Defer session close while tasks remain unpolled within the poll budget (except on explicit E_CLOSE).
        let budget_left = ran == Ran::BudgetLeft && !matches!(flow, Flow::Close(_));
        if owes && !budget_left {
            // Yield once so MemIo::next_wake() requests an immediate host callback.
            self.io.spawn(Yield::default());
            self.io.run(now, 1);
        }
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
            Flow::Close(_) => {
                if left.full || !ends_out {
                    return Err(Fail::failed_because(
                        failed::F_LIMIT,
                        "close output does not fit the answer buffer",
                    ));
                }
                self.finish_close(out)?;
            }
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

    fn reap(&mut self, ran: Ran) {
        let mut g = self.shared.lock();
        if self.shared.dropped_reply.load(Ordering::Acquire)
            && self.shared.dropped_reply.swap(false, Ordering::Acquire)
        {
            let mut gone = std::mem::take(&mut g.scratch_ids);
            gone.clear();
            gone.extend(
                g.servers
                    .iter()
                    .filter(|(_, call)| call.chan.gone())
                    .map(|(&id, _)| id),
            );
            for &id in &gone {
                // Mark abandoned replies failed in encoding order so WIRE_END follows all encoded bytes.
                g.lose_call(id, H2_CANCEL, &self.labels);
            }
            gone.clear();
            g.scratch_ids = gone;
        }
        if ran == Ran::BudgetLeft {
            return;
        }
        if g.finished.is_none() {
            g.end_cut(&mut self.resets.seen, &self.labels);
            return;
        }
        let mut open = std::mem::take(&mut g.scratch_ids);
        open.clear();
        open.extend(g.servers.keys().copied());
        for &id in &open {
            g.lose_call(id, H2_CANCEL, &self.labels);
        }
        if g.clients.is_empty() {
            open.clear();
            g.scratch_ids = open;
            return;
        }
        let why: Cow<'static, str> = match &g.finished {
            Some(Finish::Failed(why)) => Cow::Owned(why.clone()),
            _ => Cow::Borrowed("the connection to the far end ended"),
        };
        open.clear();
        // A call parked at the inbound gate may hold a whole answer h2 already received; drain releases it.
        open.extend(
            g.clients
                .keys()
                .copied()
                .filter(|id| !g.gate.contains_key(id)),
        );
        for &id in &open {
            g.fail_dialled(id, false, msg::UNAVAILABLE, &why);
        }
        open.clear();
        g.scratch_ids = open;
    }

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
                    if let Some(stream) = head {
                        g.out.told(stream);
                    }
                    wrote = true;
                    g.held = g.held.saturating_sub(cost);
                }
                Err((rest, wrote_part)) => {
                    // Failing on the first event means it exceeds the host buffer limit; later events wait for the next call.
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
        let held = g.held;
        g.gate.open(held);
        // A call chosen since the tasks last ran needs another pump round; return true so pump schedules WAKE_AT(now).
        Ok(backlog || g.gate.chosen != 0)
    }

    fn writable<W: Answer>(&self, out: &mut W) -> bool {
        let mut g = self.shared.lock();
        let Inner {
            announced,
            servers,
            clients,
            scratch_ids,
            writable_hint,
            ..
        } = &mut *g;
        if announced.is_empty() {
            writable_hint.store(false, Ordering::Release);
            return false;
        }
        if !writable_hint.swap(false, Ordering::AcqRel) {
            return false;
        }
        scratch_ids.clear();
        let mut left = false;
        for &id in announced.iter() {
            let Some(chan) = flow_chan(servers, clients, id) else {
                scratch_ids.push(id);
                continue;
            };
            if !chan.writable_ready() {
                continue;
            }
            if left || out.writable(id).is_err() {
                left = true;
                writable_hint.store(true, Ordering::Release);
                continue;
            }
            chan.writable_told();
            scratch_ids.push(id);
        }
        for id in scratch_ids.drain(..) {
            announced.remove(&id);
        }
        left
    }
}

#[derive(Clone)]
struct Ctx {
    shared: Arc<Shared>,
    exec: MemExec,
    timer: MemTimer,
    max: usize,
}

impl Ctx {
    fn accept_call(&self, req: Request<Incoming>) -> ReplyFut {
        let chan = Chan::accepted(&self.shared);
        self.shared.spawns(chan.clone());
        let answer = ReplyFut {
            chan: chan.clone(),
            answered: false,
        };
        let refuse_with = |status: StatusCode, fields: HeaderMap| {
            chan.head(status, fields);
            chan.end();
        };
        if req.method() != http::Method::POST {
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
            .get_all(msg::GRPC_ENCODING)
            .iter()
            .find_map(|v| msg::unsupported_encoding(v.as_bytes()))
        {
            let mut fields = status_trailers(bad.status(), &msg::words(format_args!("{bad}")));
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
        let mut timeouts = req.headers().get_all(msg::GRPC_TIMEOUT).iter();
        let timeout = match (timeouts.next(), timeouts.next()) {
            (Some(_), Some(_)) => {
                refuse_with(
                    StatusCode::OK,
                    closed_fields(msg::INVALID_ARGUMENT, REPEATED_TIMEOUT),
                );
                return answer;
            }
            (Some(value), None) => match msg::timeout_ns(value.as_bytes()) {
                Ok(ns) => Some(ns),
                Err(why) => {
                    refuse_with(StatusCode::OK, closed_fields(msg::INVALID_ARGUMENT, why));
                    return answer;
                }
            },
            (None, _) => None,
        };
        // Shed new calls when inbound queue is saturated so peers cannot grow memory unboundedly.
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
        let wire = req.body().wire_stream();
        let expires = timeout.and_then(|ns| self.timer.now().checked_add(Duration::from_nanos(ns)));
        let id = {
            let mut g = self.shared.lock();
            let id = g.alloc();
            g.out.open(id);
            if let Some(wire) = wire {
                g.out.bind(wire, id);
                g.wire_servers.insert(wire, id);
            }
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

fn closed_fields(code: u16, why: &str) -> HeaderMap {
    let mut fields = HeaderMap::new();
    fields.insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static(msg::CONTENT_TYPE),
    );
    fields.extend(status_trailers(code, why));
    fields
}

fn status_fields(fields: &HeaderMap) -> HeaderMap {
    let mut status = HeaderMap::new();
    for name in STATUS_FIELDS {
        for value in fields.get_all(name) {
            status.append(HeaderName::from_static(name), value.clone());
        }
    }
    status
}

fn status_trailers(code: u16, why: &str) -> HeaderMap {
    let mut fields = HeaderMap::new();
    fields.insert(msg::GRPC_STATUS, msg::status_header(code));
    if !why.is_empty() {
        if let Ok(text) = HeaderValue::from_str(&msg::encode_status_message(why.as_bytes())) {
            fields.insert(msg::GRPC_MESSAGE, text);
        }
    }
    fields
}

const GRPC_STATUS_DETAILS: &str = "grpc-status-details-bin";

/// The fields that together state a call's status.
const STATUS_FIELDS: [&str; 3] = [msg::GRPC_STATUS, msg::GRPC_MESSAGE, GRPC_STATUS_DETAILS];

/// Strips upstream `grpc-message` and `grpc-status-details-bin`, replacing status text with fixed local strings.
fn fixed_status(fields: &mut HeaderMap) {
    let code = fields
        .get(msg::GRPC_STATUS)
        .map(|v| msg::parse_status(v.as_bytes()));
    fields.remove(msg::GRPC_MESSAGE);
    fields.remove(GRPC_STATUS_DETAILS);
    if let Some(code) = code {
        fields.insert(msg::GRPC_STATUS, msg::status_header(code));
        if let Some(text) = msg::far_status_header(code) {
            fields.insert(msg::GRPC_MESSAGE, text);
        }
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
const REPEATED_TIMEOUT: &str = "grpc-timeout is stated more than once";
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
        let mut iter = parts.iter().copied();
        let mut need = |piece: u32| -> Result<Option<&'a [u8]>, Fail> {
            if pieces & piece != 0 {
                iter.next()
                    .map(Some)
                    .ok_or_else(|| bad_head("emit is missing a part for its pieces"))
            } else {
                Ok(None)
            }
        };
        let head = need(E_HEAD)?.map(parse_head).transpose()?;
        let body = need(E_BODY)?;
        if body.is_some() && arg != 0 {
            return Err(Fail::refused_because(refused::R_INVALID, BODY_FLAGS));
        }
        let trailers = need(E_TRAILERS)?.map(parse_trailers).transpose()?;
        if pieces & E_END != 0 {
            if let Some(end_part) = iter.next() {
                if !end_part.is_empty() {
                    return Err(bad_head("E_END carries no bytes"));
                }
            }
        }
        if iter.next().is_some() {
            return Err(bad_head("emit carries extra parts"));
        }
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

/// Truncates refusal text to valid UTF-8 within [`msg::MESSAGE_TEXT_MAX`] into a reused buffer.
/// Reading `MAX + 3` bytes suffices because every input byte yields >= 1 output byte (including U+FFFD).
fn core_text_into(bytes: &[u8], text: &mut String) {
    const MAX: usize = msg::MESSAGE_TEXT_MAX;
    text.clear();
    let bytes = bytes.get(..MAX + 3).unwrap_or(bytes);
    for chunk in bytes.utf8_chunks() {
        let valid = chunk.valid();
        let room = MAX.saturating_sub(text.len());
        if valid.len() > room {
            let mut end = room;
            while !valid.is_char_boundary(end) {
                end -= 1;
            }
            text.push_str(&valid[..end]);
            return;
        }
        text.push_str(valid);
        if !chunk.invalid().is_empty() {
            if MAX.saturating_sub(text.len()) < char::REPLACEMENT_CHARACTER.len_utf8() {
                return;
            }
            text.push(char::REPLACEMENT_CHARACTER);
        }
    }
}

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

/// Filters transport-owned headers and connection-specific headers forbidden in HTTP/2 (RFC 9113 §8.2.2).
fn not_the_cores(name: &str) -> bool {
    name.eq_ignore_ascii_case("content-type")
        || name.eq_ignore_ascii_case("content-length")
        || connection_specific(name)
}

fn connection_specific(name: &str) -> bool {
    match name.len() {
        4 => name.eq_ignore_ascii_case("host"),
        7 => name.eq_ignore_ascii_case("upgrade"),
        10 => name.eq_ignore_ascii_case("connection") || name.eq_ignore_ascii_case("keep-alive"),
        16 => name.eq_ignore_ascii_case("proxy-connection"),
        17 => name.eq_ignore_ascii_case("transfer-encoding"),
        _ => false,
    }
}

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
            _ => {}
        }
    }
    Ok(head)
}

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
        // grpc-timeout is derived solely from core's budget; grpc-accept-encoding is fixed to identity.
        if name.eq_ignore_ascii_case("content-length")
            || (connection_specific(name))
            || (name.eq_ignore_ascii_case("te") && !value.eq_ignore_ascii_case(b"trailers"))
            || name.eq_ignore_ascii_case(msg::GRPC_TIMEOUT)
            || name.eq_ignore_ascii_case(msg::GRPC_ACCEPT_ENCODING)
        {
            continue;
        }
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
        // Derived from core's budget after auth, outside signed header sets.
        let mut text = [0_u8; msg::TIMEOUT_TEXT_MAX];
        let value = HeaderValue::from_bytes(msg::timeout_text(ns, &mut text))
            .expect("timeout_text writes ASCII digits and unit");
        builder = builder.header(msg::GRPC_TIMEOUT, value);
    }
    builder
        .body(chan.body())
        .map_err(|e| msg::words(format_args!("request: {e}")))
}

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

fn pairs_of(fields: &HeaderMap) -> Result<HeadBuf, Full> {
    let mut w = HeadBuf::new();
    for (name, value) in fields {
        w.pair(name.as_str(), value.as_bytes())?;
    }
    Ok(w)
}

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
        Ev::Reset {
            stream,
            code,
            flags,
        } => out.reset(stream, code, flags).map_err(|Full| {
            (
                Ev::Reset {
                    stream,
                    code,
                    flags,
                },
                false,
            )
        }),
    }
}

enum DialErr {
    /// Safe to retry on another member (`REFUSED_STREAM`, remote `GOAWAY`, or pre-write cancel).
    Retry(u32),
    /// Non-retryable error mapped to a gRPC status.
    Status(u16, String),
}

fn dial_failure(e: &hyper::Error, head_sent: bool) -> DialErr {
    if !head_sent && e.is_canceled() {
        return DialErr::Retry(H2_CANCEL);
    }
    let mut at: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = at {
        if let Some(h) = err.downcast_ref::<h2::Error>() {
            if let Some(reason) = h.reason() {
                let code = u32::from(reason);
                if !head_sent
                    && (reason == h2::Reason::REFUSED_STREAM || (h.is_go_away() && h.is_remote()))
                {
                    return DialErr::Retry(code);
                }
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
                return DialErr::Status(
                    status,
                    msg::words(format_args!("{what}: {}", msg::reset_name(code))),
                );
            }
            break;
        }
        at = err.source();
    }
    DialErr::Status(
        msg::UNAVAILABLE,
        msg::words(format_args!("the connection to the far end was lost: {e}")),
    )
}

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

/// Transfers uniquely owned inbound `Bytes` into zeroizing custody without copying, falling back to `SecureVec` when shared.
fn take_payload(bytes: Bytes) -> InboundPayload {
    match bytes.try_into_mut() {
        Ok(buf) => InboundPayload::Owned { buf, head: 0 },
        Err(shared) => {
            let payload = SecureVec::from(shared.as_ref());
            crate::chan::wipe_shared_bytes(shared);
            InboundPayload::Copied(payload)
        }
    }
}

async fn read_request(shared: Arc<Shared>, id: u64, mut body: Incoming, max: usize) {
    let mut frames = FrameCheck::new(max);
    loop {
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
                    continue;
                };
                let data = take_payload(data);
                if let Err(bad) = frames.push(data.as_slice()) {
                    g.fail_call(
                        id,
                        bad.status(),
                        &msg::words(format_args!("{bad}")),
                        H2_INTERNAL,
                    );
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
                    Err(bad) => g.fail_call(
                        id,
                        bad.status(),
                        &msg::words(format_args!("{bad}")),
                        H2_INTERNAL,
                    ),
                }
                return;
            }
        }
    }
}

async fn deadline(shared: Arc<Shared>, id: u64, mut sleep: Pin<Box<dyn Sleep>>) {
    let expired = poll_fn(|cx| {
        {
            let mut g = shared.lock();
            match g.servers.get_mut(&id) {
                None => return Poll::Ready(false),
                Some(call) => keep(&mut call.watch, cx.waker()),
            }
        }
        sleep.as_mut().poll(cx).map(|()| true)
    })
    .await;
    if expired {
        shared.lock().expire(id);
    }
}

async fn run_call(
    shared: Arc<Shared>,
    id: u64,
    request: Request<ChanBody>,
    mut sleep: Pin<Box<dyn Sleep>>,
    max: usize,
) {
    let live = |waker: &Waker| shared.keep_dialled(id, waker);
    let sent = within(&mut sleep, unless_retired(live, send(&shared, id, request))).await;
    let response = match sent {
        None => return give_up(&shared, id, false),
        Some(None) => return,
        Some(Some(Err(DialErr::Retry(code)))) => {
            shared.lock().lose_dialled(id, code, RESET_NOT_PROCESSED);
            return;
        }
        Some(Some(Err(DialErr::Status(code, why)))) => {
            shared.lock().fail_dialled(id, false, code, &why);
            return;
        }
        Some(Some(Ok(response))) => response,
    };
    let (mut parts, body) = response.into_parts();
    let stated = parts.headers.contains_key(msg::GRPC_STATUS);
    if !stated {
        fixed_status(&mut parts.headers);
    }
    let is_grpc = parts
        .headers
        .get(http::header::CONTENT_TYPE)
        .is_some_and(|v| msg::is_grpc_content_type(v.as_bytes()));
    if !stated && parts.status != StatusCode::OK && (!is_grpc || body.is_end_stream()) {
        // Non-200 response without grpc-status (non-gRPC or already ended): map HTTP status to grpc-status.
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
        for name in [msg::GRPC_STATUS, msg::GRPC_MESSAGE, GRPC_STATUS_DETAILS] {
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
    let mut inflow = Inflow::new(&shared, id, body);
    let mut frames = FrameCheck::new(max);
    let mut non_grpc_body = false;
    let mut non_grpc_bytes = 0_usize;
    loop {
        let read = within(&mut sleep, unless_retired(live, inflow.next())).await;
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
                            inflow.discard(data_len);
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
                            break;
                        }
                        shared.lock().fail_dialled(
                            id,
                            true,
                            msg::INTERNAL,
                            "the answer's trailers carry no grpc-status",
                        );
                        break;
                    }
                    let end_bad = frames.end().err();
                    if non_grpc_body || end_bad.is_some() {
                        // Truncated or malformed body: keep non-OK peer status, but override bogus OK with INTERNAL.
                        let code = trailers
                            .get(msg::GRPC_STATUS)
                            .map_or(msg::UNKNOWN, |v| msg::parse_status(v.as_bytes()));
                        if code == msg::OK {
                            let (status, text): (u16, Cow<'static, str>) = match end_bad {
                                Some(bad) => (bad.status(), Cow::Owned(dial_bad_text(&bad))),
                                None => (
                                    msg::INTERNAL,
                                    Cow::Borrowed("the answer body is not a gRPC message"),
                                ),
                            };
                            shared.lock().fail_dialled(id, true, status, &text);
                            break;
                        }
                    }
                    fixed_status(&mut trailers);
                    finish_dialled_trailers(&shared, id, true, &trailers);
                    break;
                }
            },
            Some(Err(e)) => {
                match dial_failure(&e, true) {
                    DialErr::Retry(code) => {
                        shared.lock().lose_dialled(id, code, RESET_NOT_PROCESSED);
                    }
                    DialErr::Status(code, why) => {
                        shared.lock().fail_dialled(id, true, code, &why);
                    }
                }
                return;
            }
            None => {
                if let Some(code) = http_fallback {
                    let why = msg::words(format_args!("HTTP status {code}"));
                    let fallback = status_trailers(msg::status_of_http(code), &why);
                    finish_dialled_trailers(&shared, id, true, &fallback);
                    break;
                }
                let why = if frames.end().is_err() {
                    "the answer ended inside a message, with no grpc-status"
                } else {
                    "the answer ended without a grpc-status"
                };
                shared.lock().fail_dialled(id, true, msg::INTERNAL, why);
                break;
            }
        }
    }
    // The answer ended whole. Its deadline is over; what core still holds of its window is not.
    drop(sleep);
    inflow.settle().await;
}

/// Emits dialled trailers and ends the stream, failing with `INTERNAL` if encoding overflows `HeadBuf`.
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

fn give_up(shared: &Shared, id: u64, head_sent: bool) {
    shared
        .lock()
        .fail_dialled(id, head_sent, msg::DEADLINE_EXCEEDED, DEADLINE_TEXT);
}

async fn send(
    shared: &Shared,
    id: u64,
    request: Request<ChanBody>,
) -> Result<Response<Incoming>, DialErr> {
    let mut sender = poll_fn(|cx| shared.sender(id, cx))
        .await
        .map_err(|_| DialErr::Retry(H2_CANCEL))?;
    poll_fn(|cx| sender.poll_ready(cx))
        .await
        .map_err(|e| DialErr::Retry(reset_code(&e)))?;
    // Check liveness, submit to output tracker, and store response future under one lock so retirement cancels immediately.
    {
        let mut g = shared.lock();
        if !g.clients.contains_key(&id) {
            return Err(DialErr::Retry(H2_CANCEL));
        }
        g.out.submit(id);
        g.submitted.push_back(id);
        let answer: Answering = Box::pin(sender.send_request(request));
        if let Some(call) = g.clients.get_mut(&id) {
            call.answer = Some(answer);
        }
    }
    match poll_fn(|cx| poll_answer(shared, id, cx)).await {
        Some(answer) => answer.map_err(|e| dial_failure(&e, false)),
        None => Err(DialErr::Retry(H2_CANCEL)),
    }
}

/// Temporarily removes the response future to poll unlocked; if retired mid-poll, it drops here.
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
        if let Some(call) = shared.lock().clients.get_mut(&id) {
            call.answer = Some(answer);
        }
    }
    polled.map(Some)
}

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
        let session = session();
        let chan = drained_after_full(&session, 1);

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
    fn a_check_with_no_drain_hinted_visits_no_announced_stream() {
        let session = session();
        let chan = drained_after_full(&session, 1);
        session
            .shared
            .lock()
            .writable_hint
            .store(false, Ordering::Release);

        let mut room = Backlog::new();
        assert!(!session.writable(&mut room));
        assert!(room.is_empty(), "an unhinted check scanned the streams");
        assert!(chan.writable_ready(), "the announcement still stands");
    }

    #[test]
    fn a_retired_call_takes_its_announcement_with_it() {
        let session = session();
        let _chan = drained_after_full(&session, 1);
        let mut g = session.shared.lock();
        assert!(g.writable_ready());
        g.retire_dialled(1);
        assert!(g.announced.is_empty());
        assert!(!g.writable_ready());
    }

    #[test]
    fn take_payload_transfers_uniquely_owned_bytes_without_copy_and_copies_shared_fallback() {
        let mut unique_buf = bytes::BytesMut::with_capacity(64);
        unique_buf.extend_from_slice(b"unique-grpc-payload");
        let unique = unique_buf.freeze();
        let unique_ptr = unique.as_ptr();
        let mut taken = take_payload(unique);
        assert_eq!(taken.as_slice(), b"unique-grpc-payload");
        assert_eq!(
            taken.as_slice().as_ptr(),
            unique_ptr,
            "uniquely owned Bytes must transfer into InboundPayload without copying"
        );
        taken.consume(7);
        assert_eq!(taken.as_slice(), b"grpc-payload");
        taken.consume(taken.len());
        assert!(taken.is_empty());

        let mut shared_buf = bytes::BytesMut::with_capacity(64);
        shared_buf.extend_from_slice(b"shared-grpc-payload");
        let shared = shared_buf.freeze();
        let peer_ref = shared.clone();
        let shared_ptr = shared.as_ptr();
        let mut copied = take_payload(shared);
        assert_eq!(copied.as_slice(), b"shared-grpc-payload");
        assert_ne!(
            copied.as_slice().as_ptr(),
            shared_ptr,
            "shared Bytes must copy into SecureVec custody"
        );
        copied.consume(7);
        assert_eq!(copied.as_slice(), b"grpc-payload");
        assert_eq!(peer_ref.as_ref(), b"shared-grpc-payload");
    }

    #[test]
    fn far_status_header_matches_percent_encoded_far_status_text() {
        for code in 0..=20_u16 {
            let expected = msg::encode_status_message(msg::far_status_text(code).as_bytes());
            let got = msg::far_status_header(code)
                .map(|v| v.to_str().expect("ascii").to_owned())
                .unwrap_or_default();
            assert_eq!(got, expected, "mismatch for gRPC status {code}");
        }
    }
}

#[cfg(test)]
mod gate_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::task::Wake;

    #[derive(Default)]
    struct Woken(AtomicUsize);

    impl Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Calls 1, 2 and on, all parked at a gate core has filled.
    struct Line {
        shared: Shared,
        woken: Vec<Arc<Woken>>,
        chans: Vec<Chan>,
        bodies: Vec<ChanBody>,
    }

    impl Line {
        fn of(calls: usize) -> Self {
            let shared = Shared::new(MemIo::new().labels());
            shared.lock().held = INBOUND_HIGH_WATER;
            let chans: Vec<Chan> = (0..calls).map(|_| Chan::default()).collect();
            let mut line = Self {
                shared,
                woken: (0..calls).map(|_| Arc::default()).collect(),
                bodies: chans.iter().map(Chan::body).collect(),
                chans,
            };
            for call in 1..=calls {
                assert!(!line.read(call), "call {call} read past the bound");
            }
            line
        }

        /// Polls `call`'s read; true when it read a frame.
        fn read(&mut self, call: usize) -> bool {
            let waker = Waker::from(self.woken[call - 1].clone());
            let mut cx = Context::from_waker(&waker);
            let body = &mut self.bodies[call - 1];
            let read = self.shared.poll_frame(call as u64, body, &mut cx);
            matches!(read, Poll::Ready(Some(Ok(_))))
        }

        fn push(&self, call: usize, len: usize) {
            self.chans[call - 1].push(Frame::data(Bytes::from(vec![0_u8; len])));
        }

        /// Core took all but `room` bytes of the bound.
        fn drain_to(&self, room: usize) {
            let mut g = self.shared.lock();
            let held = INBOUND_HIGH_WATER - room;
            g.held = held;
            g.gate.open(held);
        }

        fn wakes(&self) -> Vec<usize> {
            self.woken
                .iter()
                .map(|woken| woken.0.load(Ordering::Acquire))
                .collect()
        }
    }

    #[test]
    fn a_drain_wakes_the_oldest_calls_the_freed_room_holds_and_no_more() {
        let line = Line::of(5);
        line.drain_to(0);
        assert_eq!(line.wakes(), [0, 0, 0, 0, 0]);
        line.drain_to(2 * GATE_SHARE);
        assert_eq!(line.wakes(), [1, 1, 0, 0, 0]);
        line.drain_to(2 * GATE_SHARE);
        assert_eq!(line.wakes(), [1, 1, 0, 0, 0], "their turns still stand");
        line.drain_to(2 * GATE_SHARE + 1);
        assert_eq!(line.wakes(), [1, 1, 1, 0, 0]);
    }

    #[test]
    fn a_chosen_call_with_nothing_to_read_hands_its_turn_on() {
        let mut line = Line::of(3);
        line.drain_to(1);
        assert_eq!(line.wakes(), [1, 0, 0]);
        assert!(!line.read(1));
        assert_eq!(line.wakes(), [1, 1, 0]);
        assert!(!line.read(2));
        assert_eq!(line.wakes(), [1, 1, 1]);
        assert!(!line.read(3));
        let g = line.shared.lock();
        assert_eq!(g.gate.chosen, 0);
        assert!(g.gate.calls.is_empty(), "nothing waits on core any more");
    }

    #[test]
    fn a_small_frame_hands_on_the_room_it_leaves_and_a_frame_that_fills_it_does_not() {
        let mut line = Line::of(3);
        line.push(1, 100);
        line.push(2, 100);
        line.drain_to(EVENT_COST + 100 + 1);
        assert_eq!(line.wakes(), [1, 0, 0]);
        assert!(line.read(1));
        assert_eq!(line.wakes(), [1, 1, 0], "one byte of room is left");
        // The first call's frame is queued now.
        line.shared.lock().held = INBOUND_HIGH_WATER - 1;
        assert!(line.read(2));
        assert_eq!(line.wakes(), [1, 1, 0], "no room is left");
        line.drain_to(1);
        assert_eq!(line.wakes(), [1, 1, 1]);
    }

    #[test]
    fn a_chosen_call_that_finds_the_room_gone_keeps_its_place() {
        let mut line = Line::of(2);
        line.drain_to(1);
        line.shared.lock().held = INBOUND_HIGH_WATER;
        assert!(!line.read(1));
        assert_eq!(line.wakes(), [1, 0]);
        line.drain_to(1);
        assert_eq!(line.wakes(), [2, 0], "the oldest call comes first again");
    }

    #[test]
    fn a_call_that_read_goes_behind_the_calls_still_waiting() {
        let mut line = Line::of(2);
        line.push(1, 1);
        line.push(1, 1);
        line.drain_to(1);
        assert!(line.read(1));
        line.shared.lock().held = INBOUND_HIGH_WATER;
        assert!(!line.read(1));
        line.drain_to(1);
        assert_eq!(line.wakes(), [1, 1]);
    }

    #[test]
    fn a_dialled_call_retired_in_its_turn_hands_it_on() {
        let mut line = Line::of(3);
        for id in [1, 2] {
            line.shared.lock().clients.insert(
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
        line.drain_to(1);
        assert_eq!(line.wakes(), [1, 0, 0]);
        line.shared.lock().retire_dialled(2);
        assert_eq!(line.wakes(), [1, 0, 0], "a waiting call had no turn");
        line.shared.lock().retire_dialled(1);
        assert_eq!(line.wakes(), [1, 0, 1]);
        assert!(!line.read(3));
        assert!(line.shared.lock().gate.calls.is_empty());
    }

    #[test]
    fn an_accepted_call_past_its_deadline_in_its_turn_hands_it_on() {
        let line = Line::of(2);
        line.shared.lock().servers.insert(
            1,
            Srv {
                chan: Chan::default(),
                content_type: HeaderValue::from_static(msg::CONTENT_TYPE),
                staged: None,
                committed: false,
                over: false,
                req_done: false,
                reply_done: false,
                frames: FrameCheck::new(1 << 20),
                deadline: None,
                watch: None,
                reader: None,
                trailers: None,
                wire: Some(1),
                sent: None,
            },
        );
        // The call's reset event takes some of the room.
        line.drain_to(EVENT_COST + 1);
        assert_eq!(line.wakes(), [1, 0]);
        let mut g = line.shared.lock();
        g.fail_call(1, msg::DEADLINE_EXCEEDED, DEADLINE_TEXT, H2_CANCEL);
        drop(g);
        assert_eq!(line.wakes(), [1, 1]);
        assert!(!line.shared.lock().gate.contains_key(&1));
    }

    #[test]
    fn no_call_waits_while_there_is_room_and_every_call_ends() {
        const CALLS: usize = 24;
        const FRAMES: usize = 40;
        let mut io = MemIo::new();
        let shared = Arc::new(Shared::new(io.labels()));
        let ended = Arc::new(AtomicUsize::new(0));
        let mut calls: Vec<(Chan, usize)> = Vec::new();
        for id in 1..=CALLS as u64 {
            let chan = Chan::default();
            let (shared, ended, mut body) = (shared.clone(), ended.clone(), chan.body());
            io.spawn(async move {
                while let Some(Ok(frame)) = shared.next_frame(id, &mut body).await {
                    let len = frame.data_ref().map_or(0, Bytes::len);
                    shared.lock().held += EVENT_COST + len;
                }
                ended.fetch_add(1, Ordering::AcqRel);
            });
            calls.push((chan, FRAMES));
        }
        // A fixed sequence, so a failure repeats.
        let mut seed = 7_u64;
        let mut pick = move |below: usize| {
            seed = seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (seed >> 33) as usize % below
        };
        let mut crowded = false;
        for round in 0.. {
            assert!(round < 10_000, "a call was left waiting");
            for (chan, left) in &mut calls {
                for _ in 0..pick(9).min(*left) {
                    chan.push(Frame::data(Bytes::from(vec![0_u8; 1 + pick(16_384)])));
                    *left -= 1;
                }
                if *left == 0 {
                    chan.end();
                }
            }
            while io.run(0, 64) == Ran::BudgetLeft {}
            let mut g = shared.lock();
            assert_eq!(g.gate.chosen, 0, "an idle session owes a turn");
            assert!(
                g.held < INBOUND_HIGH_WATER + GATE_SHARE,
                "{} bytes are held",
                g.held
            );
            if !g.gate.waiting.is_empty() {
                crowded = true;
                assert!(g.held >= INBOUND_HIGH_WATER, "a call waits beside room");
            }
            if ended.load(Ordering::Acquire) == CALLS {
                break;
            }
            g.held -= pick(g.held + 1);
            let held = g.held;
            g.gate.open(held);
        }
        assert!(crowded, "the bound was never reached");
    }
}
