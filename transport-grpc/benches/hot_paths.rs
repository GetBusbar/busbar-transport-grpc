// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DOOR'S HOT PATHS, MEASURED THROUGH ITS OWN TABLE (`cargo bench --bench hot_paths`).
//!
//! A dialled framing and an accepted framing on one open instance are wired back to back: each
//! op's wire bytes are the other side's next `ingest`, so one iteration is a whole unary call over
//! HTTP/2 (the dial's request, the accept's head and messages, its answer and trailers, the dial's
//! answer pieces), with no socket and no runtime. The one-stream framing (`SIDE_ACCEPT_STREAM`)
//! and `encode` are measured the same way.
//!
//! For each case it prints allocations, allocated bytes and thread CPU nanoseconds per iteration
//! (the least of several runs), the numbers that stay stable on a shared machine. A counting
//! global allocator lives in this bench binary only. Run one case with an argument naming it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::ffi::c_void;
use std::mem::{size_of, zeroed};
use std::sync::atomic::{AtomicU64, Ordering};

use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Field, InHead, Op, OutHead, Outcome};
use busbar_contract::abi::mechanism::door::Door;
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut, ReleaseIn};
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, EncodeIn, FinishIn, FramePiece, FramerOut, FramerSink, FramingIn,
    HeadSlots, IngestIn, LocateIn, LocateOut, Ops, RefuseIn, PIECE_END, SIDE_ACCEPT,
    SIDE_ACCEPT_STREAM, SIDE_DIAL, YIELD_MORE,
};

struct Counting;

static ALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);
/// Bytes allocated and not yet freed: what a connection pair holds between calls.
static LIVE: AtomicU64 = AtomicU64::new(0);

// SAFETY: every call forwards to the system allocator unchanged; the counters are side data.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        site(l.size());
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded as the caller stated it.
        unsafe { System.alloc(l) }
    }
    unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(l.size() as u64, Ordering::Relaxed);
        LIVE.fetch_add(l.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded as the caller stated it.
        unsafe { System.alloc_zeroed(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        LIVE.fetch_sub(l.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded as the caller stated it.
        unsafe { System.dealloc(p, l) }
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::Relaxed);
        site(n);
        BYTES.fetch_add(n as u64, Ordering::Relaxed);
        LIVE.fetch_add(n as u64, Ordering::Relaxed);
        LIVE.fetch_sub(l.size() as u64, Ordering::Relaxed);
        // SAFETY: forwarded as the caller stated it.
        unsafe { System.realloc(p, l, n) }
    }
}

/// `BUSBAR_BENCH_SITES=1`: one iteration after the runs records where each allocation came from.
static RECORD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static SITES: std::sync::Mutex<Vec<(usize, String)>> = std::sync::Mutex::new(Vec::new());

fn site(size: usize) {
    if RECORD.swap(false, Ordering::Relaxed) {
        let bt = std::backtrace::Backtrace::force_capture().to_string();
        let frames: Vec<&str> = bt
            .lines()
            .filter(|l| !l.trim_start().starts_with("at "))
            .map(|l| l.split_once(": ").map_or(l, |(_, f)| f))
            .skip_while(|f| !f.contains("hot_paths::site"))
            .skip(1)
            .filter(|f| {
                f.contains("::")
                    && !f.contains("Counting")
                    && !f.starts_with("alloc::")
                    && !f.starts_with("<alloc::")
                    && !f.starts_with("core::")
                    && !f.starts_with("<core::")
                    && !f.starts_with("__rust")
                    && ![
                        "try_allocate_in",
                        "with_capacity",
                        "grow_",
                        "do_reserve",
                        "reserve",
                        "new<",
                        "new_uninit",
                        "allocate",
                        "shrink",
                        "pin<",
                        "from_iter",
                        "extend",
                        "to_vec",
                        "copy_from_slice",
                        "spec_",
                        "push",
                        "clone",
                    ]
                    .iter()
                    .any(|generic| f.starts_with(generic))
            })
            .take(3)
            .collect();
        SITES.lock().unwrap().push((size, frames.join(" <- ")));
        RECORD.store(true, Ordering::Relaxed);
    }
}

#[global_allocator]
static GLOBAL: Counting = Counting;

#[repr(C)]
struct Timespec {
    sec: i64,
    nsec: i64,
}

extern "C" {
    fn clock_gettime(clock: i32, ts: *mut Timespec) -> i32;
}

#[cfg(target_os = "macos")]
const THREAD_CPU: i32 = 16;
#[cfg(not(target_os = "macos"))]
const THREAD_CPU: i32 = 3;

fn thread_cpu_ns() -> u64 {
    let mut ts = Timespec { sec: 0, nsec: 0 };
    // SAFETY: a valid out-pointer for this call alone.
    unsafe { clock_gettime(THREAD_CPU, &mut ts) };
    (ts.sec as u64) * 1_000_000_000 + ts.nsec as u64
}

fn z<T>() -> T {
    // SAFETY: every `in`/`out` here is plain C data; all-zero is a valid value of each.
    unsafe { zeroed() }
}

fn s(text: &str) -> AbiStr {
    // SAFETY: the bench's own text, live for every call it is passed to.
    unsafe { AbiStr::from_raw_parts(text.as_ptr(), text.len()) }
}

/// # Safety
/// `I`/`O` are the slot's own frames, live for the call; `inst` is this door's instance.
unsafe fn call<I, O>(
    op: Option<Op>,
    inst: *mut c_void,
    i: &mut I,
    o: &mut O,
    index: u32,
) -> Outcome {
    let a0 = ALLOCS.load(Ordering::Relaxed);
    // SAFETY: `I` leads with an `InHead`, `O` with an `OutHead`.
    let r = unsafe {
        let ih = std::ptr::from_mut(i).cast::<InHead>();
        (*ih).size = size_of::<I>() as u32;
        (*ih).op = index;
        let oh = std::ptr::from_mut(o).cast::<OutHead>();
        (*oh).size = size_of::<O>() as u32;
        (op.expect("every slot is filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
        .outcome()
    };
    let side = SIDE.load(Ordering::Relaxed) as usize;
    BY_OP[side * 32 + index as usize % 32]
        .fetch_add(ALLOCS.load(Ordering::Relaxed) - a0, Ordering::Relaxed);
    r
}

/// Which host side is calling (0 dial, 1 accept, 2 other), for the per-op allocation table.
static SIDE: AtomicU64 = AtomicU64::new(2);
static BY_OP: [AtomicU64; 96] = [const { AtomicU64::new(0) }; 96];

fn by_op_report(iters: u64) {
    if std::env::var_os("BUSBAR_BENCH_BY_OP").is_none() {
        return;
    }
    for (k, n) in BY_OP.iter().enumerate() {
        let n = n.swap(0, Ordering::Relaxed);
        if n != 0 {
            println!(
                "    side {} slot {:>2}: {:>7} allocs/op",
                k / 32,
                k % 32,
                n / iters
            );
        }
    }
}

fn ops() -> &'static Ops {
    // Taken as an `unsafe` fn pointer so the call reads the same whether the contract's door is
    // declared safe or `unsafe`.
    let door: unsafe extern "C" fn() -> &'static Door = busbar_transport_grpc::door;
    // SAFETY: `door()` answers the `'static` door of this crate.
    let d = unsafe { door() };
    // SAFETY: the door's `'static` table.
    unsafe { &*(*d).ops().cast::<Ops>() }
}

fn open(ops: &'static Ops) -> *mut c_void {
    let mut i: OpenIn = z();
    i.settings = Blob::json(b"{}");
    let mut o: OpenOut = z();
    // SAFETY: the lifecycle open frames, no instance yet.
    let r = unsafe {
        call(
            ops.head.open,
            std::ptr::null_mut(),
            &mut i,
            &mut o,
            life::OPEN,
        )
    };
    assert_eq!(r, Outcome::Ready, "open");
    o.instance
}

/// One host side of a framing: its sink buffers, reused every call, and what it owes the peer.
struct End {
    ops: &'static Ops,
    inst: *mut c_void,
    framing: u64,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    heads: Vec<HeadSlots>,
    /// Wire bytes the peer has not ingested yet.
    to_peer: Vec<u8>,
    /// The last accepted stream a head piece named.
    last_head: u64,
    /// Streams whose end piece arrived.
    ended: u64,
    pieces_seen: u64,
    more: bool,
    now: u64,
    side: u64,
}

const WIRE: usize = 64 * 1024;

impl End {
    fn new(ops: &'static Ops, inst: *mut c_void) -> Self {
        Self {
            ops,
            inst,
            framing: 0,
            wire: vec![0; WIRE],
            frame: vec![0; WIRE],
            pieces: vec![z(); 64],
            heads: vec![HeadSlots::default(); 4],
            to_peer: Vec::with_capacity(1 << 20),
            last_head: 0,
            ended: 0,
            pieces_seen: 0,
            more: false,
            now: 7_000_000_000,
            side: 2,
        }
    }

    fn sink(&mut self) -> FramerSink {
        SIDE.store(self.side, Ordering::Relaxed);
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: self.wire.len(),
            frame: self.frame.as_mut_ptr(),
            frame_cap: self.frame.len(),
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: self.pieces.len(),
            now_monotonic_ns: self.now,
            now_unix_ns: 1_790_000_000_000_000_000 + self.now,
            heads: self.heads.as_mut_ptr(),
            heads_cap: self.heads.len(),
        }
    }

    fn take(&mut self, r: Outcome, o: &FramerOut) {
        assert_eq!(r, Outcome::Ready, "an op failed");
        if o.head.lease != 0 {
            // As a host does once it has read the answer: hand its lease back.
            let mut i: ReleaseIn = z();
            i.lease = o.head.lease;
            let mut out: OutHead = z();
            // SAFETY: the release frames on this instance, for a lease it handed out.
            let r = unsafe {
                call(
                    self.ops.head.release,
                    self.inst,
                    &mut i,
                    &mut out,
                    life::RELEASE,
                )
            };
            assert_eq!(r, Outcome::Ready, "release");
        }
        let y = o.yielded;
        self.to_peer
            .extend_from_slice(&self.wire[..y.wire_len as usize]);
        for p in &self.pieces[..y.pieces_len as usize] {
            self.pieces_seen += 1;
            if p.flags & PIECE_END != 0 {
                self.ended += 1;
            }
        }
        for h in &self.heads[..y.heads_len as usize] {
            self.last_head = h.stream;
        }
        self.more = y.flags & YIELD_MORE != 0;
    }

    fn begin(&mut self, side: u32, target: &str) {
        let mut i: BeginIn = z();
        i.side = side;
        i.target = s(target);
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: the begin frames on this instance.
        let r = unsafe { call(self.ops.begin, self.inst, &mut i, &mut o, slot::BEGIN) };
        self.framing = o.framing;
        self.take(r, &o);
        self.drain_timer();
    }

    fn begin_stream(&mut self, fields: &[Field]) {
        let mut i: BeginIn = z();
        i.side = SIDE_ACCEPT_STREAM;
        i.target = s("/t.T/Unary");
        i.fields = fields.as_ptr();
        i.fields_len = fields.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: the begin frames on this instance.
        let r = unsafe { call(self.ops.begin, self.inst, &mut i, &mut o, slot::BEGIN) };
        self.framing = o.framing;
        self.take(r, &o);
        self.drain_timer();
    }

    fn drain_timer(&mut self) {
        while self.more {
            let mut i: FramingIn = z();
            i.framing = self.framing;
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: the timer frames on this instance.
            let r = unsafe { call(self.ops.timer, self.inst, &mut i, &mut o, slot::TIMER) };
            self.take(r, &o);
        }
    }

    fn ingest(&mut self, bytes: &[u8], end: bool) {
        let mut first = true;
        loop {
            let mut i: IngestIn = z();
            i.framing = self.framing;
            if first {
                i.bytes = bytes.as_ptr();
                i.len = bytes.len();
                i.end = u32::from(end);
            }
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: the ingest frames on this instance; `bytes` live for the call.
            let r = unsafe { call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST) };
            self.take(r, &o);
            first = false;
            if !self.more {
                return;
            }
        }
    }

    fn emit(&mut self, stream: u64, bytes: &[u8], end: bool) {
        let mut first = true;
        loop {
            let mut i: EmitIn = z();
            i.framing = self.framing;
            i.stream = stream;
            if first {
                i.bytes = bytes.as_ptr();
                i.len = bytes.len();
                i.end_of_frame = u32::from(end);
            }
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: the emit frames on this instance; `bytes` live for the call.
            let r = unsafe { call(self.ops.emit, self.inst, &mut i, &mut o, slot::EMIT) };
            self.take(r, &o);
            first = false;
            if !self.more {
                return;
            }
        }
    }

    fn refuse(&mut self, stream: u64, bytes: &[u8]) {
        let mut first = true;
        loop {
            let mut i: RefuseIn = z();
            i.framing = self.framing;
            i.stream = stream;
            i.has_stream = 1;
            if first {
                i.bytes = bytes.as_ptr();
                i.len = bytes.len();
            }
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: the refuse frames on this instance; `bytes` live for the call.
            let r = unsafe { call(self.ops.refuse, self.inst, &mut i, &mut o, slot::REFUSE) };
            self.take(r, &o);
            first = false;
            if !self.more {
                return;
            }
        }
    }

    fn finish(&mut self) {
        loop {
            let mut i: FinishIn = z();
            i.framing = self.framing;
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: the finish frames on this instance.
            let r = unsafe { call(self.ops.finish, self.inst, &mut i, &mut o, slot::FINISH) };
            self.take(r, &o);
            if !self.more {
                return;
            }
        }
    }

    fn locate(&mut self, target: &str, bufs: &mut [Vec<u8>; 4]) {
        let mut i: LocateIn = z();
        i.target = s(target);
        let [a, n, p, d] = bufs;
        (i.authority_buf, i.authority_cap) = (a.as_mut_ptr(), a.len());
        (i.name_buf, i.name_cap) = (n.as_mut_ptr(), n.len());
        (i.alpn_buf, i.alpn_cap) = (p.as_mut_ptr(), p.len());
        (i.defaults_buf, i.defaults_cap) = (d.as_mut_ptr(), d.len());
        let mut o: LocateOut = z();
        // SAFETY: the locate frames on this instance; every lent buffer lives for the call.
        let r = unsafe { call(self.ops.locate, self.inst, &mut i, &mut o, slot::LOCATE) };
        assert_eq!(r, Outcome::Ready, "locate");
        std::hint::black_box(o.authority_written);
    }

    fn encode(&mut self, path: &str, fields: &[Field], body: &[u8]) -> usize {
        let mut i: EncodeIn = z();
        i.target = s(path);
        i.fields = fields.as_ptr();
        i.fields_len = fields.len();
        i.body = body.as_ptr();
        i.body_len = body.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: the encode frames on this instance; every lent range lives for the call.
        let r = unsafe { call(self.ops.encode, self.inst, &mut i, &mut o, slot::ENCODE) };
        assert_eq!(r, Outcome::Ready, "encode");
        o.yielded.wire_len as usize
    }
}

/// Carry each side's owed wire bytes to the other until neither owes any.
fn shuttle(dial: &mut End, accept: &mut End, carry: &mut Vec<u8>) {
    loop {
        let mut moved = false;
        if !dial.to_peer.is_empty() {
            std::mem::swap(carry, &mut dial.to_peer);
            accept.ingest(carry, false);
            carry.clear();
            moved = true;
        }
        if !accept.to_peer.is_empty() {
            std::mem::swap(carry, &mut accept.to_peer);
            dial.ingest(carry, false);
            carry.clear();
            moved = true;
        }
        if !moved {
            return;
        }
    }
}

fn lpm(payload: &[u8]) -> Vec<u8> {
    let mut v = vec![0];
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    v
}

/// A connection pair's unary call: `req`/`resp` payload sizes.
struct Unary {
    dial: End,
    accept: End,
    carry: Vec<u8>,
    request: Vec<u8>,
    answer: Vec<u8>,
    stream: u64,
}

impl Unary {
    fn new(req: usize, resp: usize) -> Self {
        let ops = ops();
        let inst = open(ops);
        let mut dial = End::new(ops, inst);
        let mut accept = End::new(ops, inst);
        dial.side = 0;
        accept.side = 1;
        accept.begin(SIDE_ACCEPT, "");
        dial.begin(SIDE_DIAL, "http://door.test:50051");
        let fields = [
            Field {
                name: s("content-type"),
                value: s("application/grpc"),
            },
            Field {
                name: s("te"),
                value: s("trailers"),
            },
            Field {
                name: s("x-request-id"),
                value: s("0123456789abcdef"),
            },
            Field {
                name: s("authorization"),
                value: s("Bearer abcdefghijklmnopqrstuvwxyz0123456789"),
            },
        ];
        let body = vec![b'q'; req];
        let mut scratch = End::new(ops, inst);
        scratch.wire = vec![0; req + 4096];
        let n = scratch.encode("/t.T/Unary", &fields, &body);
        let request = scratch.wire[..n].to_vec();
        let mut answer = b"x-answer: yes\r\n\r\n".to_vec();
        answer.extend_from_slice(&lpm(&vec![b'r'; resp]));
        let mut u = Self {
            dial,
            accept,
            carry: Vec::with_capacity(1 << 20),
            request,
            answer,
            stream: 0,
        };
        let mut c = std::mem::take(&mut u.carry);
        shuttle(&mut u.dial, &mut u.accept, &mut c);
        u.carry = c;
        u
    }

    fn once(&mut self) {
        self.stream += 1;
        let ended = self.dial.ended;
        let req = std::mem::take(&mut self.request);
        self.dial.emit(self.stream, &req, true);
        self.request = req;
        let mut c = std::mem::take(&mut self.carry);
        shuttle(&mut self.dial, &mut self.accept, &mut c);
        let id = self.accept.last_head;
        let answer = std::mem::take(&mut self.answer);
        self.accept.emit(id, &answer, true);
        self.answer = answer;
        self.accept.refuse(id, b"grpc-status: 0\r\n");
        shuttle(&mut self.dial, &mut self.accept, &mut c);
        self.carry = c;
        assert_eq!(self.dial.ended, ended + 1, "the dialled call ended");
    }
}

/// One `SIDE_ACCEPT_STREAM` call: begin, ingest the body, emit the reply, finish.
struct OneStream {
    end: End,
    fields: Vec<(String, String)>,
    body: Vec<u8>,
    reply: Vec<u8>,
}

impl OneStream {
    fn new(req: usize, resp: usize) -> Self {
        let ops = ops();
        let inst = open(ops);
        Self {
            end: End::new(ops, inst),
            fields: vec![
                (":method".into(), "POST".into()),
                ("content-type".into(), "application/grpc".into()),
                ("grpc-timeout".into(), "10S".into()),
                ("x-request-id".into(), "0123456789abcdef".into()),
            ],
            body: lpm(&vec![b'q'; req]),
            reply: vec![b'r'; resp],
        }
    }

    fn once(&mut self) {
        let lent: [Field; 4] = std::array::from_fn(|k| Field {
            name: s(&self.fields[k].0),
            value: s(&self.fields[k].1),
        });
        self.end.begin_stream(&lent);
        let body = std::mem::take(&mut self.body);
        self.end.ingest(&body, true);
        self.body = body;
        let reply = std::mem::take(&mut self.reply);
        self.end.emit(1, &reply, true);
        self.reply = reply;
        self.end.finish();
        self.end.to_peer.clear();
    }
}

struct Encode {
    end: End,
    body: Vec<u8>,
}

impl Encode {
    fn once(&mut self) {
        let fields = [
            Field {
                name: s("content-type"),
                value: s("application/grpc"),
            },
            Field {
                name: s("x-request-id"),
                value: s("0123456789abcdef"),
            },
            Field {
                name: s("authorization"),
                value: s("Bearer abcdefghijklmnopqrstuvwxyz0123456789"),
            },
        ];
        let body = std::mem::take(&mut self.body);
        std::hint::black_box(self.end.encode("/t.T/Unary", &fields, &body));
        self.body = body;
    }
}

fn measure(name: &str, iters: u64, mut f: impl FnMut()) {
    // `BUSBAR_BENCH_SCALE=<n>` runs each case n times longer (for a profiler's samples).
    let scale = std::env::var("BUSBAR_BENCH_SCALE")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(1);
    let iters = iters * scale;
    for _ in 0..iters.min(200) {
        f();
    }
    for k in &BY_OP {
        k.store(0, Ordering::Relaxed);
    }
    let mut best = u64::MAX;
    let (mut allocs, mut bytes) = (0, 0);
    for _ in 0..7 {
        let (a0, b0) = (
            ALLOCS.load(Ordering::Relaxed),
            BYTES.load(Ordering::Relaxed),
        );
        let t0 = thread_cpu_ns();
        for _ in 0..iters {
            f();
        }
        let t = thread_cpu_ns() - t0;
        allocs = (ALLOCS.load(Ordering::Relaxed) - a0) / iters;
        bytes = (BYTES.load(Ordering::Relaxed) - b0) / iters;
        best = best.min(t / iters);
    }
    println!("{name:<28} allocs/op {allocs:>6}  bytes/op {bytes:>9}  cpu ns/op {best:>9}");
    by_op_report(iters * 7);
    if std::env::var_os("BUSBAR_BENCH_SITES").is_some() {
        RECORD.store(true, Ordering::Relaxed);
        f();
        RECORD.store(false, Ordering::Relaxed);
        for (size, at) in SITES.lock().unwrap().drain(..) {
            println!("    {size:>7} B  {at}");
        }
    }
}

fn main() {
    let only: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let want = |n: &str| only.is_empty() || only.iter().any(|o| n.contains(o.as_str()));
    let cases: [(&str, usize, usize, u64); 3] = [
        ("unary_small", 256, 1024, 2000),
        ("unary_16k", 16 * 1024, 16 * 1024, 500),
        ("unary_256k", 256 * 1024, 256 * 1024, 40),
    ];
    for (name, req, resp, iters) in cases {
        if want(name) {
            let before = LIVE.load(Ordering::Relaxed);
            let mut u = Unary::new(req, resp);
            let opened = LIVE.load(Ordering::Relaxed) - before;
            measure(name, iters, || u.once());
            // Back to idle: what the pair holds after its calls, beside what it held opened.
            let after = LIVE.load(Ordering::Relaxed) - before;
            println!("    held: opened {opened} B, after the calls {after} B");
        }
    }
    for (name, req, resp, iters) in [
        ("stream_small", 256, 1024, 4000),
        ("stream_64k", 64 * 1024, 64 * 1024, 200),
    ] {
        if want(name) {
            let mut c = OneStream::new(req, resp);
            measure(name, iters, || c.once());
        }
    }
    if want("locate") {
        let ops = ops();
        let inst = open(ops);
        let mut e = End::new(ops, inst);
        let mut bufs = [vec![0; 256], vec![0; 256], vec![0; 64], vec![0; 256]];
        measure("locate", 20000, || {
            e.locate("https://upstream.example:8443", &mut bufs)
        });
    }
    if want("encode") {
        let ops = ops();
        let inst = open(ops);
        let mut e = Encode {
            end: End::new(ops, inst),
            body: vec![b'q'; 256],
        };
        measure("encode_256", 20000, || e.once());
    }
}
