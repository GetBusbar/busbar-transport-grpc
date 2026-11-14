// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TEST HOST: one door instance, its framing, and the sink every framer op writes into, over
//! whatever far end (`Far`) the test gives it.

use std::ffi::c_void;
use std::mem::size_of;
use std::sync::Arc;

use busbar_contract::abi::host::service::{SCHEME_PLAIN, SCHEME_SECURE};
use busbar_contract::abi::mechanism::call::{Blob, InHead, OutHead, Outcome};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, OpenIn, OpenOut};
use busbar_contract::abi::transport::check::{check_framer, check_framer_fields, check_head_slots};
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, EmitIn, FinishIn, FramePiece, FrameSpan, FramerOut, FramerSink,
    FramerYield, FramingIn, HeadSlots, IngestIn, Ops, RefuseIn, YIELD_MORE,
};

use super::{call, s, z};

pub const SEC: u64 = 1_000_000_000;

/// The sink's capacities: wire bytes, frame bytes, pieces.
#[derive(Clone, Copy)]
pub struct Caps(pub usize, pub usize, pub usize);
pub const ROOMY: Caps = Caps(64 * 1024, 64 * 1024, 64);

/// The far end a host's socket writes to.
pub trait Far {
    /// Send `bytes` toward the far end.
    fn send(&self, bytes: Vec<u8>);
}

/// One frame piece as the host read it out of its sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Got {
    pub stream: u64,
    pub bytes: Vec<u8>,
    pub flags: u16,
    pub code: u32,
    pub class: u8,
}

pub struct Host<S> {
    pub ops: &'static Ops,
    pub(crate) inst: *mut c_void,
    pub now: u64,
    pub framing: u64,
    pub sock: Option<Arc<S>>,
    pub wire_log: Vec<u8>,
    pub frame_log: Vec<u8>,
    pub got: Vec<Got>,
    /// What the last answered op yielded: whether to re-call it, and the deadline it asked for.
    pub(crate) yielded: FramerYield,
    caps: Caps,
    pub(crate) wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    heads: Vec<HeadSlots>,
    /// Each accepted stream's head words: (stream, method, target, authority).
    pub words: Vec<(u64, String, String, String)>,

    facts_text: String,
}

impl<S: Far> Host<S> {
    pub fn open(ops: &'static Ops, settings: &'static str, caps: Caps) -> Self {
        let mut i: OpenIn = z();
        i.settings = Blob::json(settings.as_bytes());
        let mut o: OpenOut = z();
        assert_eq!(
            // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
            // and the door instance for this synchronous call; the selected slot and index agree.
            unsafe {
                call(
                    ops.head.open,
                    std::ptr::null_mut(),
                    &mut i,
                    &mut o,
                    life::OPEN,
                )
            },
            Outcome::Ready
        );
        Self {
            ops,
            inst: o.instance,
            now: 7 * SEC,
            framing: 0,
            sock: None,
            wire_log: Vec::new(),
            frame_log: Vec::new(),
            got: Vec::new(),
            yielded: z(),
            caps,
            wire: vec![0; caps.0.max(4096)],
            frame: vec![0; caps.1],
            pieces: vec![z(); caps.2],
            heads: vec![HeadSlots::default(); 4],
            words: Vec::new(),
            facts_text: String::new(),
        }
    }

    pub(crate) fn sink(&mut self) -> FramerSink {
        FramerSink {
            wire: self.wire.as_mut_ptr(),
            wire_cap: self.caps.0,
            frame: self.frame.as_mut_ptr(),
            frame_cap: self.caps.1,
            pieces: self.pieces.as_mut_ptr(),
            pieces_cap: self.caps.2,
            now_monotonic_ns: self.now,
            now_unix_ns: 1_790_000_000 * SEC + self.now,
            heads: self.heads.as_mut_ptr(),
            heads_cap: self.heads.len(),
        }
    }

    /// Take an op's answer: judge it by the kind's own check, send its wire bytes, keep its pieces.
    pub(crate) fn take(&mut self, outcome: Outcome, o: &FramerOut) -> Outcome {
        let n = o.yielded.pieces_len as usize;
        check_framer(
            outcome,
            o,
            &self.pieces[..n],
            self.caps.0 as u64,
            self.caps.1 as u64,
            self.caps.2 as u64,
        )
        .expect("the answer passes the kind's check");
        if outcome != Outcome::Ready {
            return outcome;
        }
        let frame = &self.frame[..o.yielded.frame_len as usize];
        check_framer_fields(&self.pieces[..n], frame).expect("no pseudo-field in a field block");
        check_head_slots(o, &self.heads, self.heads.len() as u64).expect("the head slots pass");
        let text = |s: FrameSpan| {
            String::from_utf8_lossy(&frame[s.offset as usize..(s.offset + s.len) as usize])
                .into_owned()
        };
        for h in &self.heads[..o.yielded.heads_len as usize] {
            self.words
                .push((h.stream, text(h.method), text(h.target), text(h.authority)));
        }
        let w = self.wire[..o.yielded.wire_len as usize].to_vec();
        if !w.is_empty() {
            self.wire_log.extend_from_slice(&w);
            if let Some(sock) = &self.sock {
                sock.send(w);
            }
        }
        for p in &self.pieces[..n] {
            let bytes = self.frame[p.offset as usize..(p.offset + p.len) as usize].to_vec();
            self.frame_log.extend_from_slice(&bytes);
            self.got.push(Got {
                stream: p.stream,
                bytes,
                flags: p.flags,
                code: p.code,
                class: p.status_class,
            });
        }
        self.yielded = o.yielded;
        outcome
    }

    /// Re-call a framing op that answered `YIELD_MORE`, with NO new bytes, until it stops.
    pub(crate) fn drain(&mut self, index: u32, stream: u64) -> Outcome {
        let mut calls = 0_u32;
        while self.yielded.flags & YIELD_MORE != 0 {
            calls += 1;
            assert!(calls < 100_000, "a YIELD_MORE re-call never ran dry");
            let mut o: FramerOut = z();
            let r = match index {
                slot::EMIT => {
                    let mut i: EmitIn = z();
                    i.framing = self.framing;
                    i.stream = stream;
                    i.sink = self.sink();
                    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
                    // and the door instance for this synchronous call; the selected slot and index agree.
                    unsafe { call(self.ops.emit, self.inst, &mut i, &mut o, index) }
                }
                slot::REFUSE => {
                    let mut i: RefuseIn = z();
                    i.framing = self.framing;
                    i.stream = stream;
                    i.has_stream = 1;
                    i.sink = self.sink();
                    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
                    // and the door instance for this synchronous call; the selected slot and index agree.
                    unsafe { call(self.ops.refuse, self.inst, &mut i, &mut o, index) }
                }
                slot::INGEST => {
                    let mut i: IngestIn = z();
                    i.framing = self.framing;
                    i.sink = self.sink();
                    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
                    // and the door instance for this synchronous call; the selected slot and index agree.
                    unsafe { call(self.ops.ingest, self.inst, &mut i, &mut o, index) }
                }
                slot::FINISH => {
                    let mut i: FinishIn = z();
                    i.framing = self.framing;
                    i.sink = self.sink();
                    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
                    // and the door instance for this synchronous call; the selected slot and index agree.
                    unsafe { call(self.ops.finish, self.inst, &mut i, &mut o, index) }
                }
                _ => {
                    let mut i: FramingIn = z();
                    i.framing = self.framing;
                    i.sink = self.sink();
                    // Begin's remaining initial fields drain through Timer, as the connector does.
                    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
                    // and the door instance for this synchronous call; the selected slot and index agree.
                    unsafe { call(self.ops.timer, self.inst, &mut i, &mut o, slot::TIMER) }
                }
            };
            if self.take(r, &o) != Outcome::Ready {
                return r;
            }
        }
        Outcome::Ready
    }

    /// `begin` on `side`, over `sock`, with `agreed` the protocol connection security agreed.
    pub fn begin(&mut self, side: u32, target: &str, agreed: &str, sock: Option<Arc<S>>) {
        assert_eq!(
            self.try_begin(side, target, agreed, sock),
            Outcome::Ready,
            "begin"
        );
    }

    /// `begin`, answering its outcome.
    pub fn try_begin(
        &mut self,
        side: u32,
        target: &str,
        agreed: &str,
        sock: Option<Arc<S>>,
    ) -> Outcome {
        self.sock = sock;
        agreed.clone_into(&mut self.facts_text);
        let mut facts: ConnFacts = z();
        facts.size = size_of::<ConnFacts>() as u32;
        if !agreed.is_empty() {
            facts.agreed_protocol = s(&self.facts_text);
        }
        let mut i: BeginIn = z();
        i.side = side;
        i.scheme = if target.starts_with("https://") {
            SCHEME_SECURE
        } else {
            SCHEME_PLAIN
        };
        i.target = s(target);
        i.facts = &facts;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.begin, self.inst, &mut i, &mut o, slot::BEGIN) };
        self.framing = o.framing;
        if self.take(r, &o) != Outcome::Ready {
            return r;
        }
        self.drain(slot::TIMER, 0)
    }

    pub fn close(self) {
        let mut i: InHead = z();
        let mut o: OutHead = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        unsafe { call(self.ops.head.close, self.inst, &mut i, &mut o, life::CLOSE) };
    }
}
