// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `door.rs`'s support: the shared core (`mod.rs`), the dropped-in door, the test host with its
//! ingest and its tonic peer, plus the ops and readings only the door's conformance drives.

use std::ffi::c_void;
use std::sync::Arc;

use busbar_contract::abi::host::service::SCHEME_PLAIN;
use busbar_contract::abi::mechanism::call::Span;
use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Field, Op, OutHead, Outcome};
use busbar_contract::abi::mechanism::lifecycle::{slot as life, RefreshIn, ValidateIn};
use busbar_contract::abi::transport::check::check_locate;
use busbar_contract::abi::transport::{
    slot, BeginIn, EmitIn, FinishIn, FramerOut, FramingIn, LocateIn, LocateOut, Ops,
    SIDE_ACCEPT_STREAM, YIELD_HAS_DEADLINE,
};

#[path = "mod.rs"]
mod base;
pub use base::*;

#[path = "cdylib.rs"]
mod cdylib;
pub use cdylib::*;

#[path = "host.rs"]
mod host;
pub use host::*;

#[path = "ingest.rs"]
mod ingest;

#[path = "peer.rs"]
mod peer;
pub use peer::*;

/// The host this test drives, over the socket its tonic peer bridges.
pub type Host = host::Host<Socket>;

/// Small enough that every answer overflows, so every op is re-called with `YIELD_MORE`.
pub const TIGHT: Caps = Caps(7, 5, 1);

/// An `AbiStr` the door wrote, as text.
pub fn text(t: AbiStr) -> String {
    if t.len == 0 {
        return String::new();
    }
    // SAFETY: the door's string, live for the call.
    String::from_utf8(unsafe { t.bytes() }.to_vec()).expect("UTF-8")
}

/// `validate` of `ops` over `json`: its outcome and the text it wrote into the lent reason buffer.
pub fn validate(ops: &'static Ops, json: &'static str) -> (Outcome, String) {
    let mut reason = [0_u8; 256];
    let mut i: ValidateIn = z();
    i.settings = Blob::json(json.as_bytes());
    i.err_buf = reason.as_mut_ptr();
    i.err_cap = reason.len();
    let mut o: OutHead = z();
    // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
    // and the door instance for this synchronous call; the selected slot and index agree.
    let r = unsafe {
        call(
            ops.head.validate,
            std::ptr::null_mut(),
            &mut i,
            &mut o,
            life::VALIDATE,
        )
    };
    (r, text(o.error))
}

impl Host {
    /// `refresh` the instance with `settings`: its outcome and its text.
    pub fn refresh(&mut self, settings: &'static str) -> (Outcome, String) {
        let mut i: RefreshIn = z();
        i.generation = 2;
        i.settings = Blob::json(settings.as_bytes());
        let mut o: OutHead = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe {
            call(
                self.ops.head.refresh,
                self.inst,
                &mut i,
                &mut o,
                life::REFRESH,
            )
        };
        (r, text(o.error))
    }

    /// `locate` as the connector asks it for an ACCEPTING listener (`LocateIn::accept`, an empty
    /// target: a listener names no far end), judged by the kind's own check.
    pub fn locate_listener(&mut self) -> Result<Located, Outcome> {
        self.locate_as("", true)
    }

    /// `locate` with the buffers lent at the given sizes (`authority`, `name`, `alpn`, `defaults`),
    /// as a host with less room does, judged by the kind's own check: its outcome, its `out`, and
    /// its text.
    pub fn locate_lent(
        &mut self,
        target: &str,
        accept: bool,
        caps: [usize; 4],
    ) -> (Outcome, LocateOut, String) {
        let [mut a, mut n, mut p, mut d] = caps.map(|c| vec![0_u8; c]);
        let mut i: LocateIn = z();
        i.target = s(target);
        i.accept = u32::from(accept);
        (i.authority_buf, i.authority_cap) = (a.as_mut_ptr(), a.len());
        (i.name_buf, i.name_cap) = (n.as_mut_ptr(), n.len());
        (i.alpn_buf, i.alpn_cap) = (p.as_mut_ptr(), p.len());
        (i.defaults_buf, i.defaults_cap) = (d.as_mut_ptr(), d.len());
        let mut o: LocateOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.locate, self.inst, &mut i, &mut o, slot::LOCATE) };
        let offer = p[..(o.alpn_written as usize).min(p.len())].to_vec();
        check_locate(
            r,
            &o,
            caps[0] as u64,
            caps[1] as u64,
            caps[2] as u64,
            &offer,
            caps[3] as u64,
        )
        .expect("locate passes the kind's check");
        (r, o, text(o.head.error))
    }

    /// `begin` ONE STREAM (`SIDE_ACCEPT_STREAM`) at `target` with its head `fields`.
    pub fn begin_stream(&mut self, target: &str, fields: &[(&str, &str)]) -> Outcome {
        let lent: Vec<Field> = fields
            .iter()
            .map(|(n, v)| Field {
                name: s(n),
                value: s(v),
            })
            .collect();
        let mut i: BeginIn = z();
        i.side = SIDE_ACCEPT_STREAM;
        i.scheme = SCHEME_PLAIN;
        i.target = s(target);
        i.fields = lent.as_ptr();
        i.fields_len = lent.len();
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

    /// `finish` the framing with the close's FINAL TAIL: `status`, its `message` and `details`.
    pub fn finish_final(&mut self, status: u32, message: &[u8], details: &[u8]) -> Outcome {
        let bytes = [message, details].concat();
        let mut i: FinishIn = z();
        i.framing = self.framing;
        i.final_status = status;
        i.final_message = Span {
            offset: 0,
            len: message.len() as u32,
        };
        i.final_details = Span {
            offset: message.len() as u32,
            len: details.len() as u32,
        };
        i.final_bytes = bytes.as_ptr();
        i.final_bytes_len = bytes.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.finish, self.inst, &mut i, &mut o, slot::FINISH) };
        if self.take(r, &o) != Outcome::Ready {
            return r;
        }
        self.drain(slot::FINISH, 0)
    }

    /// `finish` with a final tail stated by hand: `bytes`, and the `message` and `details` spans
    /// into them, whatever they say.
    pub fn finish_spans(
        &mut self,
        status: u32,
        bytes: &[u8],
        message: Span,
        details: Span,
    ) -> (Outcome, String) {
        let mut i: FinishIn = z();
        i.framing = self.framing;
        i.final_status = status;
        i.final_message = message;
        i.final_details = details;
        i.final_bytes = bytes.as_ptr();
        i.final_bytes_len = bytes.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.finish, self.inst, &mut i, &mut o, slot::FINISH) };
        self.take(r, &o);
        (r, text(o.head.error))
    }

    /// `emit` `bytes` on `stream` ONCE, as a host whose far end is not reading does: no `YIELD_MORE`
    /// re-call drains what the sink could not take.
    pub fn emit_held(&mut self, stream: u64, bytes: &[u8], end: bool) -> (Outcome, u32, String) {
        let mut i: EmitIn = z();
        i.framing = self.framing;
        i.stream = stream;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.end_of_frame = u32::from(end);
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.emit, self.inst, &mut i, &mut o, slot::EMIT) };
        self.take(r, &o);
        (r, o.yielded.flags, text(o.head.error))
    }

    /// Re-call `emit` on `stream` with no new bytes until it has nothing more: the far end reads
    /// again.
    pub fn emit_drain(&mut self, stream: u64) -> Outcome {
        self.drain(slot::EMIT, stream)
    }

    /// Move the clock to `at` and call `timer` if the framer asked for a deadline by then.
    pub fn advance(&mut self, at: u64) -> Outcome {
        self.now = at;
        if self.next_deadline().is_some_and(|d| d <= at) {
            let mut i: FramingIn = z();
            i.framing = self.framing;
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
            // and the door instance for this synchronous call; the selected slot and index agree.
            let r = unsafe { call(self.ops.timer, self.inst, &mut i, &mut o, slot::TIMER) };
            if self.take(r, &o) != Outcome::Ready {
                return r;
            }
            return self.drain(slot::TIMER, 0);
        }
        Outcome::Ready
    }

    pub fn next_deadline(&self) -> Option<u64> {
        (self.yielded.flags & YIELD_HAS_DEADLINE != 0).then_some(self.yielded.next_deadline_ns)
    }

    /// Op `index` over an all-zero `in` that `set` then fills, on this instance (or, `instance`
    /// false, on none): its outcome and its text.
    /// # Safety
    /// The caller supplies this slot's concrete ABI input/output types, live nested ranges, and
    /// the instance belonging to this door (or null only for an operation permitting no instance).
    pub unsafe fn op_text<I, O>(
        &self,
        op: Option<Op>,
        index: u32,
        instance: bool,
        set: impl FnOnce(&mut I),
    ) -> (Outcome, String) {
        let mut i: I = z();
        set(&mut i);
        let mut o: O = z();
        let inst = if instance {
            self.inst
        } else {
            std::ptr::null_mut()
        };
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(op, inst, &mut i, &mut o, index) };
        // SAFETY: every `out` leads with an `OutHead`.
        let head = unsafe { std::ptr::from_ref(&o).cast::<OutHead>().read() };
        (r, text(head.error))
    }

    /// Op `index` of this instance over all-zero `in` and `out`: its outcome and its text.
    /// # Safety
    /// The caller supplies this slot's concrete ABI input/output types, live nested ranges, and
    /// the instance belonging to this door (or null only for an operation permitting no instance).
    pub unsafe fn bare<I, O>(&self, op: Option<Op>, index: u32) -> (Outcome, String) {
        let mut i: I = z();
        let mut o: O = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(op, self.inst, &mut i, &mut o, index) };
        // SAFETY: every `out` leads with an `OutHead`.
        let head = unsafe { std::ptr::from_ref(&o).cast::<OutHead>().read() };
        (r, text(head.error))
    }

    /// A `timer` call on this framing that another thread may make while this host is inside an
    /// op: it states a sink of no room, and answers its outcome and its text.
    pub fn crossing_timer(&self) -> impl Fn() -> (Outcome, String) + Send + 'static {
        let (inst, framing, timer) = (self.inst as usize, self.framing, self.ops.timer);
        move || {
            let mut i: FramingIn = z();
            i.framing = framing;
            let mut o: FramerOut = z();
            // SAFETY: TIMER takes these concrete FramingIn/FramerOut frames. Their zero-room
            // sink has no nested loans, and both frames live exclusively on this calling thread
            // until the synchronous crossing returns. The sole caller keeps this Host's open
            // instance live and joins the timer thread before Host::close; linked tables are
            // static and dropped() retains the actual library for the process lifetime.
            let r = unsafe { call(timer, inst as *mut c_void, &mut i, &mut o, slot::TIMER) };
            // SAFETY: every `out` leads with an `OutHead`.
            let head = unsafe { std::ptr::from_ref(&o).cast::<OutHead>().read() };
            (r, text(head.error))
        }
    }
}

/// Serve `t.T` in memory: the host's end of a duplex whose far end tonic's service answers.
pub fn serve_in_memory(rt: &tokio::runtime::Runtime) -> Arc<Socket> {
    let (cli, srv) = tokio::io::duplex(1 << 20);
    rt.spawn(serve_h2(srv));
    let _g = rt.enter();
    bridge(rt, cli)
}
