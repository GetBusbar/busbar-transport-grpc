// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One stream (`SIDE_ACCEPT_STREAM`): a gRPC call whose HTTP/2 connection
//! and head the host's own framer carries (one listener port carries every claim's streams), framed
//! here alone. The gRPC layer is still this door's:
//!
//! * `begin` takes the call's head fields: a call that is not gRPC (its `content-type`) is refused
//!   before it is one; a call whose `grpc-encoding` names a compression this door does not take
//!   fails its first `ingest`, and its close is `UNIMPLEMENTED` with `grpc-accept-encoding` (gRPC's
//!   compression rules); the first `grpc-encoding` field is the call's, a repeat is not read;
//!   a valid `grpc-timeout` starts a deadline on the host clock, and an invalid one refuses the
//!   call. The host must drive the requested timer and cancel its work when the framing yields a
//!   failed piece;
//! * `ingest` takes the call's body and yields each length-prefixed message's PAYLOAD as one piece
//!   on stream `1` that ends its frame (no piece ends the stream: the host's framer knows where the
//!   body ended);
//! * `emit` takes one reply message's payload and yields it length-prefixed, as body bytes; once
//!   the call is closed an `emit` writes nothing. The reply has a stream's own backpressure: an
//!   `emit` that leaves its queue at the high-water mark is answered `YIELD_STREAM_FULL`, a
//!   writable piece follows the drain, and a host that emits past the bound has the reply cut (the
//!   call then closes `RESOURCE_EXHAUSTED`, whatever close it states);
//! * `finish` closes the call with the final status the unit stated: `grpc-status`, `grpc-message`
//!   (the unit's message) and `grpc-status-details-bin` (the unit's value, verbatim), in tonic
//!   0.14's bytes and order ([`msg::status_lines`]), the host's trailers; a close stating success
//!   while a reply message is half written is the call's last answer all the same, and closes
//!   `INTERNAL` ("the reply ended inside a message"), the half message dropped;
//! * `refuse` closes it refused: the trailer block the refusal's bytes state, or its neutral status
//!   mapped ([`msg::status_of_refusal`]); a body the framer refused closes in this framer's words,
//!   whatever the refusal (and whatever close `finish` states): a message over the ceiling
//!   `RESOURCE_EXHAUSTED`, naming the configured limit; a compression the door does not take
//!   `UNIMPLEMENTED`; a message flagged compressed with none agreed, or a body that ended inside a
//!   message, `INTERNAL`; before any message went out the block is the whole answer (trailers-only:
//!   opening status metadata `200`, `content-type`, then the status lines).
//!
//! Every block is field lines (`name: value` CRLF each) in `wire`, which the host sends verbatim.

use std::collections::VecDeque;

use crate::hyper_io::{Owed, Piece};
use crate::msg::{self, Messages, PREFIX};
use crate::transport::{
    not_the_hosts, stream_bound, Failure, OVER_BOUND, STREAM_HIGH_WATER, STREAM_LOW_WATER,
};
use busbar_contract::abi::sdk::HostBuf;

/// The one stream a `SIDE_ACCEPT_STREAM` framing carries.
pub const STREAM: u64 = 1;

/// One call's framing.
pub struct StreamCall {
    messages: Messages,
    /// The largest message payload read from the far end; it also sizes the reply's queue bound.
    max: usize,
    writing: Vec<u8>,
    /// The bytes owed the host's wire, taken from the front ([`Owed::take_wire`]).
    wire: Vec<u8>,
    out: VecDeque<Piece>,
    /// A reply message went out: a close is trailers, not the whole answer.
    answered: bool,
    closed: bool,
    /// The body was refused for what it is: the call closes with this status and these words,
    /// whatever refusal the host then closes it with. `TooLarge` (a message over the ceiling)
    /// closes `RESOURCE_EXHAUSTED`, `Encoding` (a compression the door does not take)
    /// `UNIMPLEMENTED`, `Compressed` (a message flagged compressed, none agreed) and `Truncated`
    /// (the body ended inside a message) `INTERNAL`.
    refused: Option<msg::Bad>,
    /// The reply was cut ([`StreamCall::cut_reply`]), for this.
    cut: Option<Cut>,
    /// An `emit` was answered `YIELD_STREAM_FULL`, and no writable piece has followed yet.
    announced: bool,
    deadline_ns: Option<u64>,
    timed_out: bool,
}

impl StreamCall {
    /// The call that arrived with `fields`, its messages at most `max` payload bytes.
    ///
    /// A `grpc-encoding` naming a compression the door does not take opens the call already
    /// refused: its first `ingest` fails, and its close is `UNIMPLEMENTED`. The FIRST
    /// `grpc-encoding` field is the call's encoding; a repeat is not read.
    ///
    /// # Errors
    ///
    /// The call is not gRPC: its `content-type` is none of gRPC's, or its method (when stated) is
    /// not POST; or its first `grpc-timeout` is not a valid one.
    pub fn open<'f>(
        fields: impl Iterator<Item = (&'f [u8], &'f [u8])>,
        max: usize,
    ) -> Result<Self, Failure> {
        let (mut grpc, mut encoding, mut post) = (false, None, true);
        let mut timeout = None;
        for (n, v) in fields {
            if n.eq_ignore_ascii_case(b":method") || n.eq_ignore_ascii_case(b"method") {
                // A gRPC call is a POST; the host passing the method states it.
                post = v.eq_ignore_ascii_case(b"POST");
            } else if n.eq_ignore_ascii_case(b"content-type") && msg::is_grpc_content_type(v) {
                grpc = true;
            } else if timeout.is_none() && n.eq_ignore_ascii_case(msg::GRPC_TIMEOUT.as_bytes()) {
                timeout = Some(msg::timeout_ns(v).map_err(|why| Failure(why.into()))?);
            } else if encoding.is_none() && n.eq_ignore_ascii_case(msg::GRPC_ENCODING.as_bytes()) {
                encoding = Some(v);
            }
        }
        let refused = encoding.and_then(msg::unsupported_encoding);
        if !grpc {
            return Err(Failure(
                "begin: the stream is not a gRPC call (its content-type)".into(),
            ));
        }
        if !post {
            return Err(Failure(
                "begin: the stream is not a gRPC call (its method)".into(),
            ));
        }
        Ok(Self {
            messages: Messages::new(max),
            max,
            writing: Vec::new(),
            wire: Vec::new(),
            out: VecDeque::new(),
            answered: false,
            closed: false,
            refused,
            cut: None,
            announced: false,
            deadline_ns: timeout,
            timed_out: false,
        })
    }

    /// Anchor the parsed relative timeout at this call's opening host instant.
    pub(crate) fn start_clock(&mut self, now_ns: u64) {
        self.deadline_ns = self
            .deadline_ns
            .map(|timeout| now_ns.saturating_add(timeout));
    }

    /// Signal cancellation once. Closing operations subsequently render DEADLINE_EXCEEDED.
    pub(crate) fn expire(&mut self, now_ns: u64) {
        if self.closed || self.timed_out || !self.deadline_ns.is_some_and(|at| now_ns >= at) {
            return;
        }
        self.timed_out = true;
        self.writing.clear();
        self.wire.clear();
        self.out.clear();
        // This mode's numeric handoff is HTTP, so the gRPC code belongs in closing trailers.
        self.out
            .push_back(Piece::failure(STREAM, "deadline exceeded"));
    }

    pub(crate) fn timed_out(&self) -> bool {
        self.timed_out
    }

    /// The response's possible final fields, declared before the host sends its response head.
    pub(crate) fn declare_response_fields(&mut self) {
        self.wire.extend(b"trailer: grpc-status, grpc-message, grpc-status-details-bin, grpc-accept-encoding\r\n");
    }

    /// The call's body bytes (`end` = its last): each message they complete is a piece.
    pub fn ingest(&mut self, bytes: &[u8], end: bool) -> Result<(), Failure> {
        let bad = |e: msg::Bad| Failure::words(format_args!("{e}"));
        if let Some(e @ msg::Bad::Encoding(_)) = &self.refused {
            return Err(bad(e.clone()));
        }
        // Every refusal the framer states is the call's own close, as on the connection side.
        let out = &mut self.out;
        self.messages
            .push_slice(bytes, |m| {
                out.push_back(Piece::data(STREAM, m.slice(PREFIX..)));
            })
            .inspect_err(|e| {
                self.refused = Some(e.clone());
            })
            .map_err(bad)?;
        if end {
            self.messages
                .end()
                .inspect_err(|e| {
                    self.refused = Some(e.clone());
                })
                .map_err(bad)?;
        }
        Ok(())
    }

    /// One reply message's payload bytes (`ends` = they complete it). A call already closed takes
    /// none: body bytes after the closing lines would follow the trailers. Nor does a reply that
    /// was cut ([`StreamCall::cut_reply`]).
    ///
    /// # Errors
    ///
    /// The reply is cut here: its queue went past its bound (a host that kept emitting to a far
    /// end not reading, [`stream_bound`]), or its message is longer than a length prefix states.
    pub fn emit(&mut self, bytes: &[u8], ends: bool) -> Result<(), Failure> {
        if self.closed || self.cut.is_some() || self.timed_out {
            return Ok(());
        }
        if self.queued().saturating_add(bytes.len()) > stream_bound(self.max) {
            return Err(self.cut_reply(Cut::OverBound));
        }
        if !ends {
            self.writing.extend_from_slice(bytes);
            return Ok(());
        }
        let len = self.writing.len().saturating_add(bytes.len());
        let Some(prefix) = msg::prefix(len) else {
            return Err(self.cut_reply(Cut::TooLong(len)));
        };
        self.wire.extend(prefix);
        self.wire.extend(std::mem::take(&mut self.writing));
        self.wire.extend(bytes);
        self.answered = true;
        Ok(())
    }

    /// The reply bytes queued and not yet taken by the host: the wire, and the message being
    /// written.
    fn queued(&self) -> usize {
        self.wire.len().saturating_add(self.writing.len())
    }

    /// Whether drainable reply bytes stand at the high-water mark after an `emit`.
    pub fn announce_full(&mut self) -> bool {
        let full = !self.closed && self.cut.is_none() && self.wire.len() >= STREAM_HIGH_WATER;
        self.announced |= full;
        full
    }

    /// A reply message is half written: bytes emitted without the `ends` that completes it.
    pub(crate) fn reply_unfinished(&self) -> bool {
        !self.writing.is_empty()
    }

    /// Cut the reply for `why`: the message being written is dropped, no reply byte more is taken,
    /// and the call closes `RESOURCE_EXHAUSTED` in these words, whatever close the host states (the
    /// far end never takes a reply missing a message for a whole one).
    fn cut_reply(&mut self, cut: Cut) -> Failure {
        self.writing = Vec::new();
        self.cut = Some(cut);
        cut.failure()
    }

    /// Close the call refused: the block `bytes` state when they state a `grpc-status`, else the
    /// neutral `status` mapped, else (no status stated either way) `UNKNOWN` with the bytes as its
    /// message.
    pub fn refuse(&mut self, bytes: &[u8], status: u32, head_sent: bool) -> Result<(), Failure> {
        if self.closed {
            return Ok(());
        }
        // How the call closes is settled, and everything that can fail checked, before a byte is
        // queued.
        let close = if self.timed_out {
            Close::Deadline
        } else if self.refused.is_some() {
            Close::Refused
        } else if self.cut.is_some() {
            Close::Cut
        } else {
            match msg::refusal_view(bytes).map_err(Failure)? {
                Some(h) => {
                    msg::check_fields(
                        h.fields
                            .iter()
                            .filter(|(n, _)| !not_the_hosts(n))
                            .map(|(n, v)| (n.as_str(), v.as_slice())),
                    )
                    .map_err(|e| Failure(e.into()))?;
                    Close::Block(h)
                }
                None if status != 0 => {
                    u16::try_from(status)
                        .ok()
                        .filter(|s| (200..=599).contains(s))
                        .ok_or_else(|| Failure("the host refusal has an invalid status".into()))?;
                    Close::Neutral
                }
                None => Close::Words,
            }
        };

        self.closed = true;
        if !self.answered && !head_sent {
            self.out.push_back(Piece {
                status: Some(200),
                ..Piece::fields(STREAM, bytes::Bytes::new())
            });
            self.wire.extend(b"content-type: ");
            self.wire.extend(msg::CONTENT_TYPE.as_bytes());
            self.wire.extend(b"\r\n");
        }
        let queued = match close {
            Close::Deadline => deadline_lines(&mut self.wire),
            Close::Refused => match &self.refused {
                Some(e) => e.close_lines_into(&mut self.wire),
                None => Ok(()),
            },
            Close::Cut => match self.cut {
                Some(cut) => cut_lines(&mut self.wire, cut),
                None => Ok(()),
            },
            Close::Block(h) => {
                msg::write_fields(
                    &mut self.wire,
                    h.fields
                        .iter()
                        .filter(|(n, _)| !not_the_hosts(n))
                        .map(|(n, v)| (n.as_str(), v.as_slice())),
                );
                Ok(())
            }
            Close::Neutral => {
                let mut text = [0_u8; msg::REFUSAL_MESSAGE_MAX];
                msg::status_lines_into(
                    &mut self.wire,
                    u32::from(msg::status_of_refusal(status)),
                    msg::refusal_message_bytes(status, &mut text),
                    &[],
                )
            }
            Close::Words => {
                msg::status_lines_into(&mut self.wire, u32::from(msg::UNKNOWN), bytes, &[])
            }
        };
        queued.map_err(|e| Failure(e.into()))
    }

    /// Close the call with the unit's final status (`status` in gRPC's numbering, its message and
    /// its details value).
    pub fn finish(&mut self, status: u32, message: &[u8], details: &[u8]) -> Result<(), Failure> {
        if self.closed {
            return Ok(());
        }
        if status == 0
            && !self.timed_out
            && self.cut.is_none()
            && self.refused.is_none()
            && !self.writing.is_empty()
        {
            return Err(Failure("finish: the reply ended inside a message".into()));
        }

        // The lines are queued before the call is marked closed: a refused status leaves it open.
        let queued = if self.timed_out {
            deadline_lines(&mut self.wire)
        } else if let Some(e) = &self.refused {
            e.close_lines_into(&mut self.wire)
        } else if let Some(cut) = self.cut {
            cut_lines(&mut self.wire, cut)
        } else {
            msg::status_lines_into(&mut self.wire, status, message, details)
        };
        queued.map_err(|e| Failure(e.into()))?;
        self.writing = Vec::new();
        self.closed = true;
        Ok(())
    }
}

/// How a refused call closes.
enum Close {
    /// Past its deadline.
    Deadline,
    /// Its body was refused for what it is.
    Refused,
    /// Its reply was cut.
    Cut,
    /// The block of fields the refusal states.
    Block(msg::Head),
    /// The refusal's neutral status, mapped.
    Neutral,
    /// The refusal's bytes, as words.
    Words,
}

/// The closing lines of a call past its deadline.
fn deadline_lines(wire: &mut Vec<u8>) -> Result<(), &'static str> {
    msg::status_lines_into(
        wire,
        u32::from(msg::DEADLINE_EXCEEDED),
        b"deadline exceeded",
        &[],
    )
}

/// Why a reply was cut ([`StreamCall::cut_reply`]): the close states it, and the failure handed
/// to the host, in the same words.
#[derive(Clone, Copy, Debug)]
enum Cut {
    /// Its queue went past its bound ([`OVER_BOUND`]).
    OverBound,
    /// Its message is this many bytes, longer than a gRPC length prefix states.
    TooLong(usize),
}

/// [`Cut::TooLong`]'s words, before its count.
const TOO_LONG_LEAD: &str = "the reply message is ";
/// [`Cut::TooLong`]'s words, after its count.
const TOO_LONG_TAIL: &str = " bytes, longer than a gRPC length prefix states";
/// The most bytes [`Cut::words`] writes.
const CUT_WORDS_MAX: usize = TOO_LONG_LEAD.len() + msg::DECIMAL_MAX + TOO_LONG_TAIL.len();

impl Cut {
    /// The cut's words, written at the front of `buf`.
    fn words(self, buf: &mut [u8; CUT_WORDS_MAX]) -> &[u8] {
        match self {
            Self::OverBound => OVER_BOUND.as_bytes(),
            Self::TooLong(len) => {
                let mut digits = [0_u8; msg::DECIMAL_MAX];
                let digits = msg::decimal(&mut digits, len as u64);
                let mut at = 0;
                for piece in [TOO_LONG_LEAD.as_bytes(), digits, TOO_LONG_TAIL.as_bytes()] {
                    buf[at..at + piece.len()].copy_from_slice(piece);
                    at += piece.len();
                }
                &buf[..at]
            }
        }
    }

    /// The failure the cut is reported to the host as, in [`Cut::words`].
    fn failure(self) -> Failure {
        match self {
            Self::OverBound => Failure(OVER_BOUND.into()),
            Self::TooLong(len) => {
                Failure::words(format_args!("{TOO_LONG_LEAD}{len}{TOO_LONG_TAIL}"))
            }
        }
    }
}

/// The closing lines of a call whose reply was cut, for `cut`.
fn cut_lines(wire: &mut Vec<u8>, cut: Cut) -> Result<(), &'static str> {
    let mut words = [0_u8; CUT_WORDS_MAX];
    msg::status_lines_into(
        wire,
        u32::from(msg::RESOURCE_EXHAUSTED),
        cut.words(&mut words),
        &[],
    )
}

impl Owed for StreamCall {
    fn code_handoff(piece: &Piece) -> bool {
        piece.status.is_some()
    }

    fn take_wire(&mut self, cap: usize) -> Vec<u8> {
        let n = cap.min(self.wire.len());
        let taken = if n == self.wire.len() {
            std::mem::take(&mut self.wire)
        } else {
            let rest = self.wire.split_off(n);
            std::mem::replace(&mut self.wire, rest)
        };

        // A reply given up (cut, or past its deadline) is never writable again.
        if self.announced
            && !self.closed
            && self.cut.is_none()
            && !self.timed_out
            && self.wire.len() <= STREAM_LOW_WATER
        {
            self.announced = false;
            self.out.push_back(Piece::writable(STREAM));
        }
        taken
    }
    /// Straight from the queue into the host's buffer, a slice at a time (no owned copy between,
    /// and never a byte at a time).
    fn wire_into(&mut self, into: &mut HostBuf<'_, u8>) {
        let (a, b) = self.wire.as_slices();
        let mut n = into.stream(a);
        if n == a.len() {
            n += into.stream(b);
        }
        self.wire.drain(..n);
        self.took_wire();
    }
    fn wire_pending(&self) -> bool {
        !self.wire.is_empty()
    }
    fn pieces(&mut self) -> &mut VecDeque<Piece> {
        &mut self.out
    }
    fn next_deadline(&self) -> Option<u64> {
        if self.closed || self.timed_out {
            None
        } else {
            self.deadline_ns
        }
    }
    fn ended(&self) -> bool {
        self.closed && self.wire.is_empty() && self.out.is_empty()
    }
}

impl StreamCall {
    /// After wire bytes were taken: a reply answered full that drained to its low-water mark is
    /// writable again, once.
    fn took_wire(&mut self) {
        // A reply given up (cut, or past its deadline) is never writable again.
        if self.announced
            && !self.closed
            && self.cut.is_none()
            && !self.timed_out
            && self.wire.len() <= STREAM_LOW_WATER
        {
            self.announced = false;
            self.out.push_back(Piece::writable(STREAM));
        }
    }
}

#[cfg(test)]
#[path = "tests/stream_tests.rs"]
mod tests;
