// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE gRPC LAYER'S BYTES (gRPC over HTTP/2, `PROTOCOL-HTTP2.md`): the length-prefixed message,
//! `grpc-status` and its classes, the percent-encoded `grpc-message`, and the head block this
//! door's host speaks in.
//!
//! THE HEAD BLOCK. What the host hands this door on `emit` (and what `encode` renders) is a head
//! block, then messages:
//!
//! ```text
//! name: value\r\n        one line per field (the dial side's `path` names the method)
//! content-length: N\r\n  optional: the N bytes after the block are the whole message stream
//! \r\n
//! <messages, each in its length-prefixed form>
//! ```
//!
//! A message on this wire, both ways, is its LENGTH-PREFIXED FORM: one flag byte (`0` = not
//! compressed; this door negotiates no compression, and a call whose `grpc-encoding` names one is
//! answered `UNIMPLEMENTED` with the `grpc-accept-encoding` it takes, [`unsupported_encoding`]), a
//! four-byte big-endian length, the payload.
//! On connection framings, a data frame is one whole message in that form; an empty
//! payload is still five bytes; the stream's end is its own piece (`PIECE_END`), never an empty
//! frame. One-stream framings hand up the payload alone, which may be empty.

use std::borrow::Cow;

use bytes::{Bytes, BytesMut};
use percent_encoding::{percent_decode, percent_encode, AsciiSet, CONTROLS};

/// The prefix of a length-prefixed message.
pub const PREFIX: usize = 5;

/// The words of a failure, from `args`: the one place a failure's or refusal's text is built, on
/// the error path that reports it.
pub(crate) fn words(args: std::fmt::Arguments<'_>) -> String {
    // TODO(cold): move to the central `cold` module once it is on dev; until then this module is
    // not marked request-path.
    std::fmt::format(args)
}

/// The most digits a `u64` has in decimal.
pub(crate) const DECIMAL_MAX: usize = 20;

/// `n` in decimal, written at the end of `buf` ([`decimal`]); the digits are the returned tail.
pub(crate) fn decimal_text(n: u64, buf: &mut [u8; DECIMAL_MAX]) -> &[u8] {
    let taken = decimal(n, buf);
    &buf[DECIMAL_MAX - taken..]
}

/// The one content type every gRPC answer and request carries (its `+proto`/`+json` forms extend
/// it).
pub const CONTENT_TYPE: &str = "application/grpc";

/// Whether `v` is a gRPC content type: `application/grpc`, or it followed by `+` or `;`.
#[must_use]
pub fn is_grpc_content_type(v: &[u8]) -> bool {
    let base = CONTENT_TYPE.as_bytes();
    v.len() >= base.len()
        && v[..base.len()].eq_ignore_ascii_case(base)
        && matches!(v.get(base.len()), None | Some(b'+' | b';'))
}

/// The prefix of a message whose payload is `len` bytes; `None` past `u32::MAX`, a length no
/// prefix states.
#[must_use]
pub fn prefix(len: usize) -> Option<[u8; PREFIX]> {
    let n = u32::try_from(len).ok()?.to_be_bytes();
    Some([0, n[0], n[1], n[2], n[3]])
}

#[cfg(test)]
#[path = "tests/frame.rs"]
mod frame_support;
#[cfg(test)]
pub use frame_support::frame;

/// Why a message stream is not one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bad {
    /// A message is compressed, and no compression was agreed.
    Compressed,
    /// The compression flag is neither zero nor one.
    InvalidFlag(u8),
    /// The call's `grpc-encoding` names a compression this door does not take: the name, as text.
    Encoding(String),
    /// A message is larger than the ceiling: its stated length, and the ceiling.
    TooLarge(usize, usize),
    /// The stream ended inside a message.
    Truncated,
}

impl Bad {
    /// The `grpc-status` a call fails with for it: `RESOURCE_EXHAUSTED` for an oversize message, on
    /// the dial and both accept paths (gRPC's status codes: "received message larger than max");
    /// `UNIMPLEMENTED` for
    /// a compression the door does not take (gRPC's compression rules, `compression.md`);
    /// `INTERNAL` else.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge(..) => RESOURCE_EXHAUSTED,
            Self::Encoding(_) => UNIMPLEMENTED,
            Self::Compressed | Self::InvalidFlag(_) | Self::Truncated => INTERNAL,
        }
    }

    /// The closing status lines a call this failed closes with ([`status_lines_into`]): for a compression
    /// the door does not take, `grpc-accept-encoding` (the encodings it takes, `compression.md`)
    /// first, then the status.
    pub fn close_lines_into(&self, out: &mut Vec<u8>) -> Result<(), &'static str> {
        if matches!(self, Self::Encoding(_)) {
            out.extend(GRPC_ACCEPT_ENCODING.as_bytes());
            out.extend(b": ");
            out.extend(ACCEPT_ENCODING.as_bytes());
            out.extend(b"\r\n");
        }
        // TODO(cold): the failure's words, built on the close that states them.
        status_lines_into(
            out,
            u32::from(self.status()),
            self.to_string().as_bytes(),
            &[],
        )
    }

    /// [`Bad::close_lines_into`], as a block of its own.
    #[cfg(test)]
    pub fn close_lines(&self) -> Result<Vec<u8>, &'static str> {
        let mut out = Vec::new();
        self.close_lines_into(&mut out)?;
        Ok(out)
    }

    /// The failure's words as a `grpc-message` value ([`encode_status_message`]).
    #[must_use]
    pub fn encoded_message(&self) -> String {
        // TODO(cold): the failure's words, built on the refusal that states them.
        encode_status_message(self.to_string().as_bytes())
    }
}

/// The compression a call's `grpc-encoding` value `v` names, where this door does not take it:
/// every value but `identity`, the one encoding it takes.
#[must_use]
pub fn unsupported_encoding(v: &[u8]) -> Option<Bad> {
    if v == ACCEPT_ENCODING.as_bytes() {
        return None;
    }
    // TODO(cold): a refused call names the encoding it asked for, as text.
    Some(Bad::Encoding(v.escape_ascii().to_string()))
}

impl std::fmt::Display for Bad {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Compressed => {
                f.write_str("a message is compressed and no compression was agreed")
            }
            Self::InvalidFlag(flag) => write!(f, "invalid gRPC compression flag: {flag}"),
            Self::Encoding(name) => write!(
                f,
                "the message encoding `{name}` is not supported: this server takes identity"
            ),

            Self::TooLarge(n, limit) => write!(
                f,
                "the message is {n} bytes, over the limit of {limit} bytes \
                 ({})",
                crate::meta::setting::BODY_MAX_BYTES
            ),
            Self::Truncated => f.write_str("the stream ended inside a message"),
        }
    }
}

/// The length (prefix and payload) of the whole message [`Messages::whole`] found at the front of
/// `data`.
fn whole_len(data: &[u8]) -> usize {
    PREFIX + u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize
}

/// Cuts a byte stream into whole length-prefixed messages.
#[derive(Debug)]
pub struct Messages {
    buf: BytesMut,
    max: usize,
    /// The stream is not one: every later push answers this, and nothing more is held.
    failed: Option<Bad>,
    /// A LARGE MESSAGE STILL ARRIVING ([`GATHER_FROM`] bytes or more still owed): its length
    /// (prefix and payload), whose front `buf` holds. Shared bytes pushed meanwhile wait in
    /// `parts` as they came (no copy) and are joined once, when the message is whole, into one
    /// buffer of their exact size, rather than copied into a buffer that doubles its way up.
    /// `0`: none (a message is never shorter than its prefix).
    gathering: usize,
    parts: Vec<Bytes>,
    /// Pieces below [`PART_FLOOR`], copied together until they fill one part: a tiny piece must
    /// not cost a slot and pin its slice of the shared read buffer.
    tail: BytesMut,
    /// The bytes `parts` and `tail` hold.
    parts_len: usize,
}

/// The bytes a message must still be owed, past its prefix, for its parts to be gathered rather
/// than appended ([`Messages::gathering`]).
const GATHER_FROM: usize = 64 * 1024;

/// A piece shorter than this is copied into the tail rather than kept as its own part.
const PART_FLOOR: usize = 8 * 1024;

impl Messages {
    /// A cutter whose messages are at most `max` payload bytes.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            buf: BytesMut::new(),
            max,
            failed: None,
            gathering: 0,
            parts: Vec::new(),
            tail: BytesMut::new(),
            parts_len: 0,
        }
    }

    /// Take `bytes`, and answer every message they complete (each in its length-prefixed form).
    #[cfg(test)]
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Bytes>, Bad> {
        let mut out = Vec::new();
        self.push_into(bytes, |m| out.push(m)).map(|()| out)
    }

    /// [`Messages::push`], handing each message to `each` as it is cut (no list of them is built).
    /// All or none: bytes that are no message stream hand none of the messages before the fault.
    pub fn push_into(&mut self, bytes: &[u8], each: impl FnMut(Bytes)) -> Result<(), Bad> {
        if self.buf.is_empty() || self.gathering != 0 {
            return self.push_bytes_into(Bytes::copy_from_slice(bytes), each);
        }
        self.buf.extend_from_slice(bytes);
        self.cut_buffer(each)
    }

    fn cut_buffer(&mut self, mut each: impl FnMut(Bytes)) -> Result<(), Bad> {
        let cut = self.whole(&self.buf).inspect(|whole| {
            for _ in 0..*whole {
                let len = whole_len(&self.buf);
                each(self.buf.split_to(len).freeze());
            }
        });
        if self.buf.is_empty() {
            self.buf = BytesMut::new();
        } else if cut.as_ref().is_ok_and(|whole| *whole != 0) {
            self.buf = BytesMut::from(self.buf.as_ref());
        }
        cut.map(|_| ()).inspect_err(|e| {
            self.failed = Some(e.clone());
            self.buf = BytesMut::new();
        })
    }

    /// [`Messages::push`] for bytes already shared: with nothing held back, each whole message in
    /// `data` is a slice of it (no copy), and only a cut tail is held.
    #[cfg(test)]
    pub fn push_bytes(&mut self, data: Bytes) -> Result<Vec<Bytes>, Bad> {
        let mut out = Vec::new();
        self.push_bytes_into(data, |m| out.push(m)).map(|()| out)
    }

    /// [`Messages::push_bytes`], handing each message to `each` as it is cut.
    pub fn push_bytes_into(
        &mut self,
        mut data: Bytes,
        mut each: impl FnMut(Bytes),
    ) -> Result<(), Bad> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.gathering != 0 {
            let total = self.gathering;
            self.parts_len += data.len();
            if data.len() >= PART_FLOOR {
                self.seal_tail();
                self.parts.push(data);
            } else {
                self.tail.extend_from_slice(&data);
                if self.tail.len() >= PART_FLOOR {
                    self.seal_tail();
                }
            }
            if self.buffered() < total {
                return Ok(());
            }
            // Whole: the held front and every part, joined once into their exact size, are the
            // bytes appending would have held, and are cut as they would have been.
            self.seal_tail();
            let mut joined = BytesMut::with_capacity(self.buffered());
            joined.extend_from_slice(&self.buf);
            for part in self.parts.drain(..) {
                joined.extend_from_slice(&part);
            }
            self.buf = joined;
            self.parts = Vec::new();
            self.parts_len = 0;
            self.gathering = 0;
            let cut = self.cut_buffer(each);
            if self.buf.is_empty() {
                self.buf = BytesMut::new();
            }
            self.gather();
            return cut;
        }
        let cut = if self.buf.is_empty() {
            self.whole(&data).map(|whole| {
                for _ in 0..whole {
                    let len = whole_len(&data);
                    each(data.split_to(len));
                }
                self.buf.extend_from_slice(&data);
            })
        } else {
            self.buf.extend_from_slice(&data);
            self.cut_buffer(each)
        };
        if self.buf.is_empty() {
            self.buf = BytesMut::new();
        }
        let cut = cut.inspect_err(|e| {
            self.failed = Some(e.clone());
            self.buf = BytesMut::new();
        });
        self.gather();
        cut
    }

    /// The tail, as the next part.
    fn seal_tail(&mut self) {
        if !self.tail.is_empty() {
            self.parts.push(self.tail.split().freeze());
        }
    }

    /// Whether what `buf` holds is the front of a large message still arriving: if so, gather
    /// its parts from here ([`Messages::gathering`]). The front's prefix was judged by the cut
    /// that left it.
    fn gather(&mut self) {
        if self.failed.is_some() || self.buf.len() < PREFIX {
            return;
        }
        let total = whole_len(&self.buf);
        if total.saturating_sub(self.buf.len()) >= GATHER_FROM {
            self.gathering = total;
        }
    }

    /// THE ONE CUT: how many whole messages lie off the front of `data`, every one judged before
    /// any is cut; a cut tail is left for the next push.
    fn whole(&self, data: &[u8]) -> Result<usize, Bad> {
        let mut whole = 0;
        let mut rest = data;
        while rest.len() >= PREFIX {
            match rest[0] {
                0 => {}
                1 => return Err(Bad::Compressed),
                flag => return Err(Bad::InvalidFlag(flag)),
            }
            let n = u32::from_be_bytes([rest[1], rest[2], rest[3], rest[4]]) as usize;

            let Some(len) = PREFIX.checked_add(n).filter(|_| n <= self.max) else {
                return Err(Bad::TooLarge(n, self.max));
            };
            if rest.len() < len {
                break;
            }
            whole += 1;
            rest = &rest[len..];
        }
        Ok(whole)
    }

    pub(crate) fn buffered(&self) -> usize {
        self.buf.len() + self.parts_len
    }

    /// The stream ended.
    pub fn end(&self) -> Result<(), Bad> {
        if self.buffered() == 0 {
            Ok(())
        } else {
            Err(Bad::Truncated)
        }
    }
}

/// The field the call's status travels in (the trailers, or a trailers-only head).
pub const GRPC_STATUS: &str = "grpc-status";
/// The field the status's text travels in, percent-encoded.
pub const GRPC_MESSAGE: &str = "grpc-message";
/// The field a call's deadline travels in.
pub const GRPC_TIMEOUT: &str = "grpc-timeout";
/// Parse a gRPC timeout into nanoseconds. The wire carries at most eight decimal digits
/// followed by one case-sensitive unit. Very long budgets saturate the host clock.
pub(crate) fn timeout_ns(value: &[u8]) -> Result<u64, &'static str> {
    let Some((&unit, digits)) = value.split_last() else {
        return Err("grpc-timeout is not a duration");
    };
    if digits.is_empty() || digits.len() > 8 || !digits.iter().all(u8::is_ascii_digit) {
        return Err("grpc-timeout must have one to eight decimal digits");
    }
    let scale = match unit {
        b'H' => 3_600_000_000_000_u64,
        b'M' => 60_000_000_000,
        b'S' => 1_000_000_000,
        b'm' => 1_000_000,
        b'u' => 1_000,
        b'n' => 1,
        _ => return Err("grpc-timeout has an invalid unit"),
    };
    let count = digits
        .iter()
        .fold(0_u64, |n, digit| n * 10 + u64::from(digit - b'0'));
    Ok(count.saturating_mul(scale))
}

/// Render a remaining nanosecond budget without extending it. Use the finest unit that
/// fits gRPC's eight-digit limit; an exhausted budget is explicitly `0n`, never absent.
#[cfg(test)]
pub(crate) fn timeout_value(remaining_ns: u64) -> String {
    let mut text = [0_u8; TIMEOUT_TEXT_MAX];
    String::from_utf8(timeout_text(remaining_ns, &mut text).to_vec()).expect("digits and a unit")
}

/// The longest `grpc-timeout` value: eight digits and the unit.
pub(crate) const TIMEOUT_TEXT_MAX: usize = 9;

/// [`timeout_value`]'s text, written into `text` (no allocation): what `locate` declares.
pub(crate) fn timeout_text(remaining_ns: u64, text: &mut [u8; TIMEOUT_TEXT_MAX]) -> &[u8] {
    for (unit, scale) in [
        (b'n', 1_u64),
        (b'u', 1_000),
        (b'm', 1_000_000),
        (b'S', 1_000_000_000),
        (b'M', 60_000_000_000),
        (b'H', 3_600_000_000_000),
    ] {
        let value = remaining_ns / scale;
        if value <= 99_999_999 {
            text[TIMEOUT_TEXT_MAX - 1] = unit;
            let digits = decimal(value, &mut text[..TIMEOUT_TEXT_MAX - 1]);
            let from = TIMEOUT_TEXT_MAX - 1 - digits;
            return &text[from..];
        }
    }
    unreachable!("every u64 nanosecond budget fits in eight digits of hours")
}

/// `n` in decimal, right-aligned at the end of `out` (which must hold every digit): how many
/// digits it took.
pub(crate) fn decimal(mut n: u64, out: &mut [u8]) -> usize {
    let mut at = out.len();
    loop {
        at -= 1;
        out[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            return out.len() - at;
        }
    }
}

/// The field naming the compression a call's messages are in.
pub const GRPC_ENCODING: &str = "grpc-encoding";
/// The field naming the compressions a server takes, on an answer refusing another.
pub const GRPC_ACCEPT_ENCODING: &str = "grpc-accept-encoding";
/// The one compression this door takes: none.
pub const ACCEPT_ENCODING: &str = "identity";

/// `OK`.
pub const OK: u16 = 0;
/// `CANCELLED`.
pub const CANCELLED: u16 = 1;
/// `UNKNOWN`.
pub const UNKNOWN: u16 = 2;
/// `INVALID_ARGUMENT`.
pub const INVALID_ARGUMENT: u16 = 3;
/// `DEADLINE_EXCEEDED`.
pub const DEADLINE_EXCEEDED: u16 = 4;
/// `PERMISSION_DENIED`.
pub const PERMISSION_DENIED: u16 = 7;
/// `RESOURCE_EXHAUSTED`.
pub const RESOURCE_EXHAUSTED: u16 = 8;
/// `UNIMPLEMENTED`.
pub const UNIMPLEMENTED: u16 = 12;
/// `INTERNAL`.
pub const INTERNAL: u16 = 13;
/// `UNAVAILABLE`.
pub const UNAVAILABLE: u16 = 14;
/// `UNAUTHENTICATED`.
pub const UNAUTHENTICATED: u16 = 16;

/// The `grpc-status` an answer that is not gRPC stands for, by its HTTP status
/// (`http-grpc-status-mapping.md`).
#[must_use]
pub fn status_of_http(code: u16) -> u16 {
    use http::StatusCode;

    match code {
        c if c == StatusCode::BAD_REQUEST.as_u16() => INTERNAL,
        c if c == StatusCode::UNAUTHORIZED.as_u16() => UNAUTHENTICATED,
        c if c == StatusCode::FORBIDDEN.as_u16() => PERMISSION_DENIED,
        c if c == StatusCode::NOT_FOUND.as_u16() => UNIMPLEMENTED,
        c if c == StatusCode::TOO_MANY_REQUESTS.as_u16()
            || c == StatusCode::BAD_GATEWAY.as_u16()
            || c == StatusCode::SERVICE_UNAVAILABLE.as_u16()
            || c == StatusCode::GATEWAY_TIMEOUT.as_u16() =>
        {
            UNAVAILABLE
        }
        _ => UNKNOWN,
    }
}

/// The `grpc-status` an HTTP/2 error `code` stands for on a dialled stream it ended (a reset or a
/// GOAWAY, either end's), before or after the answer's head alike: gRPC over HTTP/2
/// (PROTOCOL-HTTP2.md, "Errors").
#[must_use]
pub fn status_of_reset(code: u32) -> u16 {
    match h2::Reason::from(code) {
        reason if reason == h2::Reason::REFUSED_STREAM => UNAVAILABLE,
        reason if reason == h2::Reason::CANCEL => CANCELLED,
        reason if reason == h2::Reason::ENHANCE_YOUR_CALM => RESOURCE_EXHAUSTED,
        reason if reason == h2::Reason::INADEQUATE_SECURITY => PERMISSION_DENIED,
        _ => INTERNAL,
    }
}

/// An HTTP/2 error `code`'s name (RFC 9113 §7), or its number where HTTP/2 defines none.
#[must_use]
pub fn reset_name(code: u32) -> Cow<'static, str> {
    const NAMES: [&str; 14] = [
        "NO_ERROR",
        "PROTOCOL_ERROR",
        "INTERNAL_ERROR",
        "FLOW_CONTROL_ERROR",
        "SETTINGS_TIMEOUT",
        "STREAM_CLOSED",
        "FRAME_SIZE_ERROR",
        "REFUSED_STREAM",
        "CANCEL",
        "COMPRESSION_ERROR",
        "CONNECT_ERROR",
        "ENHANCE_YOUR_CALM",
        "INADEQUATE_SECURITY",
        "HTTP_1_1_REQUIRED",
    ];
    usize::try_from(code)
        .ok()
        .and_then(|i| NAMES.get(i))
        .map_or_else(
            || Cow::Owned(words(format_args!("error code {code:#x}"))),
            |n| Cow::Borrowed(*n),
        )
}

/// The `grpc-status` a refusal's neutral status (`RefuseIn::status`) stands for on a call's
/// end: the HTTP-to-status table, and `413` as `RESOURCE_EXHAUSTED`.
#[must_use]
pub fn status_of_refusal(status: u32) -> u16 {
    match status {
        s if s == u32::from(http::StatusCode::PAYLOAD_TOO_LARGE.as_u16()) => RESOURCE_EXHAUSTED,
        s => u16::try_from(s).map_or(UNKNOWN, status_of_http),
    }
}

/// The `grpc-message` a refusal's neutral status ends a call with when its trailer block states
/// no `grpc-status`.
#[must_use]
#[cfg(test)]
pub fn refusal_message(status: u32) -> String {
    words(format_args!("busbar answered HTTP {status}"))
}

/// A `grpc-status` value, read: the canonical codes are `0..=16`; anything else is `UNKNOWN`.
#[must_use]
pub fn parse_status(v: &[u8]) -> u16 {
    canonical_status(v).unwrap_or(UNKNOWN)
}

pub(crate) fn canonical_status(v: &[u8]) -> Option<u16> {
    let v = v.trim_ascii();
    if v.is_empty() || (v.len() > 1 && v[0] == b'0') || !v.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(v)
        .ok()?
        .parse::<u16>()
        .ok()
        .filter(|code| *code <= UNAUTHENTICATED)
}

/// The most bytes of a far end's `grpc-message` handed to the host as a failure's text.
pub const MESSAGE_TEXT_MAX: usize = 4096;

/// `grpc-message`, percent-decoded (a malformed escape stays as it was sent).
#[must_use]
pub fn decode_message(v: &[u8]) -> Vec<u8> {
    // TODO(cold): the far end's grpc-message, read once on the failure that carries it.
    percent_decode(v).collect()
}

/// A far end's `grpc-message` value as the text the host is handed for the call's failure:
/// percent-decoded ([`decode_message`]), read as UTF-8 with every invalid sequence replaced (U+FFFD),
/// every control character escaped as Rust writes it (`\n`, `\u{1b}`), so no terminal escape or
/// forged log line passes through, and cut to at most [`MESSAGE_TEXT_MAX`] bytes on a character's
/// edge.
#[must_use]
pub fn message_text(v: &[u8]) -> Vec<u8> {
    let decoded = decode_message(v);
    let mut out = String::with_capacity(decoded.len().min(MESSAGE_TEXT_MAX));
    for c in String::from_utf8_lossy(&decoded).chars() {
        let before = out.len();
        if c.is_control()
            || matches!(c,
                '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{FFF9}'..='\u{FFFB}'
                | '\u{E0001}'..='\u{E007F}'
            )
        {
            out.extend(c.escape_debug());
        } else {
            out.push(c);
        }
        if out.len() > MESSAGE_TEXT_MAX {
            out.truncate(before);
            break;
        }
    }
    out.into_bytes()
}

/// The bytes a `grpc-message` this door writes escapes: every control, space, every non-ASCII byte
/// and `"#%<>` `` ` `` `?{}` (a stricter set than gRPC's `%` plus outside `0x20..=0x7e`, so the
/// value is a valid header value and a URL-safe one).
const STATUS_MESSAGE_SET: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'<')
    .add(b'>')
    .add(b'`')
    .add(b'?')
    .add(b'{')
    .add(b'}');

/// `text` as a `grpc-message` value, for every `grpc-message` this door writes, on either accept
/// side.
#[must_use]
pub fn encode_status_message(text: &[u8]) -> String {
    let mut out = Vec::with_capacity(encoded_len(text));
    encode_status_message_into(text, &mut out);
    String::from_utf8(out).expect("percent-encoding writes ASCII only")
}

/// The length of [`encode_status_message`]'s value for `text`.
fn encoded_len(text: &[u8]) -> usize {
    percent_encode(text, STATUS_MESSAGE_SET).map(str::len).sum()
}

/// [`encode_status_message`], appended to `out`.
fn encode_status_message_into(text: &[u8], out: &mut Vec<u8>) {
    for piece in percent_encode(text, STATUS_MESSAGE_SET) {
        out.extend_from_slice(piece.as_bytes());
    }
}

/// A trailer block ended as a block: its last line closed, then the blank line. (The reading
/// [`refusal_view`] does in place, kept as the tests' oracle for it.)
#[cfg(test)]
pub fn terminate_block(bytes: &[u8]) -> Vec<u8> {
    let mut block = bytes.to_vec();
    if !block.ends_with(b"\r\n\r\n") {
        if !block.is_empty() && !block.ends_with(b"\r\n") {
            block.extend_from_slice(b"\r\n");
        }
        block.extend_from_slice(b"\r\n");
    }
    block
}

/// The field lines [`read_head`] reads off `terminate_block(bytes)`, without building that block:
/// the terminator it appends is only line ends, so the lines before its first blank line are
/// always a prefix of `bytes` itself.
fn terminated_lines(bytes: &[u8]) -> &[u8] {
    const END: &[u8] = b"\r\n\r\n";
    if bytes.starts_with(b"\r\n") || bytes.is_empty() {
        // `terminate_block` of these starts with a line end: the empty head.
        return &bytes[..0];
    }
    if let Some(p) = memchr::memmem::find(bytes, END) {
        return &bytes[..p];
    }
    // The block's first blank line spans the end of `bytes` and the terminator: search the last
    // three bytes and the terminator `terminate_block` appends (`bytes` holds no whole `END`).
    let suffix: &[u8] = if bytes.ends_with(b"\r\n") {
        b"\r\n"
    } else {
        END
    };
    let from = bytes.len().saturating_sub(END.len() - 1);
    let mut tail = [0_u8; 2 * 4 - 1];
    let n = bytes.len() - from;
    tail[..n].copy_from_slice(&bytes[from..]);
    tail[n..n + suffix.len()].copy_from_slice(suffix);
    let at = memchr::memmem::find(&tail[..n + suffix.len()], END)
        .expect("a terminated block ends with a blank line");
    &bytes[..from + at]
}

/// A refusal's bytes read as a trailer block: the block, where it states a `grpc-status`; `None`
/// where it states none, or where the bytes are words and no block at all (both close with the
/// refusal's neutral status).
#[cfg(test)]
pub fn refusal_block(bytes: &[u8]) -> Result<Option<Head>, String> {
    refusal_view(bytes).map(|view| view.map(|v| v.to_owned()))
}

/// [`refusal_block`], borrowed from `bytes`.
pub fn refusal_view(bytes: &[u8]) -> Result<Option<HeadView<'_>>, String> {
    match parse_lines(terminated_lines(bytes)) {
        Ok(h) => Ok(h
            .get(GRPC_STATUS)
            .is_some_and(|v| canonical_status(v).is_some())
            .then_some(h)),
        Err(why) => {
            let status_line = |line: &[u8]| {
                let line = line.trim_ascii_start();
                line.len() > GRPC_STATUS.len()
                    && line[..GRPC_STATUS.len()].eq_ignore_ascii_case(GRPC_STATUS.as_bytes())
                    && line[GRPC_STATUS.len()..]
                        .trim_ascii_start()
                        .starts_with(b":")
            };
            if bytes.split(|b| *b == b'\n').any(status_line) {
                Err(words(format_args!(
                    "the trailer block names grpc-status but is not a field block: {why}"
                )))
            } else {
                Ok(None)
            }
        }
    }
}

/// A stream's closing status lines in tonic 0.14's bytes and order (`Status::add_header`):
/// `grpc-status`, then `grpc-message` where there is a message, then `grpc-status-details-bin`
/// where there are details, the value the plane wrote, verbatim.
pub fn status_lines_into(
    out: &mut Vec<u8>,
    code: u32,
    message: &[u8],
    details: &[u8],
) -> Result<(), &'static str> {
    if !details.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err("the status details are not one field value");
    }
    let mut digits = [0_u8; DECIMAL_MAX];
    let code = decimal_text(u64::from(code), &mut digits);
    // One growth at most, sized exactly for every line: the status, its message and its details.
    out.reserve(status_lines_len(code.len(), message, details));
    out.extend_from_slice(GRPC_STATUS.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(code);
    out.extend_from_slice(b"\r\n");
    if !message.is_empty() {
        out.extend_from_slice(b"grpc-message: ");
        encode_status_message_into(message, out);
        out.extend_from_slice(b"\r\n");
    }
    if !details.is_empty() {
        out.extend_from_slice(b"grpc-status-details-bin: ");
        out.extend_from_slice(details);
        out.extend_from_slice(b"\r\n");
    }
    Ok(())
}

/// The bytes [`status_lines_into`] writes for a status of `code_len` digits, `message` and
/// `details`.
fn status_lines_len(code_len: usize, message: &[u8], details: &[u8]) -> usize {
    let line = |name: &str, len: usize| name.len() + 2 + len + 2;
    let mut len = line(GRPC_STATUS, code_len);
    if !message.is_empty() {
        len += line(GRPC_MESSAGE, encoded_len(message));
    }
    if !details.is_empty() {
        len += line("grpc-status-details-bin", details.len());
    }
    len
}

/// [`status_lines_into`], as a block of its own, in one exact allocation.
#[cfg(test)]
pub fn status_lines(code: u32, message: &[u8], details: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut digits = [0_u8; DECIMAL_MAX];
    let code_len = decimal_text(u64::from(code), &mut digits).len();
    let mut out = Vec::with_capacity(status_lines_len(code_len, message, details));
    status_lines_into(&mut out, code, message, details)?;
    Ok(out)
}

/// The most bytes [`refusal_message_bytes`] writes.
pub(crate) const REFUSAL_MESSAGE_MAX: usize = 32;

/// [`refusal_message`] as bytes, written at the front of `buf`.
pub(crate) fn refusal_message_bytes(status: u32, buf: &mut [u8; REFUSAL_MESSAGE_MAX]) -> &[u8] {
    const LEAD: &[u8] = b"busbar answered HTTP ";
    let mut digits = [0_u8; DECIMAL_MAX];
    let digits = decimal_text(u64::from(status), &mut digits);
    let len = LEAD.len() + digits.len();
    buf[..LEAD.len()].copy_from_slice(LEAD);
    buf[LEAD.len()..len].copy_from_slice(digits);
    &buf[..len]
}

/// Whether `fields` can all be written as head lines ([`write_fields`]); `Err` names why not.
pub(crate) fn check_fields<'a>(
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
) -> Result<(), &'static str> {
    let clean = |v: &[u8]| !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
    let mut size = Some(48usize);
    let mut writable = true;
    for (name, value) in fields {
        size = size.and_then(|n| {
            n.checked_add(name.len())?
                .checked_add(value.len())?
                .checked_add(4)
        });
        writable &=
            !(name.is_empty() || name.contains(':') || !clean(name.as_bytes()) || !clean(value));
    }
    if size.is_none() {
        return Err("head block is too large");
    }
    if !writable {
        return Err("a field cannot be written as one head line");
    }
    Ok(())
}

/// `fields` as head lines, each closed, at the end of `out`: the lines [`render_head`] renders,
/// less its closing blank line. They must have passed [`check_fields`].
pub(crate) fn write_fields<'a>(
    out: &mut Vec<u8>,
    fields: impl Iterator<Item = (&'a str, &'a [u8])>,
) {
    for (name, value) in fields.filter(|(name, _)| !name.eq_ignore_ascii_case("content-length")) {
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value);
        out.extend_from_slice(b"\r\n");
    }
}

/// A head block, read, owning its fields (the tests' reading of [`HeadView`]).
#[cfg(test)]
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Head {
    /// Every field line but `content-length`, in order.
    pub fields: Vec<(String, Vec<u8>)>,
    /// The message stream's length, when the block states it.
    pub content_length: Option<usize>,
}

/// A head's debug text names its fields and the length of each value, never a value: a dialled head
/// carries the auth's credential lines.
#[cfg(test)]
impl std::fmt::Debug for Head {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Lengths<'a>(&'a [(String, Vec<u8>)]);
        struct Entry<'a>(&'a str, usize);
        impl std::fmt::Debug for Entry<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "\"{}: <{} bytes>\"", self.0, self.1)
            }
        }
        impl std::fmt::Debug for Lengths<'_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_list()
                    .entries(self.0.iter().map(|(k, v)| Entry(k, v.len())))
                    .finish()
            }
        }
        f.debug_struct("Head")
            .field("fields", &Lengths(&self.fields))
            .field("content_length", &self.content_length)
            .finish()
    }
}

/// A head's values are wiped when it drops: a dialled head carries the auth's credential lines.
#[cfg(test)]
impl Drop for Head {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        for (_, value) in &mut self.fields {
            value.zeroize();
        }
    }
}

#[cfg(test)]
impl Head {
    /// The value of the first field named `name` (any case).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_slice())
    }
}

/// A head block, read in place: [`Head`]'s fields, each name lower case (borrowed where it already
/// was) and each value a slice of the block it was read from, so reading one copies no value.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct HeadView<'a> {
    /// Every field line but `content-length`, in order.
    pub fields: Vec<(Cow<'a, str>, &'a [u8])>,
    /// The message stream's length, when the block states it.
    pub content_length: Option<usize>,
}

impl<'a> HeadView<'a> {
    /// The value of the first field named `name` (any case).
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&'a [u8]> {
        self.fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| *v)
    }

    /// The head as one that owns its fields.
    #[cfg(test)]
    #[must_use]
    pub fn to_owned(&self) -> Head {
        Head {
            fields: self
                .fields
                .iter()
                .map(|(k, v)| (k.clone().into_owned(), v.to_vec()))
                .collect(),
            content_length: self.content_length,
        }
    }
}

/// A view's debug text is a [`Head`]'s: names and value lengths, never a value.
impl std::fmt::Debug for HeadView<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Lengths<'v, 'a>(&'v [(Cow<'a, str>, &'a [u8])]);
        impl std::fmt::Debug for Lengths<'_, '_> {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_list()
                    .entries(
                        self.0
                            .iter()
                            .map(|(k, v)| format!("{k}: <{} bytes>", v.len())),
                    )
                    .finish()
            }
        }
        f.debug_struct("Head")
            .field("fields", &Lengths(&self.fields))
            .field("content_length", &self.content_length)
            .finish()
    }
}

/// Read a head block off the front of `buf`: `Ok(None)` while it is incomplete, else the head and
/// how many bytes of `buf` it took.
#[cfg(test)]
pub fn read_head(buf: &[u8], max: usize) -> Result<Option<(Head, usize)>, String> {
    read_head_view(buf, max).map(|read| read.map(|(view, took)| (view.to_owned(), took)))
}

/// [`read_head`], in place: the head's values are slices of `buf`.
pub fn read_head_view(buf: &[u8], max: usize) -> Result<Option<(HeadView<'_>, usize)>, String> {
    let (lines, took) = if buf.starts_with(b"\r\n") {
        (&buf[..0], 2)
    } else if let Some(p) = memchr::memmem::find(buf, b"\r\n\r\n") {
        if p > max {
            return Err("the head block is over the ceiling".into());
        }
        (&buf[..p], p + 4)
    } else {
        if buf.len() > max {
            return Err("the head block is over the ceiling".into());
        }
        return Ok(None);
    };
    parse_lines(lines).map(|head| Some((head, took)))
}

/// The field lines of a head block (its blank line already cut off), read.
fn parse_lines(lines: &[u8]) -> Result<HeadView<'_>, String> {
    // One allocation for the fields, sized by the lines: a line is at most one field.
    let lines_at_most = if lines.is_empty() {
        0
    } else {
        memchr::memchr_iter(b'\n', lines).count() + 1
    };
    let mut head = HeadView {
        fields: Vec::with_capacity(lines_at_most),
        content_length: None,
    };
    for line in lines.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let colon = memchr::memchr(b':', line).ok_or("a head line is not a field")?;
        let name = std::str::from_utf8(&line[..colon])
            .map_err(|_| "a field name is not text")?
            .trim();
        let name = if name.bytes().any(|b| b.is_ascii_uppercase()) {
            Cow::Owned(name.to_ascii_lowercase())
        } else {
            Cow::Borrowed(name)
        };
        let value = line[colon + 1..].trim_ascii();
        if name.is_empty() {
            return Err("a field has no name".into());
        }
        if name == "content-length" {
            let n = std::str::from_utf8(value)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or("content-length is not a number")?;
            head.content_length = Some(n);
        } else {
            head.fields.push((name, value));
        }
    }
    Ok(head)
}

/// Render a head block: `fields`, then `content-length` when given, then the blank line.
#[cfg(test)]
pub fn render_head(
    fields: &[(&str, &[u8])],
    content_length: Option<usize>,
) -> Result<Vec<u8>, &'static str> {
    let len = head_len(fields.iter().copied(), content_length)?;
    let mut out = busbar_contract::secure::SecureVec::with_capacity(len)
        .map_err(|_| "no memory for the head block")?;
    // Through the SDK's wiping buffer (LINT-RULES LR-117).
    write_head(fields.iter().copied(), content_length, |b| {
        out.extend_from_slice(b)
    });
    Ok(out.into_vec())
}

/// The length of the head block [`render_head`] renders for `fields`, judged as it judges them:
/// `Err` for a field it cannot write as one line (or a block past `usize`).
pub fn head_len<'f>(
    fields: impl Iterator<Item = (&'f str, &'f [u8])> + Clone,
    content_length: Option<usize>,
) -> Result<usize, &'static str> {
    let clean = |v: &[u8]| !v.iter().any(|b| matches!(b, b'\r' | b'\n' | 0));
    fields
        .clone()
        .try_fold(48usize, |n, (name, value)| {
            n.checked_add(name.len())?
                .checked_add(value.len())?
                .checked_add(4)
        })
        .ok_or("head block is too large")?;
    let mut len = b"\r\n".len();
    for (name, value) in fields {
        if name.is_empty() || name.contains(':') || !clean(name.as_bytes()) || !clean(value) {
            return Err("a field cannot be written as one head line");
        }
        if name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        len += name.len() + b": ".len() + value.len() + b"\r\n".len();
    }
    if let Some(n) = content_length {
        let mut digits = [0_u8; 20];
        len += CONTENT_LENGTH_LINE.len() + decimal(n as u64, &mut digits) + b"\r\n".len();
    }
    Ok(len)
}

/// The field line naming a head block's message length, before its digits.
const CONTENT_LENGTH_LINE: &[u8] = b"content-length: ";

/// Write the head block [`render_head`] renders for `fields` (judged by [`head_len`] first) to
/// `out`, a piece at a time, so it can be written straight into a host's buffer.
pub fn write_head<'f>(
    fields: impl Iterator<Item = (&'f str, &'f [u8])>,
    content_length: Option<usize>,
    mut out: impl FnMut(&[u8]),
) {
    for (name, value) in fields {
        if name.eq_ignore_ascii_case("content-length") {
            continue;
        }
        out(name.as_bytes());
        out(b": ");
        out(value);
        out(b"\r\n");
    }
    if let Some(n) = content_length {
        let mut digits = [0_u8; 20];
        let taken = decimal(n as u64, &mut digits);
        out(CONTENT_LENGTH_LINE);
        out(&digits[digits.len() - taken..]);
        out(b"\r\n");
    }
    out(b"\r\n");
}

#[cfg(test)]
#[path = "tests/msg_tests.rs"]
mod tests;
