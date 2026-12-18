// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE gRPC LAYER'S BYTES (gRPC over HTTP/2, `PROTOCOL-HTTP2.md`): the length-prefixed message,
//! `grpc-status` and its classes, the percent-encoded `grpc-message`, `grpc-timeout`.
//!
//! A message on this wire, both ways, is its LENGTH-PREFIXED FORM: one flag byte (`0` = not
//! compressed; this transport negotiates no compression, and a call whose `grpc-encoding` names one
//! is answered `UNIMPLEMENTED` with the `grpc-accept-encoding` it takes, [`unsupported_encoding`]),
//! a four-byte big-endian length, the payload. The transport's streams carry these frames as a byte
//! stream (`STREAM_BODY` flags 0, IF §8.7): a `STREAM_BODY` carries any run of the stream's bytes, not
//! one whole frame, and the frames both ends send are checked as they pass by the same cutter.

use std::borrow::Cow;

use percent_encoding::{percent_encode, AsciiSet, CONTROLS};

/// The prefix of a length-prefixed message.
pub const PREFIX: usize = 5;

/// The words of a failure, from `args`: the one place a failure's or refusal's text is built, on
/// the error path that reports it.
pub(crate) fn words(args: std::fmt::Arguments<'_>) -> String {
    // TODO(cold): move to the central `cold` module once it is on dev; until then this module is
    // not marked request-path.
    std::fmt::format(args)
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
    /// every path a message is judged on, both ways and both roles (gRPC's status codes: "received
    /// message larger than max"); `UNIMPLEMENTED` for a compression the door does not take (gRPC's
    /// compression rules, `compression.md`); `INTERNAL` else.
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge(..) => RESOURCE_EXHAUSTED,
            Self::Encoding(_) => UNIMPLEMENTED,
            Self::Compressed | Self::InvalidFlag(_) | Self::Truncated => INTERNAL,
        }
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
    // TODO(cold): a refused call names the encoding it asked for, as text: its first
    // `ENCODING_NAME_MAX` bytes, so the refusal is never much larger than a sane request's name.
    let shown = &v[..v.len().min(ENCODING_NAME_MAX)];
    let mut name = shown.escape_ascii().to_string();
    if shown.len() < v.len() {
        name.push_str("...");
    }
    Some(Bad::Encoding(name))
}

/// The most bytes of a refused `grpc-encoding` value its refusal names.
const ENCODING_NAME_MAX: usize = 64;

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

/// Checks that a byte stream is a sequence of whole length-prefixed messages, holding none of it:
/// every byte is judged as it passes, so a stream carries a message of any size within the limit in
/// constant memory. A prefix is judged the moment its fifth byte arrives (an oversize length is
/// refused before its body does), and the stream's end must fall between messages.
#[derive(Debug, Clone)]
pub struct FrameCheck {
    /// The largest message payload, in bytes.
    max: usize,
    /// The prefix being read, and how many of its bytes are in.
    prefix: [u8; PREFIX],
    have: usize,
    /// Payload bytes the current message still owes.
    owed: usize,
    /// The saved prefix was rejected and must yield the same error on every later call.
    failed: bool,
}

impl FrameCheck {
    /// A checker whose messages are at most `max` payload bytes.
    #[must_use]
    pub fn new(max: usize) -> Self {
        Self {
            max,
            prefix: [0; PREFIX],
            have: 0,
            owed: 0,
            failed: false,
        }
    }

    /// Judge `bytes`, the next bytes of the stream.
    ///
    /// # Errors
    ///
    /// The stream is not a message stream: a compressed or invalid flag, or a message over the
    /// limit. The checker keeps that answer for every later push.
    pub fn push(&mut self, mut bytes: &[u8]) -> Result<(), Bad> {
        if self.failed {
            return self.end();
        }
        while !bytes.is_empty() {
            if self.owed > 0 {
                let n = bytes.len().min(self.owed);
                self.owed -= n;
                bytes = &bytes[n..];
                continue;
            }
            let prefix = match (self.have, bytes.split_first_chunk::<PREFIX>()) {
                (0, Some((prefix, rest))) => {
                    bytes = rest;
                    *prefix
                }
                _ => {
                    let take = (PREFIX - self.have).min(bytes.len());
                    self.prefix[self.have..self.have + take].copy_from_slice(&bytes[..take]);
                    self.have += take;
                    bytes = &bytes[take..];
                    if self.have < PREFIX {
                        break;
                    }
                    self.have = 0;
                    self.prefix
                }
            };
            match self.payload_len(prefix) {
                Ok(n) => self.owed = n,
                Err(bad) => {
                    self.prefix = prefix;
                    self.failed = true;
                    return Err(bad);
                }
            }
        }
        Ok(())
    }

    fn payload_len(&self, [flag, length @ ..]: [u8; PREFIX]) -> Result<usize, Bad> {
        match flag {
            0 => {}
            1 => return Err(Bad::Compressed),
            other => return Err(Bad::InvalidFlag(other)),
        }
        let len = u32::from_be_bytes(length) as usize;
        if len > self.max {
            return Err(Bad::TooLarge(len, self.max));
        }
        Ok(len)
    }

    /// Whether the bytes judged so far end between messages.
    #[must_use]
    pub fn at_boundary(&self) -> bool {
        !self.failed && self.have == 0 && self.owed == 0
    }

    /// The stream ended.
    ///
    /// # Errors
    ///
    /// [`Bad::Truncated`] when it ended inside a message.
    pub fn end(&self) -> Result<(), Bad> {
        if self.failed {
            self.payload_len(self.prefix).map(|_| ())
        } else if self.at_boundary() {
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
pub(crate) fn timeout_value(remaining_ns: u64) -> String {
    let mut text = [0_u8; TIMEOUT_TEXT_MAX];
    String::from_utf8(timeout_text(remaining_ns, &mut text).to_vec()).expect("digits and a unit")
}

/// The longest `grpc-timeout` value: eight digits and the unit.
pub(crate) const TIMEOUT_TEXT_MAX: usize = 9;

/// [`timeout_value`]'s text, written into `text` (no allocation).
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
const CANCELLED: u16 = 1;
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

/// The `grpc-status` a refusal's neutral status (`emit(E_REFUSE)`'s arg) stands for on a call's
/// end: the HTTP-to-status table, with `413` and `429` as `RESOURCE_EXHAUSTED`.
///
/// A refusal is core ending the call by its own limits, so a `429` there is a budget or rate limit
/// spent, which gRPC names `RESOURCE_EXHAUSTED`; C-TRANSPORT-REFUSE (ABI-MIN3-INTERFACE §14) pins
/// `emit(E_REFUSE, 429, "budget")` to `grpc-status` 8. A dialled far end's bare HTTP `429` still
/// reads `UNAVAILABLE` ([`status_of_http`]), as gRPC's HTTP mapping says.
#[must_use]
pub fn status_of_refusal(status: u32) -> u16 {
    match status {
        s if s == u32::from(http::StatusCode::PAYLOAD_TOO_LARGE.as_u16())
            || s == u32::from(http::StatusCode::TOO_MANY_REQUESTS.as_u16()) =>
        {
            RESOURCE_EXHAUSTED
        }
        s => u16::try_from(s).map_or(UNKNOWN, status_of_http),
    }
}

/// A `grpc-status` value, read: the canonical codes are `0..=16`; anything else is `UNKNOWN`.
#[must_use]
pub fn parse_status(v: &[u8]) -> u16 {
    match v.trim_ascii() {
        [digit @ b'0'..=b'9'] => u16::from(*digit - b'0'),
        [b'1', digit @ b'0'..=b'6'] => 10 + u16::from(*digit - b'0'),
        _ => UNKNOWN,
    }
}

/// The fixed sentence a dialled far end's status `code` reaches core with as its `grpc-message`, in
/// place of the far end's own words (empty for `OK`: no message). A far end's `grpc-message` and
/// `grpc-status-details-bin` are its prose: they never reach core, another kind or a client.
#[must_use]
pub fn far_status_text(code: u16) -> &'static str {
    match code {
        OK => "",
        CANCELLED => "the far end cancelled the call",
        INVALID_ARGUMENT => "the far end refused the call's argument as invalid",
        DEADLINE_EXCEEDED => "the far end's deadline for the call passed",
        5 => "the far end found no such entity",
        6 => "the far end says the entity already exists",
        PERMISSION_DENIED => "the far end denied permission for the call",
        RESOURCE_EXHAUSTED => "the far end ran out of a resource for the call",
        9 => "the far end refused the call in its current state",
        10 => "the far end aborted the call",
        11 => "the far end says the call is out of range",
        UNIMPLEMENTED => "the far end does not implement the call",
        INTERNAL => "the far end failed the call with an internal error",
        UNAVAILABLE => "the far end is unavailable",
        15 => "the far end lost data for the call",
        UNAUTHENTICATED => "the far end did not authenticate the call",
        _ => "the far end failed the call for an unknown reason",
    }
}

/// The most bytes of the text core writes for a refusal (`emit(E_REFUSE)`) that its `grpc-message` carries.
pub const MESSAGE_TEXT_MAX: usize = 4096;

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
