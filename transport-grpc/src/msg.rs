// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! gRPC-over-HTTP/2 wire framing (`PROTOCOL-HTTP2.md`): length-prefixed messages,
//! `grpc-status`, percent-encoded `grpc-message`, and `grpc-timeout`.

use std::borrow::Cow;

use http::HeaderValue;
use percent_encoding::{percent_encode, AsciiSet, CONTROLS};

/// Length-prefixed gRPC message header size (1 flag byte + 4-byte length).
pub const PREFIX: usize = 5;

pub(crate) use crate::cold::words;

/// Base gRPC `content-type` media type.
pub const CONTENT_TYPE: &str = "application/grpc";

/// Returns `true` if `v` is `application/grpc` (optionally followed by `+` or `;`).
#[must_use]
pub fn is_grpc_content_type(v: &[u8]) -> bool {
    let base = CONTENT_TYPE.as_bytes();
    v.len() >= base.len()
        && v[..base.len()].eq_ignore_ascii_case(base)
        && matches!(v.get(base.len()), None | Some(b'+' | b';'))
}

/// Builds a 5-byte uncompressed gRPC message prefix, or `None` if `len` exceeds `u32::MAX`.
#[must_use]
pub fn prefix(len: usize) -> Option<[u8; PREFIX]> {
    let n = u32::try_from(len).ok()?.to_be_bytes();
    Some([0, n[0], n[1], n[2], n[3]])
}

/// gRPC message framing or encoding error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Bad {
    /// Message has compression flag set when no compression was negotiated.
    Compressed,
    /// Message compression flag is neither 0 nor 1.
    InvalidFlag(u8),
    /// Request `grpc-encoding` names an unsupported compression algorithm.
    Encoding(String),
    /// Declared message length `(actual, limit)` exceeds the configured maximum.
    TooLarge(usize, usize),
    /// Stream ended mid-message.
    Truncated,
}

impl Bad {
    /// Maps the error to a `grpc-status` code (`RESOURCE_EXHAUSTED`, `UNIMPLEMENTED`, or `INTERNAL`).
    #[must_use]
    pub fn status(&self) -> u16 {
        match self {
            Self::TooLarge(..) => RESOURCE_EXHAUSTED,
            Self::Encoding(_) => UNIMPLEMENTED,
            Self::Compressed | Self::InvalidFlag(_) | Self::Truncated => INTERNAL,
        }
    }

    /// Returns the percent-encoded `grpc-message` for this error.
    #[must_use]
    pub fn encoded_message(&self) -> String {
        encode_status_message(words(format_args!("{self}")).as_bytes())
    }
}

/// Returns `Some(Bad::Encoding)` if `v` is not `identity`.
#[must_use]
pub fn unsupported_encoding(v: &[u8]) -> Option<Bad> {
    if v == ACCEPT_ENCODING.as_bytes() {
        return None;
    }
    // Truncate echoed encoding name so refusal headers stay bounded.
    let shown = &v[..v.len().min(ENCODING_NAME_MAX)];
    let name = if shown.len() < v.len() {
        words(format_args!("{}...", shown.escape_ascii()))
    } else {
        words(format_args!("{}", shown.escape_ascii()))
    };
    Some(Bad::Encoding(name))
}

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

/// Constant-memory streaming validator for length-prefixed gRPC message boundaries and size limits.
#[derive(Debug, Clone)]
pub struct FrameCheck {
    max: usize,
    prefix: [u8; PREFIX],
    have: usize,
    owed: usize,
    /// Latches the first framing error so subsequent calls return the same error.
    failed: bool,
}

impl FrameCheck {
    /// Creates a frame checker enforcing `max` payload bytes per message.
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

    /// Validates the next slice of stream bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Bad`] on an invalid/compressed flag or oversize length; subsequent calls replay that error.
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

    /// Returns `true` when all pushed bytes end on a message boundary with no latched error.
    #[must_use]
    pub fn at_boundary(&self) -> bool {
        !self.failed && self.have == 0 && self.owed == 0
    }

    /// Finalizes the stream check.
    ///
    /// # Errors
    ///
    /// Returns the latched error, or [`Bad::Truncated`] if the stream ended mid-message.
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

/// `grpc-status` header name.
pub const GRPC_STATUS: &str = "grpc-status";
/// `grpc-message` header name.
pub const GRPC_MESSAGE: &str = "grpc-message";
/// `grpc-timeout` header name.
pub const GRPC_TIMEOUT: &str = "grpc-timeout";

/// Parses `grpc-timeout` (1-8 decimal digits + case-sensitive unit) into nanoseconds, saturating on overflow.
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

/// Formats remaining nanoseconds using the finest unit fitting 8 digits without extending the budget; 0 renders as `0n`.
#[cfg(test)]
pub(crate) fn timeout_value(remaining_ns: u64) -> String {
    let mut text = [0_u8; TIMEOUT_TEXT_MAX];
    String::from_utf8(timeout_text(remaining_ns, &mut text).to_vec()).expect("digits and a unit")
}

pub(crate) const TIMEOUT_TEXT_MAX: usize = 9;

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

/// `grpc-encoding` header name.
pub const GRPC_ENCODING: &str = "grpc-encoding";
/// `grpc-accept-encoding` header name.
pub const GRPC_ACCEPT_ENCODING: &str = "grpc-accept-encoding";
/// Only supported gRPC message encoding (`identity`).
pub const ACCEPT_ENCODING: &str = "identity";

/// `OK`.
pub const OK: u16 = 0;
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

/// Maps an HTTP status code to `grpc-status` per gRPC's `http-grpc-status-mapping.md`.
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

/// Maps an HTTP/2 error code to `grpc-status` per gRPC-over-HTTP/2 (`PROTOCOL-HTTP2.md`).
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

/// Returns the RFC 9113 §7 name for an HTTP/2 error code, or its hex code if unknown.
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

/// Maps a core refusal status (`E_REFUSE`) to `grpc-status`.
/// Maps `413` and `429` to `RESOURCE_EXHAUSTED` (core budget/rate limits), unlike upstream HTTP `429` (`UNAVAILABLE`).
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

/// Parses canonical `grpc-status` codes `0..=16`; returns `UNKNOWN` otherwise.
#[must_use]
pub fn parse_status(v: &[u8]) -> u16 {
    match v.trim_ascii() {
        [digit @ b'0'..=b'9'] => u16::from(*digit - b'0'),
        [b'1', digit @ b'0'..=b'6'] => 10 + u16::from(*digit - b'0'),
        _ => UNKNOWN,
    }
}

/// Fixed `grpc-message` text for an upstream status code (empty for `OK`).
/// Replaces upstream `grpc-message`/`grpc-status-details-bin` so untrusted prose never reaches core or clients.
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

/// Pre-encoded static `grpc-status` header value for canonical codes `0..=16`.
pub(crate) fn status_header(code: u16) -> HeaderValue {
    const CODES: [&str; 17] = [
        "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15", "16",
    ];
    match CODES.get(usize::from(code)) {
        Some(&s) => HeaderValue::from_static(s),
        None => HeaderValue::from(code),
    }
}

/// Pre-encoded static `grpc-message` header value matching [`far_status_text`] (empty for `OK`).
pub(crate) fn far_status_header(code: u16) -> Option<HeaderValue> {
    let encoded = match code {
        OK => return None,
        CANCELLED => "the%20far%20end%20cancelled%20the%20call",
        INVALID_ARGUMENT => "the%20far%20end%20refused%20the%20call's%20argument%20as%20invalid",
        DEADLINE_EXCEEDED => "the%20far%20end's%20deadline%20for%20the%20call%20passed",
        5 => "the%20far%20end%20found%20no%20such%20entity",
        6 => "the%20far%20end%20says%20the%20entity%20already%20exists",
        PERMISSION_DENIED => "the%20far%20end%20denied%20permission%20for%20the%20call",
        RESOURCE_EXHAUSTED => "the%20far%20end%20ran%20out%20of%20a%20resource%20for%20the%20call",
        9 => "the%20far%20end%20refused%20the%20call%20in%20its%20current%20state",
        10 => "the%20far%20end%20aborted%20the%20call",
        11 => "the%20far%20end%20says%20the%20call%20is%20out%20of%20range",
        UNIMPLEMENTED => "the%20far%20end%20does%20not%20implement%20the%20call",
        INTERNAL => "the%20far%20end%20failed%20the%20call%20with%20an%20internal%20error",
        UNAVAILABLE => "the%20far%20end%20is%20unavailable",
        15 => "the%20far%20end%20lost%20data%20for%20the%20call",
        UNAUTHENTICATED => "the%20far%20end%20did%20not%20authenticate%20the%20call",
        _ => "the%20far%20end%20failed%20the%20call%20for%20an%20unknown%20reason",
    };
    Some(HeaderValue::from_static(encoded))
}

/// Maximum byte length of core refusal text encoded into `grpc-message`.
pub const MESSAGE_TEXT_MAX: usize = 4096;

/// Escapes controls, space, non-ASCII, and `"#%<>` `` ` `` `?{}` (stricter than gRPC's minimum for header/URL safety).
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

/// Percent-encodes `text` for a `grpc-message` header.
#[must_use]
pub fn encode_status_message(text: &[u8]) -> String {
    let mut out = Vec::with_capacity(encoded_len(text));
    encode_status_message_into(text, &mut out);
    String::from_utf8(out).expect("percent-encoding writes ASCII only")
}

fn encoded_len(text: &[u8]) -> usize {
    percent_encode(text, STATUS_MESSAGE_SET).map(str::len).sum()
}

fn encode_status_message_into(text: &[u8], out: &mut Vec<u8>) {
    for piece in percent_encode(text, STATUS_MESSAGE_SET) {
        out.extend_from_slice(piece.as_bytes());
    }
}
