// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden::transport`, which this repository
//! does not link): drives this plugin's linked image through its real entries, the crossings core makes, on a fixed
//! clock, and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal
//! transcripts are identical wire bytes, save two per-run values written as fixed placeholders (see [`recorded`]).

use std::collections::VecDeque;
use std::fmt::Write as _;

use busbar_plugin_sdk::ffi::header::OPEN_DRY_RUN;
use busbar_plugin_sdk::ffi::host::{Instance, OpenAnswer, OutLease, Session};
use busbar_plugin_sdk::ffi::image::Admitted;
use busbar_plugin_sdk::ffi::LinkedPlugin;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::host_vt::{host, CryptoOut, HostCrypto, Req, StreamDigest};
use busbar_plugin_sdk::transport as tp;
use busbar_plugin_sdk::types::{Bytes, Call, Slice, Status};
/// Deterministic stand-in crypto: every answer is a mix (FNV-1a lanes) of the algorithm, the key and the data, as long
/// as that algorithm's real output, and `random` is a counter mix; so a transcript is the same on every run and a
/// handshake that digests or draws random bytes still completes.
struct NoCrypto;

fn mix(alg: u32, key: &[u8], parts: &[&[u8]], len: usize) -> Vec<u8> {
    let mut out = vec![0_u8; len];
    for (lane, chunk) in out.chunks_mut(8).enumerate() {
        let mut hash = 0xcbf2_9ce4_8422_2325_u64 ^ lane as u64;
        let head = alg.to_le_bytes();
        for byte in head
            .iter()
            .chain(key)
            .chain(parts.iter().copied().flatten())
        {
            hash = (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        chunk.copy_from_slice(&hash.to_le_bytes()[..chunk.len()]);
    }
    out
}

fn out_len(alg: u32) -> usize {
    use busbar_plugin_sdk::host::alg as a;
    match alg {
        a::SHA1 | a::HMAC_SHA1 => 20,
        a::SHA384 | a::HMAC_SHA384 => 48,
        a::SHA512 | a::HMAC_SHA512 => 64,
        _ => 32,
    }
}

struct MixStream {
    alg: u32,
    bytes: Vec<u8>,
}

impl StreamDigest for MixStream {
    fn update(&mut self, data: &[u8]) {
        self.bytes.extend_from_slice(data);
    }
    fn finish(self: Box<Self>) -> CryptoOut {
        let m = mix(self.alg, &[], &[&self.bytes], out_len(self.alg));
        CryptoOut::written(m.len(), |out| {
            out.copy_from_slice(&m);
            Ok(())
        })
    }
}

impl HostCrypto for NoCrypto {
    fn crypto(r: &Req<'_>) -> CryptoOut {
        let m = mix(r.alg, r.key, &[r.data], out_len(r.alg));
        CryptoOut::written(m.len(), |out| {
            out.copy_from_slice(&m);
            Ok(())
        })
    }
    fn random(out: &mut [u8]) -> Result<(), u32> {
        static CALLS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let call = CALLS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out.copy_from_slice(&mix(0, &call.to_le_bytes(), &[], out.len()));
        Ok(())
    }
    fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> Result<[u8; 32], u32> {
        let m = mix(busbar_plugin_sdk::host::alg::HMAC_SHA256, key, parts, 32);
        Ok(m.try_into().expect("32 bytes"))
    }
    fn digest_stream(alg: u32) -> Result<Box<dyn StreamDigest>, u32> {
        Ok(Box::new(MixStream {
            alg,
            bytes: Vec::new(),
        }))
    }
}

/// The answer block every crossing writes into (16 MiB, the reply cap).
const MAX_OUT: usize = 16 << 20;

/// One crossing, recorded as a line. Returns its answer bytes.
fn cross(
    log: &mut String,
    conn: &mut Conn,
    label: &str,
    f: impl FnOnce(&mut OutLease) -> Status,
) -> Vec<u8> {
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let status = f(&mut lease);
    let bytes = lease.with_answer(<[u8]>::to_vec);
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes, conn) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// The answer as recorded. The records are parsed (tag u16, reserved u16, body length u32, body, padded to 8) and two
/// per-run values are written as fixed placeholders; every other byte is kept as answered, save HTTP/2 header blocks:
/// - an `open` answer's INSTANCE record body is the boxed instance's heap address (a per-run handle): zero;
/// - the value of a `date` header the plugin or hyper made, in the session's connection bytes (its WIRE_PART tails),
///   is the wall clock of the second it ran in: [`DATE_MASK`] ([`date_value`]; a date the steps supplied is kept);
/// - an HTTP/2 HEADERS frame's header block is recorded in canonical form ([`Conn::canonical`]): its header list,
///   free of the encoder's dynamic-table state, which a date crossing a second changes.
///
/// When a record's length (or a HEADERS frame's) changes, it is restated and the record padded again.
fn recorded(label: &str, answer: &[u8], conn: &mut Conn) -> Vec<u8> {
    let open = label == "open" || label.starts_with("open.");
    let mut out = Vec::with_capacity(answer.len());
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(answer, at) {
        let end = at + 8 + len.next_multiple_of(8);
        let Some(whole) = answer.get(at..end) else {
            break;
        };
        let (head, rest) = whole.split_at(8);
        let body = rest.get(..len).unwrap_or_default();
        if open && rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            out.extend_from_slice(head);
            out.extend_from_slice(&[0; 8]);
        } else if rec_tag == tp::tag::WIRE_PART && len > WIRE_PART_HEAD {
            let (part, tail) = body.split_at(WIRE_PART_HEAD);
            match conn.part(tail) {
                Some(masked) => push_record(&mut out, head, &[part, &masked].concat()),
                None => out.extend_from_slice(whole),
            }
        } else {
            if rec_tag == tp::tag::WIRE_SEALED {
                // Bytes the engine writes into the connection, unseen here: the frames that follow cannot be read.
                conn.lost = true;
            }
            out.extend_from_slice(whole);
        }
        at = end;
    }
    out.extend_from_slice(answer.get(at..).unwrap_or_default());
    out
}

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian): its tag and body length.
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

/// A record with `head`'s tag and reserved half-word and a new `body`: its length restated, padded to 8 with zeros.
fn push_record(out: &mut Vec<u8>, head: &[u8], body: &[u8]) {
    out.extend_from_slice(head.get(..4).unwrap_or_default());
    out.extend_from_slice(&u32::try_from(body.len()).unwrap_or(u32::MAX).to_ne_bytes());
    out.extend_from_slice(body);
    out.resize(out.len() + body.len().next_multiple_of(8) - body.len(), 0);
}

/// A WIRE_PART body's fixed head (stream u64, class u32, reserved u32); the connection bytes follow it.
const WIRE_PART_HEAD: usize = 16;

/// Every recorded `date` header value the plugin or hyper made: a fixed placeholder as long as an IMF-fixdate (29
/// octets).
const DATE_MASK: &[u8] = b"Thu, 01 Jan 1970 00:00:00 GMT";

/// The `date` a transcript's own steps state on a head they hand the plugin. A head that carries it passes it
/// through, so it is recorded as answered (never masked): the transcript shows a stated date goes out unchanged.
pub const SUPPLIED_DATE: &[u8] = b"Sun, 06 Nov 1994 08:49:37 GMT";

/// A `date` field's value as recorded: [`SUPPLIED_DATE`] as answered, any other (the wall clock of the second the
/// run made it in) as [`DATE_MASK`].
fn date_value(value: &[u8]) -> &[u8] {
    if value == SUPPLIED_DATE {
        value
    } else {
        DATE_MASK
    }
}

/// The HTTP/2 client connection preface.
const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// What the recorder has read of the current session's connection bytes (its WIRE_PART tails, in order), to find
/// every answer head in them.
struct Conn {
    /// Unknown before the first part: HTTP/1 (heads in text) or HTTP/2 (frames, heads in HPACK).
    h2: Option<bool>,
    /// The bytes could not be followed (sealed bytes, or an HTTP/2 header block not whole in one part): nothing is
    /// rewritten from here, so a `date` that follows stays as answered and the transcript shows it.
    lost: bool,
    /// HTTP/2: the bytes of the current frame (or of the preface) still to pass, which run on into later parts.
    skip: usize,
    /// HTTP/2: the start of a frame header split across parts.
    partial: Vec<u8>,
    /// HTTP/2: the HPACK dynamic table of these bytes as the encoder keeps it (newest first): name and value.
    table: VecDeque<(Vec<u8>, Vec<u8>)>,
    /// HTTP/2: the dynamic table's size and its maximum.
    size: usize,
    max: usize,
}

impl Conn {
    fn new() -> Self {
        Self {
            h2: None,
            lost: false,
            skip: 0,
            partial: Vec::new(),
            table: VecDeque::new(),
            size: 0,
            max: 4096,
        }
    }

    /// A new session's connection: nothing read yet.
    fn renew(&mut self) -> &mut Self {
        *self = Self::new();
        self
    }

    /// One WIRE_PART tail as recorded, or `None` when it is recorded as answered.
    fn part(&mut self, tail: &[u8]) -> Option<Vec<u8>> {
        if self.lost {
            return None;
        }
        let h2 = match self.h2 {
            Some(h2) => h2,
            None => {
                let preface = tail.starts_with(PREFACE);
                if preface {
                    self.skip = PREFACE.len();
                }
                // A server's HTTP/2 bytes open with its SETTINGS frame (type 4, stream 0).
                let settings = tail.get(3) == Some(&4) && tail.get(5..9) == Some(&[0; 4][..]);
                *self.h2.insert(preface || settings)
            }
        };
        let mut bytes = tail.to_vec();
        let changed = if h2 {
            self.frames(&mut bytes)
        } else {
            heads(&mut bytes)
        };
        changed.then_some(bytes)
    }

    /// HTTP/2: walks the frames (length u24, type, flags, stream u32, payload) and records each HEADERS frame's
    /// header block in its canonical form ([`Conn::canonical`]), the frame's length restated. True when one was.
    fn frames(&mut self, bytes: &mut Vec<u8>) -> bool {
        const HEADERS: u8 = 0x1;
        const CONTINUATION: u8 = 0x9;
        let mut changed = false;
        let mut at = 0;
        loop {
            let left = bytes.len() - at;
            if left == 0 {
                return changed;
            }
            if self.skip > 0 {
                let n = self.skip.min(left);
                self.skip -= n;
                at += n;
                continue;
            }
            if !self.partial.is_empty() || left < 9 {
                // A frame header split across parts: its payload starts in a later part.
                let take = (9 - self.partial.len()).min(left);
                self.partial
                    .extend_from_slice(bytes.get(at..at + take).unwrap_or_default());
                at += take;
                if let Ok(head) = <[u8; 9]>::try_from(&self.partial[..]) {
                    self.partial.clear();
                    if head[3] == HEADERS || head[3] == CONTINUATION {
                        self.lost = true;
                        return changed;
                    }
                    self.skip = frame_len(&head);
                }
                continue;
            }
            let Some(head) = bytes
                .get(at..at + 9)
                .and_then(|h| <[u8; 9]>::try_from(h).ok())
            else {
                return changed;
            };
            let len = frame_len(&head);
            let end = at + 9 + len;
            if head[3] != HEADERS && head[3] != CONTINUATION {
                self.skip = len;
                at += 9;
                continue;
            }
            let payload = match bytes.get(at + 9..end) {
                Some(payload) if head[3] == HEADERS => self.block(head[4], payload),
                _ => None,
            };
            let Some(payload) = payload else {
                // A header block not whole in this one frame of this one part.
                self.lost = true;
                return changed;
            };
            let new_len = u32::try_from(payload.len())
                .unwrap_or(u32::MAX)
                .to_be_bytes();
            let frame: Vec<u8> = new_len[1..]
                .iter()
                .chain(&head[3..])
                .chain(&payload)
                .copied()
                .collect();
            at += frame.len();
            bytes.splice(at - frame.len()..end, frame);
            changed = true;
        }
    }

    /// A HEADERS frame's payload (`flags`: PADDED adds a pad length and padding, PRIORITY five bytes) with its header
    /// block in canonical form; `None` when the block continues in a CONTINUATION frame or cannot be read.
    fn block(&mut self, flags: u8, payload: &[u8]) -> Option<Vec<u8>> {
        const END_HEADERS: u8 = 0x4;
        const PADDED: u8 = 0x8;
        const PRIORITY: u8 = 0x20;
        if flags & END_HEADERS == 0 {
            return None;
        }
        let (pad, mut from) = if flags & PADDED == 0 {
            (0, 0)
        } else {
            (usize::from(*payload.first()?), 1)
        };
        if flags & PRIORITY != 0 {
            from += 5;
        }
        let to = payload.len().checked_sub(pad)?;
        let canonical = self.canonical(payload.get(from..to)?)?;
        Some([payload.get(..from)?, &canonical, payload.get(to..)?].concat())
    }

    /// An HPACK header block (RFC 7541 §6) in canonical form: decoded through the static and dynamic tables (the
    /// dynamic one kept as the encoder keeps it), then every field, in order, re-encoded as a literal without
    /// indexing with a literal name and plain (not Huffman) strings, and no table size update. Why: h2's encoder
    /// indexes `date` in its dynamic table, so when a run crosses a second between two answers on one connection
    /// it adds a second entry and every later index moves; the canonical form holds the header list only, the
    /// same on every run. The `date` value is then recorded by [`date_value`]. `None` when it cannot be read.
    fn canonical(&mut self, block: &[u8]) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(block.len() * 2);
        let mut at = 0;
        while let Some(&first) = block.get(at) {
            let (name, value) = if first & 0x80 != 0 {
                // An indexed field.
                self.entry(int(block, &mut at, 7)?)?
            } else if first & 0xe0 == 0x20 {
                // A dynamic table size update.
                self.max = int(block, &mut at, 5)?;
                self.evict();
                continue;
            } else {
                // A literal field: with incremental indexing (01), without indexing (0000) or never indexed (0001).
                let indexing = first & 0xc0 == 0x40;
                let index = int(block, &mut at, if indexing { 6 } else { 4 })?;
                let name = if index == 0 {
                    string(block, &mut at)?
                } else {
                    self.entry(index)?.0
                };
                let value = string(block, &mut at)?;
                if indexing {
                    self.insert(name.clone(), value.clone());
                }
                (name, value)
            };
            out.push(0);
            literal(&mut out, &name);
            if name == b"date" {
                literal(&mut out, date_value(&value));
            } else {
                literal(&mut out, &value);
            }
        }
        Some(out)
    }

    /// Table entry `index` (1 to 61 the static table, then the dynamic table, newest first): name and value.
    fn entry(&self, index: usize) -> Option<(Vec<u8>, Vec<u8>)> {
        match index.checked_sub(STATIC_TABLE.len() + 1) {
            None => {
                let (name, value) = STATIC_TABLE.get(index.checked_sub(1)?)?;
                Some((name.as_bytes().to_vec(), value.as_bytes().to_vec()))
            }
            Some(dynamic) => self.table.get(dynamic).cloned(),
        }
    }

    /// A field added to the dynamic table (its size: name, value and 32 octets), the oldest evicted to fit.
    fn insert(&mut self, name: Vec<u8>, value: Vec<u8>) {
        self.size += name.len() + value.len() + 32;
        self.table.push_front((name, value));
        self.evict();
    }

    fn evict(&mut self) {
        while self.size > self.max {
            let Some((name, value)) = self.table.pop_back() else {
                break;
            };
            self.size -= name.len() + value.len() + 32;
        }
    }
}

/// An HTTP/2 frame header's payload length.
fn frame_len(head: &[u8; 9]) -> usize {
    usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]])).unwrap_or(usize::MAX)
}

/// A plain HPACK string literal (H = 0): its length (7-bit prefix integer, RFC 7541 §5.1) and its octets.
fn literal(out: &mut Vec<u8>, octets: &[u8]) {
    let mut len = octets.len();
    if len < 0x7f {
        out.push(u8::try_from(len).unwrap_or(0));
    } else {
        out.push(0x7f);
        len -= 0x7f;
        while len >= 0x80 {
            out.push(u8::try_from(len % 0x80).unwrap_or(0) | 0x80);
            len /= 0x80;
        }
        out.push(u8::try_from(len).unwrap_or(0));
    }
    out.extend_from_slice(octets);
}

/// HTTP/1: every answer head the part starts with (a status line `HTTP/1.x`, field lines, the empty line; an interim
/// head may be followed by the final one): its `date` field's value is recorded by [`date_value`]. True when one
/// was masked.
fn heads(bytes: &mut Vec<u8>) -> bool {
    let mut masked = false;
    let mut at = 0;
    while bytes
        .get(at..)
        .is_some_and(|rest| rest.starts_with(b"HTTP/1."))
    {
        let Some(mut line) = line_end(bytes, at).map(|eol| eol + 2) else {
            return masked;
        };
        loop {
            let Some(eol) = line_end(bytes, line) else {
                return masked;
            };
            if eol == line {
                at = eol + 2;
                break;
            }
            let field = bytes.get(line..eol).unwrap_or_default();
            let value = field
                .iter()
                .position(|b| *b == b':')
                .filter(|colon| field[..*colon].eq_ignore_ascii_case(b"date"))
                .map(|colon| {
                    let blank = field[colon + 1..]
                        .iter()
                        .take_while(|b| **b == b' ' || **b == b'\t')
                        .count();
                    line + colon + 1 + blank
                })
                .filter(|from| bytes.get(*from..eol) != Some(SUPPLIED_DATE));
            line = match value {
                Some(from) => {
                    bytes.splice(from..eol, DATE_MASK.iter().copied());
                    masked = true;
                    from + DATE_MASK.len() + 2
                }
                None => eol + 2,
            };
        }
    }
    masked
}

/// Where the line starting at `from` ends (its CR LF).
fn line_end(bytes: &[u8], from: usize) -> Option<usize> {
    let at = bytes.get(from..)?.windows(2).position(|w| w == b"\r\n")?;
    Some(from + at)
}

/// An HPACK integer with an `n`-bit prefix (RFC 7541 §5.1) at `at`, which moves past it.
fn int(block: &[u8], at: &mut usize, n: u32) -> Option<usize> {
    let mask = (1_u8 << n) - 1;
    let mut value = usize::from(*block.get(*at)? & mask);
    *at += 1;
    if value < usize::from(mask) {
        return Some(value);
    }
    let mut shift = 0;
    loop {
        let byte = *block.get(*at)?;
        *at += 1;
        value = value.checked_add(usize::from(byte & 0x7f).checked_shl(shift)?)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
}

/// An HPACK string literal (RFC 7541 §5.2) at `at`, which moves past it: its octets, Huffman-decoded when so coded.
fn string(block: &[u8], at: &mut usize) -> Option<Vec<u8>> {
    let huffman = *block.get(*at)? & 0x80 != 0;
    let len = int(block, at, 7)?;
    let raw = block.get(*at..*at + len)?;
    *at += len;
    if huffman {
        unhuffman(raw)
    } else {
        Some(raw.to_vec())
    }
}

/// The octets of an HPACK Huffman string (RFC 7541 §5.2, Appendix B): codes read bit by bit, then at most seven
/// padding one-bits.
fn unhuffman(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let (mut code, mut bits) = (0_u32, 0_u8);
    for byte in raw {
        for shift in (0..8).rev() {
            code = (code << 1) | u32::from((byte >> shift) & 1);
            bits += 1;
            if let Some(sym) = HUFFMAN.iter().position(|&(n, c)| n == bits && c == code) {
                out.push(u8::try_from(sym).ok()?);
                (code, bits) = (0, 0);
            } else if bits >= 30 {
                return None;
            }
        }
    }
    (bits <= 7 && code == (1 << bits) - 1).then_some(out)
}

/// The HPACK static table (RFC 7541 Appendix A), entries 1 to 61: name and value.
const STATIC_TABLE: [(&str, &str); 61] = [
    (":authority", ""),
    (":method", "GET"),
    (":method", "POST"),
    (":path", "/"),
    (":path", "/index.html"),
    (":scheme", "http"),
    (":scheme", "https"),
    (":status", "200"),
    (":status", "204"),
    (":status", "206"),
    (":status", "304"),
    (":status", "400"),
    (":status", "404"),
    (":status", "500"),
    ("accept-charset", ""),
    ("accept-encoding", "gzip, deflate"),
    ("accept-language", ""),
    ("accept-ranges", ""),
    ("accept", ""),
    ("access-control-allow-origin", ""),
    ("age", ""),
    ("allow", ""),
    ("authorization", ""),
    ("cache-control", ""),
    ("content-disposition", ""),
    ("content-encoding", ""),
    ("content-language", ""),
    ("content-length", ""),
    ("content-location", ""),
    ("content-range", ""),
    ("content-type", ""),
    ("cookie", ""),
    ("date", ""),
    ("etag", ""),
    ("expect", ""),
    ("expires", ""),
    ("from", ""),
    ("host", ""),
    ("if-match", ""),
    ("if-modified-since", ""),
    ("if-none-match", ""),
    ("if-range", ""),
    ("if-unmodified-since", ""),
    ("last-modified", ""),
    ("link", ""),
    ("location", ""),
    ("max-forwards", ""),
    ("proxy-authenticate", ""),
    ("proxy-authorization", ""),
    ("range", ""),
    ("referer", ""),
    ("refresh", ""),
    ("retry-after", ""),
    ("server", ""),
    ("set-cookie", ""),
    ("strict-transport-security", ""),
    ("transfer-encoding", ""),
    ("user-agent", ""),
    ("vary", ""),
    ("via", ""),
    ("www-authenticate", ""),
];

/// The HPACK Huffman code (RFC 7541 Appendix B) of octets 0 to 255: (bit length, code).
static HUFFMAN: [(u8, u32); 256] = [
    (13, 0x1ff8),
    (23, 0x7fffd8),
    (28, 0xfffffe2),
    (28, 0xfffffe3),
    (28, 0xfffffe4),
    (28, 0xfffffe5),
    (28, 0xfffffe6),
    (28, 0xfffffe7),
    (28, 0xfffffe8),
    (24, 0xffffea),
    (30, 0x3ffffffc),
    (28, 0xfffffe9),
    (28, 0xfffffea),
    (30, 0x3ffffffd),
    (28, 0xfffffeb),
    (28, 0xfffffec),
    (28, 0xfffffed),
    (28, 0xfffffee),
    (28, 0xfffffef),
    (28, 0xffffff0),
    (28, 0xffffff1),
    (28, 0xffffff2),
    (30, 0x3ffffffe),
    (28, 0xffffff3),
    (28, 0xffffff4),
    (28, 0xffffff5),
    (28, 0xffffff6),
    (28, 0xffffff7),
    (28, 0xffffff8),
    (28, 0xffffff9),
    (28, 0xffffffa),
    (28, 0xffffffb),
    (6, 0x14),
    (10, 0x3f8),
    (10, 0x3f9),
    (12, 0xffa),
    (13, 0x1ff9),
    (6, 0x15),
    (8, 0xf8),
    (11, 0x7fa),
    (10, 0x3fa),
    (10, 0x3fb),
    (8, 0xf9),
    (11, 0x7fb),
    (8, 0xfa),
    (6, 0x16),
    (6, 0x17),
    (6, 0x18),
    (5, 0x0),
    (5, 0x1),
    (5, 0x2),
    (6, 0x19),
    (6, 0x1a),
    (6, 0x1b),
    (6, 0x1c),
    (6, 0x1d),
    (6, 0x1e),
    (6, 0x1f),
    (7, 0x5c),
    (8, 0xfb),
    (15, 0x7ffc),
    (6, 0x20),
    (12, 0xffb),
    (10, 0x3fc),
    (13, 0x1ffa),
    (6, 0x21),
    (7, 0x5d),
    (7, 0x5e),
    (7, 0x5f),
    (7, 0x60),
    (7, 0x61),
    (7, 0x62),
    (7, 0x63),
    (7, 0x64),
    (7, 0x65),
    (7, 0x66),
    (7, 0x67),
    (7, 0x68),
    (7, 0x69),
    (7, 0x6a),
    (7, 0x6b),
    (7, 0x6c),
    (7, 0x6d),
    (7, 0x6e),
    (7, 0x6f),
    (7, 0x70),
    (7, 0x71),
    (7, 0x72),
    (8, 0xfc),
    (7, 0x73),
    (8, 0xfd),
    (13, 0x1ffb),
    (19, 0x7fff0),
    (13, 0x1ffc),
    (14, 0x3ffc),
    (6, 0x22),
    (15, 0x7ffd),
    (5, 0x3),
    (6, 0x23),
    (5, 0x4),
    (6, 0x24),
    (5, 0x5),
    (6, 0x25),
    (6, 0x26),
    (6, 0x27),
    (5, 0x6),
    (7, 0x74),
    (7, 0x75),
    (6, 0x28),
    (6, 0x29),
    (6, 0x2a),
    (5, 0x7),
    (6, 0x2b),
    (7, 0x76),
    (6, 0x2c),
    (5, 0x8),
    (5, 0x9),
    (6, 0x2d),
    (7, 0x77),
    (7, 0x78),
    (7, 0x79),
    (7, 0x7a),
    (7, 0x7b),
    (15, 0x7ffe),
    (11, 0x7fc),
    (14, 0x3ffd),
    (13, 0x1ffd),
    (28, 0xffffffc),
    (20, 0xfffe6),
    (22, 0x3fffd2),
    (20, 0xfffe7),
    (20, 0xfffe8),
    (22, 0x3fffd3),
    (22, 0x3fffd4),
    (22, 0x3fffd5),
    (23, 0x7fffd9),
    (22, 0x3fffd6),
    (23, 0x7fffda),
    (23, 0x7fffdb),
    (23, 0x7fffdc),
    (23, 0x7fffdd),
    (23, 0x7fffde),
    (24, 0xffffeb),
    (23, 0x7fffdf),
    (24, 0xffffec),
    (24, 0xffffed),
    (22, 0x3fffd7),
    (23, 0x7fffe0),
    (24, 0xffffee),
    (23, 0x7fffe1),
    (23, 0x7fffe2),
    (23, 0x7fffe3),
    (23, 0x7fffe4),
    (21, 0x1fffdc),
    (22, 0x3fffd8),
    (23, 0x7fffe5),
    (22, 0x3fffd9),
    (23, 0x7fffe6),
    (23, 0x7fffe7),
    (24, 0xffffef),
    (22, 0x3fffda),
    (21, 0x1fffdd),
    (20, 0xfffe9),
    (22, 0x3fffdb),
    (22, 0x3fffdc),
    (23, 0x7fffe8),
    (23, 0x7fffe9),
    (21, 0x1fffde),
    (23, 0x7fffea),
    (22, 0x3fffdd),
    (22, 0x3fffde),
    (24, 0xfffff0),
    (21, 0x1fffdf),
    (22, 0x3fffdf),
    (23, 0x7fffeb),
    (23, 0x7fffec),
    (21, 0x1fffe0),
    (21, 0x1fffe1),
    (22, 0x3fffe0),
    (21, 0x1fffe2),
    (23, 0x7fffed),
    (22, 0x3fffe1),
    (23, 0x7fffee),
    (23, 0x7fffef),
    (20, 0xfffea),
    (22, 0x3fffe2),
    (22, 0x3fffe3),
    (22, 0x3fffe4),
    (23, 0x7ffff0),
    (22, 0x3fffe5),
    (22, 0x3fffe6),
    (23, 0x7ffff1),
    (26, 0x3ffffe0),
    (26, 0x3ffffe1),
    (20, 0xfffeb),
    (19, 0x7fff1),
    (22, 0x3fffe7),
    (23, 0x7ffff2),
    (22, 0x3fffe8),
    (25, 0x1ffffec),
    (26, 0x3ffffe2),
    (26, 0x3ffffe3),
    (26, 0x3ffffe4),
    (27, 0x7ffffde),
    (27, 0x7ffffdf),
    (26, 0x3ffffe5),
    (24, 0xfffff1),
    (25, 0x1ffffed),
    (19, 0x7fff2),
    (21, 0x1fffe3),
    (26, 0x3ffffe6),
    (27, 0x7ffffe0),
    (27, 0x7ffffe1),
    (26, 0x3ffffe7),
    (27, 0x7ffffe2),
    (24, 0xfffff2),
    (21, 0x1fffe4),
    (21, 0x1fffe5),
    (26, 0x3ffffe8),
    (26, 0x3ffffe9),
    (28, 0xffffffd),
    (27, 0x7ffffe3),
    (27, 0x7ffffe4),
    (27, 0x7ffffe5),
    (20, 0xfffec),
    (24, 0xfffff3),
    (20, 0xfffed),
    (21, 0x1fffe6),
    (22, 0x3fffe9),
    (21, 0x1fffe7),
    (21, 0x1fffe8),
    (23, 0x7ffff3),
    (22, 0x3fffea),
    (22, 0x3fffeb),
    (25, 0x1ffffee),
    (25, 0x1ffffef),
    (24, 0xfffff4),
    (24, 0xfffff5),
    (26, 0x3ffffea),
    (23, 0x7ffff4),
    (26, 0x3ffffeb),
    (27, 0x7ffffe6),
    (26, 0x3ffffec),
    (26, 0x3ffffed),
    (27, 0x7ffffe7),
    (27, 0x7ffffe8),
    (27, 0x7ffffe9),
    (27, 0x7ffffea),
    (27, 0x7ffffeb),
    (28, 0xffffffe),
    (27, 0x7ffffec),
    (27, 0x7ffffed),
    (27, 0x7ffffee),
    (27, 0x7ffffef),
    (27, 0x7fffff0),
    (26, 0x3ffffee),
];

/// The clock a transport transcript reads: fixed, so WAKE_AT and clock-derived bytes never vary between runs.
extern "C" fn fixed_clock(_: busbar_plugin_sdk::ffi::Ctx<'_>) -> u64 {
    1_000_000_000
}

/// The host a transport transcript runs on: `HOST`'s table with both clocks fixed.
static FIXED: Host = {
    let base = host::<NoCrypto>();
    Host::new(
        0,
        busbar_plugin_sdk::ffi::HostFns {
            now: Some(fixed_clock),
            mono: Some(fixed_clock),
            ..*base.fns()
        },
    )
};

/// One crossing of a transport transcript (the session ones go to the session the last `Begin` opened).
pub enum Step<'a> {
    Offer(u32),
    Begin(tp::ConnInfo<'a>),
    Ingest(&'a [u8]),
    Emit {
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: &'a [&'a [u8]],
    },
    Timer,
    /// Drop the session (core's cancel), recorded as its own line.
    Drop,
}

/// A transport image's transcript: describe; check, then open, with `settings`; then every step, one line each,
/// on a fixed clock (`mono_ns` 1e9 in every call and from the host).
pub fn transport(plugin: &'static LinkedPlugin, settings: &[u8], steps: &[Step<'_>]) -> String {
    const NOW: u64 = 1_000_000_000;
    let mut log = String::new();
    // The current session's connection bytes, as the recorder follows them (a new one per `Begin`).
    let mut wire = Conn::new();
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, &mut wire, "describe", |lease| {
        image.describe(&FIXED, lease)
    });
    let open =
        |flags, lease: &mut OutLease, inst: &mut Option<Instance<tp::Marker>>| match image
            .open::<tp::Marker>(&FIXED, settings.to_vec(), flags, lease)
        {
            OpenAnswer::Done(status, opened) => {
                *inst = opened;
                status
            }
            OpenAnswer::Chain(_) => Status::FAULT,
        };
    cross(&mut log, &mut wire, "check", |lease| {
        open(OPEN_DRY_RUN, lease, &mut None)
    });
    let mut inst = None;
    cross(&mut log, &mut wire, "open", |lease| {
        open(0, lease, &mut inst)
    });
    let Some(inst) = inst.map(std::sync::Arc::new) else {
        return log;
    };
    let mut session: Option<Session<tp::Marker>> = None;
    for (n, step) in steps.iter().enumerate() {
        let on = |session: &mut Option<Session<tp::Marker>>,
                  slot: usize,
                  lease: &mut OutLease,
                  call: &Call<'_>| match session.as_mut() {
            Some(s) => s.call(slot, call, lease),
            None => Status::FAULT,
        };
        match step {
            Step::Offer(role) => cross(&mut log, &mut wire, &format!("{n}.offer"), |lease| {
                tp::pack::offer(NOW, *role, |c| inst.call(tp::slot::offer, c, lease))
            }),
            Step::Begin(conn) => cross(&mut log, wire.renew(), &format!("{n}.begin"), |lease| {
                let (status, opened) =
                    tp::pack::begin(NOW, conn, |c| inst.open_session(tp::slot::begin, c, lease));
                session = opened;
                status
            }),
            Step::Ingest(bytes) => cross(&mut log, &mut wire, &format!("{n}.ingest"), |lease| {
                tp::pack::ingest(NOW, Bytes::new(bytes), |c| {
                    on(&mut session, tp::slot::ingest, lease, c)
                })
            }),
            Step::Emit {
                stream,
                pieces,
                arg,
                credit,
                parts,
            } => cross(&mut log, &mut wire, &format!("{n}.emit"), |lease| {
                let blobs: Vec<Bytes<'_>> = parts.iter().map(|p| Bytes::new(p)).collect();
                tp::pack::emit(
                    NOW,
                    *stream,
                    *pieces,
                    *arg,
                    *credit,
                    Slice::new(&blobs),
                    |c| on(&mut session, tp::slot::emit, lease, c),
                )
            }),
            Step::Timer => cross(&mut log, &mut wire, &format!("{n}.timer"), |lease| {
                tp::pack::timer(NOW, |c| on(&mut session, tp::slot::timer, lease, c))
            }),
            Step::Drop => {
                session = None;
                let _ = writeln!(log, "{n}.drop");
                Vec::new()
            }
        };
    }
    log
}
