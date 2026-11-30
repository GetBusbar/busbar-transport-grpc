// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The wire golden recorder (test code; the engine's busbar-plugin-test `golden::transport`, which this repository
//! does not link): drives this plugin's linked image through its real entries, the crossings core makes, on a fixed
//! clock, and records every answer byte for byte, one line per crossing: `<label> <status> <hex>`. Equal
//! transcripts are identical wire bytes.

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
fn cross(log: &mut String, label: &str, f: impl FnOnce(&mut OutLease) -> Status) -> Vec<u8> {
    let mut lease = OutLease::new(vec![0; MAX_OUT], MAX_OUT).expect("an out lease");
    let status = f(&mut lease);
    let bytes = lease.with_answer(<[u8]>::to_vec);
    let _ = write!(log, "{label} {} ", status.0);
    for b in &recorded(label, &bytes) {
        let _ = write!(log, "{b:02x}");
    }
    log.push('\n');
    bytes
}

/// The answer as recorded. An `open` answer's INSTANCE record body is the boxed instance's heap address (a per-run
/// handle), so it is written as a fixed zero placeholder; the records are parsed and every other byte is kept.
fn recorded(label: &str, answer: &[u8]) -> Vec<u8> {
    let mut bytes = answer.to_vec();
    if label != "open" && !label.starts_with("open.") {
        return bytes;
    }
    let mut at = 0;
    while let Some((rec_tag, len)) = record_head(&bytes, at) {
        let body = at + 8;
        if rec_tag == busbar_plugin_sdk::records::tag::INSTANCE && len == 8 {
            if let Some(inst) = bytes.get_mut(body..body + 8) {
                inst.fill(0);
            }
        }
        at = body + len.next_multiple_of(8);
    }
    bytes
}

/// The record head at `at` (tag u16, reserved u16, body length u32; native-endian): its tag and body length.
fn record_head(bytes: &[u8], at: usize) -> Option<(u16, usize)> {
    let rec_tag = u16::from_ne_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
    let len = u32::from_ne_bytes(bytes.get(at + 4..at + 8)?.try_into().ok()?);
    Some((rec_tag, usize::try_from(len).ok()?))
}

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
    let image = Admitted::linked(plugin).expect("a linked image");
    cross(&mut log, "describe", |lease| image.describe(&FIXED, lease));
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
    cross(&mut log, "check", |lease| {
        open(OPEN_DRY_RUN, lease, &mut None)
    });
    let mut inst = None;
    cross(&mut log, "open", |lease| open(0, lease, &mut inst));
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
            Step::Offer(role) => cross(&mut log, &format!("{n}.offer"), |lease| {
                tp::pack::offer(NOW, *role, |c| inst.call(tp::slot::offer, c, lease))
            }),
            Step::Begin(conn) => cross(&mut log, &format!("{n}.begin"), |lease| {
                let (status, opened) =
                    tp::pack::begin(NOW, conn, |c| inst.open_session(tp::slot::begin, c, lease));
                session = opened;
                status
            }),
            Step::Ingest(bytes) => cross(&mut log, &format!("{n}.ingest"), |lease| {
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
            } => cross(&mut log, &format!("{n}.emit"), |lease| {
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
            Step::Timer => cross(&mut log, &format!("{n}.timer"), |lease| {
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
