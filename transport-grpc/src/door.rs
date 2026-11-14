// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE `grpc` DOOR: this transport as a FRAMER on the transport kind's table
//! (`busbar_contract::abi::transport`), compiled in or dropped in through the one door.

use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use crate::hyper_io::{fill, mark_stream_full, Owed};
use busbar_contract::abi::host::service::{
    UnitRef, FLOW_CONTINUE, LINE_NONE, REFUSE_CHECK_FAILED, REFUSE_METHOD_MISS, REFUSE_NO_ROUTE,
};
use busbar_contract::abi::mechanism::call::{InHead, OutHead, Outcome, BLOB_OCTETS};
use busbar_contract::abi::mechanism::door::Statement;
use busbar_contract::abi::mechanism::lifecycle::{CancelIn, CancelOut};
use busbar_contract::abi::mechanism::ticket::{CompletionHandle, Ticket};
use busbar_contract::abi::sdk::door::statement;
use busbar_contract::abi::sdk::life::{Held, Life, Refreshed, Refusal};
use busbar_contract::abi::sdk::services::{HeadViewArgs, RefusalCopy, Services};
use busbar_contract::abi::sdk::transport::policy::Loans;
use busbar_contract::abi::sdk::transport::settings_reading;
use busbar_contract::abi::sdk::transport::DEFAULT_BODY_MAX;
use busbar_contract::abi::sdk::{self as sdk, Lent, Out, Safe, SafeSlot};
use busbar_contract::abi::transport::guest_policy::Policy;
use busbar_contract::abi::transport::route;
use busbar_contract::abi::transport::sensitive_fields::SensitiveFields;
use busbar_contract::abi::transport::{
    AcceptIn, AcceptOut, AdoptIn, ArrivalIn, ArrivalOut, BeginIn, ConnIn, ConnOut, DialIn, EmitIn,
    EncodeIn, FinishIn, FramerOut, FramerSink, FramingIn, IngestIn, IoOut, ListenIn, ListenOut,
    LocateIn, LocateOut, Ops, ReadIn, RefuseIn, ShutIn, WriteIn, CANCEL_NOTHING_MOVED,
    CANCEL_PARTIAL, SIDE_ACCEPT, SIDE_ACCEPT_STREAM, SIDE_DIAL, YIELD_ENDED,
};

use crate::msg;
use crate::stream::StreamCall;
use crate::transport::{self, Admission, AdmissionProgress, Conn, H2Windows, Posture};

use crate::claims::CLAIM_NAMES;
use crate::meta::{class_of, decimal, fault_of, DEFAULT_TIMEOUT, SETTING_ROWS, TAIL};
pub use crate::meta::{setting, KEY};

/// This door offers no authentication points and makes no authentication call on either side.
const OFFERED_POINTS: [u8; 4] = 0u32.to_le_bytes();

busbar_contract::statement_extensions!(
    /// The Statement's extensions: this plugin's whole `declares` document, and the auth points
    /// it offers.
    EXTENSIONS: [
        (
            busbar_contract::abi::mechanism::extensions::EXT_DECLARES,
            include_bytes!("../declares.json")
        ),
        (
            busbar_contract::abi::transport::EXT_OFFERED_POINTS,
            &OFFERED_POINTS
        ),
        (
            busbar_contract::abi::transport::status::EXT_HANDOFF_STATUS,
            br#"[{"claim":"grpc","namespace":"http"}]"#
        ),
    ]
);

/// The published lifecycle settings schema.
const SETTINGS_SCHEMA: &[u8] = include_bytes!("../settings.schema.json");

/// The door's Statement: the `grpc` framer.
pub const STATEMENT: Statement = {
    let mut s = statement(KEY, env!("CARGO_PKG_VERSION"), 64)
        .with_kind_tail(&TAIL)
        .with_claims(CLAIM_NAMES);
    s.settings_schema = busbar_contract::abi::mechanism::call::Blob::json(SETTINGS_SCHEMA);
    s.extensions = EXTENSIONS;
    s
};

/// The protocol offer on a secured connection, in the handshake's ProtocolNameList encoding.
const OFFER_H2: &[u8] = b"\x02h2";

/// What `open` read from the settings, and the framings it holds.
pub struct Instance {
    /// The settings in force: what `open` read, or the last good `refresh`, copied by each `begin`
    /// (a framing keeps the posture it began under).
    posture: Mutex<Posture>,
    framings: Mutex<Tokens<Arc<Mutex<Conn>>>>,
    /// The one-stream framings (`SIDE_ACCEPT_STREAM`), by the same token space.
    calls: Mutex<HashMap<u64, Arc<Mutex<StreamCall>>>>,
    /// `cancel`'s snapshot of the framings, reused: taken under the table's lock, visited with
    /// the table unlocked, and emptied before `cancel` answers so no framing outlives its close.
    cancel_scratch: Mutex<Vec<Arc<Mutex<Conn>>>>,
    next: AtomicU64,
}

/// Framings by their token. The tokens are this instance's own counter ([`Instance::next`]), never
/// a far end's choice, so they need no flood-resistant hash: [`TokenHasher`] mixes the one word.
type Tokens<V> = HashMap<u64, V, BuildHasherDefault<TokenHasher>>;

/// A hash of one `u64` token: a multiply by an odd constant, then a rotate, so both the low bits
/// (the bucket) and the top bits (the table's tag byte) depend on every bit of a counter.
#[derive(Default)]
struct TokenHasher(u64);

impl Hasher for TokenHasher {
    fn finish(&self) -> u64 {
        self.0
    }
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(u64::from(b));
        }
    }
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n)
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .rotate_left(26);
    }
}

/// HTTP/2 keep-alive on a dialled connection: a PING this often (fixed here, not an operator
/// setting), so a far end gone silent is found while a call waits on it. No more often than gRPC
/// servers' default ping enforcement permits (gRFC A8: a minimum of 5 minutes, then GOAWAY
/// `too_many_pings` after two strikes), so a long idle call is not torn down for its own pings.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(300);

/// How long a keep-alive PING may go unanswered before the dialled connection is failed.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2 static flow-control windows, both sides (fixed here, not an operator setting): 1 MiB per
/// stream, 4 MiB per connection. Static, so no BDP PING is sent and a stalled reader buffers at
/// most these (the adaptive window could grow to 16 MiB); one constant, so dial and accept cannot
/// drift.
pub(crate) const H2_WINDOWS: H2Windows = H2Windows {
    stream: 1 << 20,
    conn: 4 << 20,
};

/// The settings blob's bytes, parsed; `Err` names the first one that is not what its declaration
/// says.
fn read_settings(bytes: &[u8]) -> Result<Posture, Refusal> {
    let v = settings_reading(bytes, &SETTING_ROWS).map_err(|refusal| {
        for (row, unit) in SETTING_ROWS.iter().zip(["seconds", "bytes"]) {
            if refusal.text().is_some_and(|text| {
                text.strip_prefix("settings: ")
                    .and_then(|rest| rest.strip_prefix(row.path))
                    == Some(" must be a count above 0")
            }) {
                return refuse(format_args!(
                    "settings: {} must be a count of {unit} above 0",
                    row.path
                ));
            }
        }
        refusal
    })?;

    let count = |k: &'static str, unit: &str, declared: &str| match v.get(k) {
        None => Ok(decimal(declared)),
        Some(x) => x.as_u64().filter(|n| *n > 0).ok_or_else(|| {
            refuse(format_args!(
                "settings: {k} must be a count of {unit} above 0"
            ))
        }),
    };
    let secs = count(setting::REQUEST_TIMEOUT_SECS, "seconds", DEFAULT_TIMEOUT)?;
    let max = count(setting::BODY_MAX_BYTES, "bytes", DEFAULT_BODY_MAX)?;
    Ok(Posture {
        keep_alive_interval: Some(KEEP_ALIVE_INTERVAL),
        keep_alive_timeout: KEEP_ALIVE_TIMEOUT,
        windows: H2_WINDOWS,
        timeout: Duration::from_secs(secs),
        max_message_bytes: usize::try_from(max).unwrap_or(usize::MAX),
    })
}

/// What every slot reads: the SDK's lifecycle state over [`Instance`].
type State = Held<Instance>;

/// This framer's instance, where the op has one open.
fn mine<'a>(
    p: &sdk::Instance<'a, State, busbar_contract::plugin::markers::TransportKind>,
) -> Option<&'a Instance> {
    p.get().map(Held::life)
}

/// One slot body on the SDK's safe surface, over this framer's [`Instance`].
macro_rules! slot {
    ($(#[$doc:meta])* $name:ident, $in:ty, $out:ty,
     |$inst:pat_param, $input:pat_param, $o:pat_param| $body:block) => {
        $(#[$doc])*
        pub struct $name;
        impl SafeSlot for $name {
    type Kind = busbar_contract::plugin::markers::TransportKind;
            type In = $in;
            type Out = $out;
            type State = State;
            fn call(
                $inst: sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
                $input: Lent<'_, $in>,
                mut $o: Out<'_, $out>,
            ) -> Outcome {
                // Most slots only answer through `o`; this keeps it `mut` for the ones that fill it.
                let _ = &mut $o;
                $body
            }
        }
    };
}

impl Life for Instance {
    type Kind = busbar_contract::plugin::markers::TransportKind;
    /// The default when Cancel finds no unadmitted policy opening on its ticket.
    const CANCEL: u32 = CANCEL_NOTHING_MOVED;

    fn validate(settings: &[u8]) -> Result<(), Refusal> {
        read_settings(settings).map(|_| ())
    }

    fn open(settings: &[u8], _: &[&[u8]], _: u64) -> Result<Self, Refusal> {
        Ok(Self {
            posture: Mutex::new(read_settings(settings)?),
            framings: Mutex::new(HashMap::new()),
            calls: Mutex::new(HashMap::new()),
            cancel_scratch: Mutex::new(Vec::new()),
            next: AtomicU64::new(1),
        })
    }

    /// The new settings, read with `validate`'s texts. A bad blob is FAILED and the settings in
    /// force stay; good ones apply to every framing begun after it.
    fn refresh(&self, settings: &[u8], _: &[&[u8]], _: u64) -> Result<Refreshed, Refusal> {
        let posture = read_settings(settings)?;
        *self.posture.lock().unwrap_or_else(PoisonError::into_inner) = posture;
        Ok(Refreshed::default())
    }
}

slot!(
    /// `cancel`: forget only the unadmitted request whose policy opening belongs to this ticket.
    Cancel, CancelIn, CancelOut, |p, i, mut o| {
        let mut partial = false;
        let mut busy = false;
        if let Some(inst) = mine(&p) {
            // Only cancel visits every framing: it snapshots the table into its reused buffer so no
            // framing is locked while the table is.
            let mut framings = inst.cancel_scratch.lock().unwrap_or_else(PoisonError::into_inner);
            framings.clear();
            framings.extend(inst.framings.lock().unwrap_or_else(PoisonError::into_inner)
                .values().cloned());
            for framing in framings.iter() {
                match framing.try_lock() {
                    Ok(mut conn) => partial |= conn.cancel_policy(i.ticket),
                    Err(std::sync::TryLockError::Poisoned(error)) => partial |= error.into_inner().cancel_policy(i.ticket),
                    Err(std::sync::TryLockError::WouldBlock) => busy = true,
                }
            }
            framings.clear();
        }
        if busy && !partial {
            return o.fail(Refusal::failed("cancel: framing busy"));
        }
        o.set(|x| &x.disposition, if partial { CANCEL_PARTIAL } else { CANCEL_NOTHING_MOVED });
        Outcome::Ready
    }
);

busbar_contract::not_served! {
    state: State, role: "grpc framer";
    Listen(ListenIn => ListenOut) "listen";
    Accept(AcceptIn => AcceptOut) "accept";
    Dial(DialIn => ConnOut) "dial";
    Read(ReadIn => IoOut) "read";
    Write(WriteIn => IoOut) "write";
    Flush(ConnIn => OutHead) "flush";
    Shut(ShutIn => OutHead) "shut";
    Arrival(ArrivalIn => ArrivalOut) "arrival";
    Detach(FramingIn => FramerOut) "detach";
    Adopt(AdoptIn => FramerOut) "adopt";
}

slot!(
    /// `locate`: where a dialled target is and the offer its handshake makes, with the framer's
    /// own head lines for a request to it (`DEFAULT_LINES`); or, asked for an ACCEPTING
    /// listener (`LocateIn::accept`), the offer that listener makes: `h2` alone, the protocol a
    /// gRPC client negotiates over TLS. A listener names no far end, so no target is read and no
    /// authority, name or head line is stated.
    Locate, LocateIn, LocateOut, |p, i, mut o| {
        if i.accept() != 0 {
            let mut alpn = i.alpn_buf();
            alpn.extend(OFFER_H2);
            let short = !alpn.fits();
            let (pw, pnd) = alpn.settle(short);
            o.set(|x| &x.alpn_written, pw as u64);
            o.set(|x| &x.alpn_needed, pnd as u64);
            if short {
                o.error("locate: a host buffer is too small");
                return Outcome::Failed;
            }
            return Outcome::Ready;
        }
        let Some(uri) = std::str::from_utf8(i.target().bytes())
            .ok()
            .and_then(|t| t.parse::<http::Uri>().ok())
        else {
            o.error("locate: the target is not a URL");
            return Outcome::Failed;
        };
        if carries_userinfo(&uri) {
            o.error("locate: the target carries userinfo; credentials never ride a URL");
            return Outcome::Failed;
        }
        let secure = match uri.scheme_str() {
            Some("https") => true,
            Some("http") => false,
            _ => {
                o.error("locate: the target's scheme is not http or https");
                return Outcome::Failed;
            }
        };
        let Some(host) = uri.host() else {
            o.error("locate: the target names no host");
            return Outcome::Failed;
        };
        // The host translates this request deadline to the exact CLOCK_NOW provider epoch.
        // Declare the remaining budget before auth; Emit must never rewrite a signed field.
        let deadline = i.field(|x| &x.head).deadline_ns;
        let timeout = if deadline == 0 {
            None
        } else {
            let Some(host) = p.get().and_then(Held::host) else {
                o.error("locate: a request deadline requires the host clock");
                return Outcome::Failed;
            };
            let reading = match host.connector(Ticket::NONE).clock_now() {
                std::task::Poll::Ready(Ok(reading)) => reading,
                _ => {
                    o.error("locate: the host clock could not be read for the request deadline");
                    return Outcome::Failed;
                }
            };
            Some(msg::timeout_parts(deadline.saturating_sub(reading.mono_ns)))
        };
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let host = host.trim_start_matches('[').trim_end_matches(']');
        // The offer exists only where a handshake does: on a secured connection.
        let offer: &[u8] = if secure { OFFER_H2 } else { &[] };
        o.set(|x| &x.secure, u32::from(secure));
        o.set(|x| &x.has_name, 1);
        let (mut a, mut n, mut l) = (i.authority_buf(), i.name_buf(), i.alpn_buf());
        let mut d = i.defaults_buf();
        let mut digits = [0_u8; msg::DECIMAL_MAX];
        if host.contains(':') {
            a.extend(b"[");
            a.extend(host.as_bytes());
            a.extend(b"]:");
        } else {
            a.extend(host.as_bytes());
            a.extend(b":");
        }
        a.extend(msg::decimal(&mut digits, u64::from(port)));
        n.extend(host.as_bytes());
        l.extend(offer);
        // Zero capacity is a short buffer too: every host receives the complete defaults
        // before authentication signs the request.
        d.extend(DEFAULT_LINES.as_bytes());
        if let Some((count, unit)) = timeout {
            d.extend(b"grpc-timeout: ");
            d.extend(msg::decimal(&mut digits, count));
            d.extend(&[unit, b'\r', b'\n']);
        }
        // One short answer for every buffer, each at its full size. The framer's own lines are
        // owed to every call, so a lent defaults buffer too small for them is a short answer too.
        let short = !(a.fits() && n.fits() && l.fits() && d.fits());
        let (aw, and) = a.settle(short);
        let (nw, nnd) = n.settle(short);
        let (lw, lnd) = l.settle(short);
        let (dw, dnd) = d.settle(short);
        o.set(|x| &x.authority_written, aw as u64);
        o.set(|x| &x.authority_needed, and as u64);
        o.set(|x| &x.name_written, nw as u64);
        o.set(|x| &x.name_needed, nnd as u64);
        o.set(|x| &x.alpn_written, lw as u64);
        o.set(|x| &x.alpn_needed, lnd as u64);
        o.set(|x| &x.defaults_written, dw as u64);
        o.set(|x| &x.defaults_needed, dnd as u64);
        if short {
            o.error("locate: a host buffer is too small");
            return Outcome::Failed;
        }
        Outcome::Ready
    }
);

/// Whether `uri`'s authority carries userinfo (`user:pass@`): a credential, which never rides a URL
/// (refused outright, never read on, never echoed), as http and ws refuse it.
fn carries_userinfo(uri: &http::Uri) -> bool {
    uri.authority().is_some_and(|a| a.as_str().contains('@'))
}

/// The framer's own head lines on a dialled call (`LocateIn::defaults_buf`): the lines gRPC's
/// wire carries on every request, stated so the host adds each the call does not carry BEFORE the
/// auth signs the head, and the dial then sends them as signed: the content
/// type and `te: trailers`, in the order the dial writes them.
const DEFAULT_LINES: &str = "content-type: application/grpc\r\nte: trailers\r\n";

slot!(
    /// `begin`.
    Begin, BeginIn, FramerOut, |p, i, mut o| {
        let Some(inst) = mine(&p) else {
            o.error("begin: no open instance");
            return Outcome::Failed;
        };
        let posture = *inst.posture.lock().unwrap_or_else(PoisonError::into_inner);
        let loans = if matches!(i.side(), SIDE_ACCEPT | SIDE_ACCEPT_STREAM) {
            match Loans::from_initial(i.field(|x| &x.head.extensions).bytes()) {
                Ok(loans) => loans,
                Err(error) => return o.fail(refuse(format_args!("begin: {error}"))),
            }
        } else { None };
        if i.side() == SIDE_ACCEPT_STREAM {
            // This body-only adapter is opened after the root already admitted the request.
            // Begin supplies no original method, so it cannot independently match a live policy.
            if loans.is_some() {
                return o.fail(Refusal::refused("begin: a body-only stream cannot open a listener policy"));
            }
            let fields = i.fields();
            let opened = StreamCall::open(
                fields
                    .iter()
                    .map(|f| (f.name().bytes(), f.value().bytes())),
                posture.max_message_bytes,
            );
            let mut call = match opened {
                Ok(call) => call,
                Err(e) => return o.fail(Refusal::refused(e.0)),
            };
            call.start_clock(i.sink().now_monotonic_ns());
            call.declare_response_fields();
            let token = inst.next.fetch_add(1, Ordering::Relaxed);
            o.set(|x| &x.framing, token);
            fill(&mut call, i.sink(), &mut o, class_of, fault_of);
            inst.calls
                .lock().unwrap_or_else(PoisonError::into_inner)
                .insert(token, Arc::new(Mutex::new(call)));
            return Outcome::Ready;
        }
        let agreed = i
            .facts()
            .map_or(&[][..], |f| f.agreed_protocol().bytes());
        // `h2` agreed, or no agreement at all (cleartext: HTTP/2 by prior knowledge).
        if !(agreed.is_empty() || agreed == b"h2") {
            o.error("begin: gRPC needs h2, and another protocol was agreed");
            return Outcome::Refused;
        }
        let now = i.sink().now_monotonic_ns();
        let conn = match i.side() {
            SIDE_DIAL => {
                let Ok(target) = std::str::from_utf8(i.target().bytes()) else {
                    o.error("begin: the target is not text");
                    return Outcome::Failed;
                };
                if target.parse::<http::Uri>().is_ok_and(|u| carries_userinfo(&u)) {
                    o.error("begin: the target carries userinfo; credentials never ride a URL");
                    return Outcome::Failed;
                }
                match Conn::dial(target, posture, now) {
                    Ok(c) => c,
                    Err(_) => {
                        o.error("begin: the target is not a URL");
                        return Outcome::Failed;
                    }
                }
            }
            SIDE_ACCEPT => Conn::accept(posture, now).with_policies(loans, i.scheme),
            _ => {
                o.error("begin: the side is neither accept nor dial");
                return Outcome::Failed;
            }
        };
        let token = inst.next.fetch_add(1, Ordering::Relaxed);
        let held = Arc::new(Mutex::new(conn));
        inst.framings
            .lock().unwrap_or_else(PoisonError::into_inner)
            .insert(token, held.clone());
        o.set(|x| &x.framing, token);
        let mut h = held.lock().unwrap_or_else(PoisonError::into_inner);
        let mut host = host_admission(&p, i.field(|x| &x.head), token);
        let outcome = step("begin", &mut h, i.sink(), &mut o, |_| Ok(()), &mut host);
        drop(h);
        if outcome == Outcome::Failed || outcome == Outcome::Refused {
            inst.framings.lock().unwrap_or_else(PoisonError::into_inner).remove(&token);
            o.set(|x| &x.framing, 0);
        }
        outcome
    }
);

slot!(
    /// `ingest`.
    Ingest, IngestIn, FramerOut, |p, i, mut o| {
        let bytes = i.bytes();
        if let Some(call) = one_stream(&p, i.framing()) {
            let end = i.end() != 0;
            return on_stream("ingest", &call, i.sink(), &mut o, |c| c.ingest(bytes, end));
        }
        with(&Crossing { op: "ingest", head: i.field(|x| &x.head) }, &p, i.framing(), i.sink(), &mut o, |c| {
            c.ingest(bytes, i.end() != 0);
            Ok(())
        })
    }
);

slot!(
    /// `emit`.
    Emit, EmitIn, FramerOut, |p, i, mut o| {
        // This framer renders terminal status through finish/refuse, never a neutral trailer
        // emit. TEXT is only a hint on wires with distinct text frames; gRPC has no such opcode.
        if i.flags() & !busbar_contract::abi::transport::EMIT_TEXT != 0 {
            return o.fail(Refusal::refused("emit: unsupported flags; gRPC closes through finish or refuse"));
        }
        let bytes = i.bytes();
        let (now, deadline, end) = (i.sink().now_monotonic_ns(), i.deadline_ns(), i.end_of_frame() != 0);
        let sensitive = match SensitiveFields::from_extensions(i.field(|x| &x.head.extensions).bytes()) {
            Ok(sensitive) => sensitive,
            Err(error) => return o.fail(refuse(format_args!("emit: {error}"))),
        };
        // A STREAM'S OWN BACKPRESSURE, on one stream as on a connection's: an emit that leaves its
        // stream's queue at the high-water mark is answered `YIELD_STREAM_FULL` (after the fill, as
        // the SDK states).
        if let Some(call) = one_stream(&p, i.framing()) {
            let outcome = on_stream("emit", &call, i.sink(), &mut o, |c| c.emit(bytes, end));
            if matches!(outcome, Outcome::Ready) && call.lock().unwrap_or_else(PoisonError::into_inner).announce_full() {
                mark_stream_full(&mut o);
            }
            return outcome;
        }
        let stream = i.stream();
        with_then(
            &Crossing { op: "emit", head: i.field(|x| &x.head) },
            &p,
            i.framing(),
            i.sink(),
            &mut o,
            |c| {
                if let Some(sensitive) = &sensitive {
                    c.emit_sensitive(stream, bytes, end, deadline, now, sensitive)
                } else { c.emit(stream, bytes, end, deadline, now) }
            },
            |c, o| {
                if c.announce_full(stream) {
                    mark_stream_full(o);
                }
            },
        )
    }
);

slot!(
    /// `refuse`: on an accepted stream, the call's end with its trailer block, or with the
    /// refusal's neutral status mapped when the block states no `grpc-status`. A connection is
    /// never refused whole, and a dialled call is never answered.
    Refuse, RefuseIn, FramerOut, |p, i, mut o| {
        if i.has_stream() == 0 {
            o.error("refuse: gRPC refuses a call, never a connection");
            return Outcome::Refused;
        }
        let bytes = i.bytes();
        if let Some(call) = one_stream(&p, i.framing()) {
            let (status, head_sent) = (i.status(), i.head_sent() != 0);
            return on_stream("refuse", &call, i.sink(), &mut o, |c| {
                c.refuse(bytes, status, head_sent)
            });
        }
        with(&Crossing { op: "refuse", head: i.field(|x| &x.head) }, &p, i.framing(), i.sink(), &mut o, |c| {
            c.end_call(i.stream(), bytes, i.status())
        })
    }
);

slot!(
    /// `timer`.
    Timer, FramingIn, FramerOut, |p, i, mut o| {
        if let Some(call) = one_stream(&p, i.framing()) {
            // on_stream applies the host clock before filling the deadline failure.
            return on_stream("timer", &call, i.sink(), &mut o, |_| Ok(()));
        }
        with(&Crossing { op: "timer", head: i.field(|x| &x.head) }, &p, i.framing(), i.sink(), &mut o, |_| Ok(()))
    }
);

slot!(
    /// `finish`: the connection is dropped, with every call on it. A one-stream framing's finish
    /// closes its call with the final status the close states (its final tail), as trailers.
    Finish, FinishIn, FramerOut, |p, i, mut o| {
        let call = mine(&p)
            .and_then(|inst| inst.calls.lock().unwrap_or_else(PoisonError::into_inner).get(&i.framing()).cloned());
        if let Some(call) = call {
            let all = i.final_bytes();
            // A span of no bytes (absent among them) is none; any other must lie inside the bytes.
            let at = |s: busbar_contract::abi::mechanism::call::Span| {
                if s.len == 0 {
                    return Some(&[][..]);
                }
                let start = s.offset as usize;
                all.get(start..start.checked_add(s.len as usize)?)
            };
            let (message, details) = match (at(i.final_message()), at(i.final_details())) {
                (Some(m), Some(d)) => (m, d),
                (m, _) => {
                    // Refused, and the call kept for the host's fallback refusal to close.
                    o.error(if m.is_none() {
                        "finish: the final message lies outside the close's bytes"
                    } else {
                        "finish: the final details lie outside the close's bytes"
                    });
                    return Outcome::Failed;
                }
            };
            let status = i.final_status();
            // The close is the call's last answer (`FinishIn`): a success stated inside a reply
            // message is no success, and nothing follows to refuse the call, so it closes
            // `INTERNAL` in the framer's words rather than staying held for good.
            let answered = on_stream("finish", &call, i.sink(), &mut o, |c| {
                match c.finish(status, message, details) {
                    Err(_) if status == 0 && c.reply_unfinished() => c.finish(
                        u32::from(msg::INTERNAL),
                        b"the reply ended inside a message",
                        b"",
                    ),
                    finished => finished,
                }
            });
            // A close the sink could not take whole stays until the host's re-call drains it, and a
            // close that failed stays for the host's fallback refusal to close the call. The call
            // is in the map throughout, so an op crossing this one finds it.
            let keep = {
                let c = call.lock().unwrap_or_else(PoisonError::into_inner);
                c.wire_pending() || !c.ended()
            };
            if !keep {
                if let Some(inst) = mine(&p) {
                    inst.calls.lock().unwrap_or_else(PoisonError::into_inner).remove(&i.framing());
                }
            }
            return answered;
        }
        let Some(inst) = mine(&p) else {
            o.error("finish: no open instance");
            return Outcome::Failed;
        };
        let removed = inst.framings.lock().unwrap_or_else(PoisonError::into_inner).remove(&i.framing());
        if removed.is_some() {
            o.set(|x| &x.yielded.flags, YIELD_ENDED);
            Outcome::Ready
        } else {
            o.error("finish: no such framing");
            Outcome::Failed
        }
    }
);

slot!(
    /// `encode`: a head block (the envelope's fields and the message's length) and the body as
    /// one length-prefixed message, into the wire buffer.
    Encode, EncodeIn, FramerOut, |_, i, mut o| {
        let fields = i.fields();
        if fields.iter().any(|f| f.name().as_str().is_err()) {
            o.error("encode: a field name is not text");
            return Outcome::Failed;
        }
        // The target head word, where the host states one, names the method: it leads, so it wins
        // over a same-named envelope field. gRPC's method word is always POST: a method word is
        // not read.
        let word = i.target().bytes();
        let pairs = || {
            std::iter::once(("path", word))
                .filter(|_| !word.is_empty())
                .chain(fields.iter().filter_map(|f| {
                    let name = f.name().as_str().ok()?;
                    (word.is_empty() || !name.eq_ignore_ascii_case("path"))
                        .then(|| (name, f.value().bytes()))
                }))
        };
        let body = i.body();
        let Some(prefix) = msg::prefix(body.len()) else {
            o.error("encode: the message is longer than a gRPC length prefix states");
            return Outcome::Failed;
        };
        let content_length = Some(msg::PREFIX + body.len());
        let Ok(head) = msg::head_len(pairs(), content_length) else {
            o.error("encode: the envelope cannot be expressed on this wire");
            return Outcome::Failed;
        };
        let mut wire = i.sink().wire();
        if head + msg::PREFIX + body.len() > wire.cap() {
            o.error("encode: the rendered call is larger than the wire buffer");
            return Outcome::Failed;
        }
        // The head (the envelope's fields, an auth's lines among them) is written straight into
        // the host's wire buffer: this framer keeps no copy of it to wipe.
        msg::write_head(pairs(), content_length, |b| {
            wire.extend(b);
        });
        wire.extend(&prefix);
        wire.extend(body);
        o.set(|x| &x.yielded.wire_len, wire.written() as u64);
        Outcome::Ready
    }
);

/// The one-stream framing `token` names, where it names one.
fn one_stream(
    p: &sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
    token: u64,
) -> Option<Arc<Mutex<StreamCall>>> {
    mine(p).and_then(|inst| {
        inst.calls
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&token)
            .cloned()
    })
}

/// Run `f` on a one-stream framing, then fill the sink with what it owes. A failure is `op`'s,
/// in its words (`<op>: <reason>`).
fn on_stream(
    op: &'static str,
    call: &Mutex<StreamCall>,
    sink: Lent<'_, FramerSink>,
    o: &mut Out<'_, FramerOut>,
    f: impl FnOnce(&mut StreamCall) -> Result<(), transport::Failure>,
) -> Outcome {
    let mut c = call.lock().unwrap_or_else(PoisonError::into_inner);
    c.expire(sink.now_monotonic_ns());
    if !c.timed_out() || matches!(op, "refuse" | "finish") {
        if let Err(e) = f(&mut c) {
            return o.fail(op_failed(op, &e));
        }
    }
    // A one-stream framing only emits a numeric piece for its opening head; final gRPC
    // numbers remain in the transport-rendered trailers.
    fill(
        &mut *c,
        sink,
        o,
        |_| busbar_contract::abi::transport::STATUS_SUCCESS,
        |_| busbar_contract::abi::transport::FAULT_NONE,
    );
    Outcome::Ready
}

/// A FAILED refusal worded from `args`: the one place a refusal's text is built, on the error path
/// that needs it.
fn refuse(args: std::fmt::Arguments<'_>) -> Refusal {
    Refusal::failed(msg::words(args))
}

/// `op`'s refusal for the framing's failure `e`: `<op>: <reason>`.
fn op_failed(op: &str, e: &transport::Failure) -> Refusal {
    refuse(format_args!("{op}: {}", e.0))
}

struct Crossing<'a> {
    op: &'static str,
    head: Lent<'a, InHead>,
}

struct HostAdmission<'a> {
    services: Option<Services<busbar_contract::plugin::markers::TransportKind>>,
    ticket: Ticket,
    conn: u64,
    extensions: &'a [u8],
    leases: &'a sdk::life::Leases,
}

fn host_admission<'a, 'call: 'a>(
    p: &sdk::Instance<'call, State, busbar_contract::plugin::markers::TransportKind>,
    head: Lent<'a, InHead>,
    conn: u64,
) -> HostAdmission<'a> {
    let held = p.get().expect("the caller checked the instance");
    HostAdmission {
        services: held.host().and_then(|host| host.services()),
        ticket: head.ticket,
        conn,
        extensions: head.field(|x| &x.extensions).bytes(),
        leases: held.leases(),
    }
}

impl Admission for HostAdmission<'_> {
    fn ticket(&self) -> Ticket {
        self.ticket
    }

    fn open(
        &mut self,
        loans: &mut Loans,
        stream: u64,
        out: &mut Out<'_, FramerOut>,
    ) -> Result<Option<Arc<Policy>>, transport::Failure> {
        loans
            .open(self.ticket, stream, self.extensions, out, self.leases)
            .map_err(|error| transport::Failure(error.into()))
    }

    fn hand_in(
        &mut self,
        stream: u64,
        policy: &Policy,
        head: &HeadViewArgs<'_>,
        sequence: &mut u32,
    ) -> Result<Result<UnitRef, RefusalCopy>, transport::Failure> {
        let services = self
            .services
            .as_ref()
            .ok_or_else(|| transport::Failure("the host unit services are absent".into()))?;
        let mut next = || {
            *sequence = sequence.wrapping_add(1).max(1);
            CompletionHandle {
                ticket: self.ticket,
                seq: *sequence,
                _reserved: 0,
            }
        };
        let mut method_miss = None;
        let matched = policy.lines.iter().find(|line| {
            if !route::path_matches(line.path_form, &line.path, head.target)
                || !line
                    .fields
                    .iter()
                    .all(|(op, name, value)| route::field_holds(*op, name, value, head.fields))
            {
                return false;
            }
            if line.methods == route::METHOD_ANY
                || line.methods & route::method_bit(head.method) != 0
            {
                return true;
            }
            method_miss.get_or_insert(line.line);
            false
        });
        let (unit, cause, line) = if let Some(line) = matched {
            if line.points != 0 {
                return Err(transport::Failure(
                    "gRPC offers no inbound authentication points".into(),
                ));
            }
            let (flow, unit) = services
                .unit_hand_in(
                    next(),
                    line.auth,
                    UnitRef::NONE,
                    line.line,
                    self.conn,
                    stream,
                    head,
                )
                .map_err(|error| {
                    transport::Failure::words(format_args!("unit.hand_in: {error:?}"))
                })?;
            if flow == FLOW_CONTINUE {
                if unit.is_none() {
                    return Err(transport::Failure(
                        "unit.hand_in returned no admitted unit".into(),
                    ));
                }
                return Ok(Ok(unit));
            }
            (unit, REFUSE_CHECK_FAILED, line.line)
        } else if let Some(line) = method_miss {
            (UnitRef::NONE, REFUSE_METHOD_MISS, line)
        } else {
            (UnitRef::NONE, REFUSE_NO_ROUTE, LINE_NONE)
        };
        services
            .unit_refuse(next(), unit, cause, line, self.conn, stream, head)
            .map(Err)
            .map_err(|error| transport::Failure::words(format_args!("unit.refuse: {error:?}")))
    }
}

/// Run `f` on framing `token`, then drive it and fill the sink, as `op`.
fn with(
    crossing: &Crossing<'_>,
    p: &sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
    token: u64,
    sink: Lent<'_, FramerSink>,
    o: &mut Out<'_, FramerOut>,
    f: impl FnOnce(&mut Conn) -> Result<(), transport::Failure>,
) -> Outcome {
    with_then(crossing, p, token, sink, o, f, |_, _| {})
}

/// [`with`], then `then` on the framing and the answer, where the op answered READY.
fn with_then(
    crossing: &Crossing<'_>,
    p: &sdk::Instance<'_, State, busbar_contract::plugin::markers::TransportKind>,
    token: u64,
    sink: Lent<'_, FramerSink>,
    o: &mut Out<'_, FramerOut>,
    f: impl FnOnce(&mut Conn) -> Result<(), transport::Failure>,
    then: impl FnOnce(&Conn, &mut Out<'_, FramerOut>),
) -> Outcome {
    let op = crossing.op;
    let Some(inst) = mine(p) else {
        return o.fail(refuse(format_args!("{op}: no open instance")));
    };
    let held = inst
        .framings
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .get(&token)
        .cloned();
    let Some(held) = held else {
        return o.fail(refuse(format_args!("{op}: no such framing")));
    };
    let mut h = held.lock().unwrap_or_else(PoisonError::into_inner);
    let mut host = host_admission(p, crossing.head, token);
    let outcome = step(op, &mut h, sink, o, f, &mut host);
    if matches!(outcome, Outcome::Ready) && !h.policy_pending(host.ticket) {
        then(&h, o);
    }
    outcome
}

/// Run `f` on `c`, drive it and fill the sink, as `op`: a failure is `op`'s, in its words.
fn step(
    op: &'static str,
    c: &mut Conn,
    sink: Lent<'_, FramerSink>,
    o: &mut Out<'_, FramerOut>,
    f: impl FnOnce(&mut Conn) -> Result<(), transport::Failure>,
    host: &mut HostAdmission<'_>,
) -> Outcome {
    // A resumed policy call already consumed its input, even if its deadline now cancels
    // that policy opening. Remember this before expiry removes the pending ticket.
    let input_taken = c.policy_pending(host.ticket);
    c.expire_deadlines(sink.now_monotonic_ns());
    if !input_taken {
        if let Err(e) = f(c) {
            return o.fail(op_failed(op, &e));
        }
    }
    c.drive(sink.now_monotonic_ns());
    match c.admit(host, o) {
        Ok(AdmissionProgress::Requested) => return Outcome::Ready,
        Ok(AdmissionProgress::Published) => c.drive(sink.now_monotonic_ns()),
        Ok(AdmissionProgress::Idle) => {}
        Err(error) => return o.fail(op_failed(op, &error)),
    }
    let pending = c.wire_pending() || !c.pieces().is_empty();
    if let Some(e) = c.failure().cloned() {
        if !pending {
            return o.fail(op_failed(op, &e));
        }
    }
    fill(c, sink, o, class_of, fault_of);
    // The far-side bytes this framing still holds unread, so the host counts them in its own
    // receive backpressure (`framer.retained_input`) and stops feeding a stalled connection.
    o.lease(
        |x| &x.head.extensions,
        host.leases,
        retained_report(c.retained_input() as u64),
        BLOB_OCTETS,
    );
    Outcome::Ready
}

/// The `framer.retained_input` report for `bytes` (`receive::encode(bytes)`, byte for byte), in
/// one exact allocation: the envelope is the same for every count but its last eight bytes (the
/// count, little-endian), so it is encoded once and each report is that copy with the count set.
fn retained_report(bytes: u64) -> Vec<u8> {
    static ENVELOPE: std::sync::OnceLock<Vec<u8>> = std::sync::OnceLock::new();
    let envelope =
        ENVELOPE.get_or_init(|| busbar_contract::abi::sdk::transport::receive::encode(0));
    let mut report = Vec::with_capacity(envelope.len());
    report.extend_from_slice(envelope);
    let at = report.len() - 8;
    report[at..].copy_from_slice(&bytes.to_le_bytes());
    report
}

busbar_contract::plugin_door! {
    ops: Ops,
    statement: STATEMENT,
    lifecycle: {
        validate: Safe<sdk::life::Validate<Instance>>,
        open: Safe<sdk::life::Open<Instance>>,
        refresh: Safe<sdk::life::Refresh<Instance>>,
        retire: Safe<sdk::life::Retire<Instance>>,
        tick: Safe<sdk::life::Tick<Instance>>,
        drive: Safe<sdk::life::Drive<Instance>>,
        cancel: Safe<Cancel>,
        release: Safe<sdk::life::Release<Instance>>,
        close: Safe<sdk::life::Close<Instance>>,
    },
    kind_ops: {
        listen: Safe<Listen>,
        accept: Safe<Accept>,
        dial: Safe<Dial>,
        read: Safe<Read>,
        write: Safe<Write>,
        flush: Safe<Flush>,
        shut: Safe<Shut>,
        arrival: Safe<Arrival>,
        locate: Safe<Locate>,
        begin: Safe<Begin>,
        ingest: Safe<Ingest>,
        emit: Safe<Emit>,
        encode: Safe<Encode>,
        refuse: Safe<Refuse>,
        finish: Safe<Finish>,
        detach: Safe<Detach>,
        adopt: Safe<Adopt>,
        timer: Safe<Timer>,
    },
}

#[cfg(test)]
#[path = "tests/door_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests/settings_schema_tests.rs"]
mod settings_schema_tests;
