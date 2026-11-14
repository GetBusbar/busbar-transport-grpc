// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CORE every `grpc` door integration test shares: zeroed frames, lent text, the linked door
//! and one slot call. Each test's own support root (`common/<test>.rs`) adds the layers only it
//! drives: the dropped-in door, the test host, its ingest, and the tonic peer.

#![allow(unsafe_code, missing_docs)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};

use busbar_contract::abi::host::service::{SCHEME_PLAIN, SCHEME_SECURE};
use busbar_contract::abi::mechanism::call::Span;
use busbar_contract::abi::mechanism::call::{AbiStr, Blob, Field, InHead, Op, OutHead, Outcome};
use busbar_contract::abi::mechanism::door::Door;
use busbar_contract::abi::mechanism::lifecycle::{
    slot as life, OpenIn, OpenOut, RefreshIn, ValidateIn,
};
use busbar_contract::abi::transport::check::{
    check_framer, check_framer_fields, check_head_slots, check_locate,
};
use busbar_contract::abi::transport::{
    slot, BeginIn, ConnFacts, EmitIn, EncodeIn, FinishIn, FramePiece, FrameSpan, FramerOut,
    FramerSink, FramingIn, HeadSlots, IngestIn, LocateIn, LocateOut, Ops, RefuseIn, PIECE_END,
    PIECE_END_OF_FRAME, PIECE_FIELDS, PIECE_HAS_CODE, PIECE_STREAM_FAILED, SIDE_ACCEPT_STREAM,
    YIELD_HAS_DEADLINE, YIELD_MORE,
};
use busbar_plugin_loader::dispatch::load::{open_dropped_image, OpenedImage};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::{Request, Response, Status};

pub const SEC: u64 = 1_000_000_000;

/// The sink's capacities: wire bytes, frame bytes, pieces.
#[derive(Clone, Copy)]
pub struct Caps(pub usize, pub usize, pub usize);
pub const ROOMY: Caps = Caps(64 * 1024, 64 * 1024, 64);
/// Small enough that every answer overflows, so every op is re-called with `YIELD_MORE`.
pub const TIGHT: Caps = Caps(7, 5, 1);

pub fn z<T>() -> T {
    // SAFETY: every `in`/`out` here is plain C data; all-zero is a valid value of each.
    unsafe { zeroed() }
}

pub fn s(text: &str) -> AbiStr {
    // SAFETY: `text` is the test's own text, live for every call it is passed to.
    unsafe { AbiStr::from_raw_parts(text.as_ptr(), text.len()) }
}

pub fn linked() -> &'static Ops {
    let d = busbar_transport_grpc::door();
    // SAFETY: the door's `'static` table.
    unsafe { &*(*d).ops().cast::<Ops>() }
}

pub fn dropped() -> (&'static Ops, &'static OpenedImage) {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let profile = exe
        .parent()
        .and_then(|d| d.parent())
        .expect("target/<profile>");
    let file = format!(
        "{}busbar_transport_grpc_plugin{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let path = match std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            assert!(path.is_absolute(), "BUSBAR_PLUGIN_CDYLIB must be absolute");
            path
        }
        None => profile.join(file),
    };
    assert!(
        path.is_file(),
        "build this product's actual cdylib before testing: {}",
        path.display()
    );
    // The test runner supplies this freshly built actual product cdylib; local runs use the same
    // product's deterministic target/profile path, with a missing image fatal. The loader opens it
    // (its one dlopen, LINT-RULES LR-123), runs the door function and validates the door; the image
    // is held open (leaked) for the test binary's life.
    let lib: &'static OpenedImage = Box::leak(Box::new(
        open_dropped_image(&path)
            .expect("load")
            .expect("the door symbol"),
    ));
    let d: *const Door = lib.door();
    // SAFETY: the dropped-in door's `'static` table.
    (unsafe { &*(*d).ops().cast::<Ops>() }, lib)
}

/// The socket the host holds: what the far end wrote and the host has not ingested (and whether
/// it has ended), and the way to the far end.
pub struct Socket {
    rx: Mutex<(VecDeque<u8>, bool)>,
    to_far: mpsc::UnboundedSender<Vec<u8>>,
}

/// Bridge `io` (running on `rt`) to a [`Socket`] the host's thread reads and writes.
pub fn bridge<IO>(rt: &tokio::runtime::Runtime, io: IO) -> Arc<Socket>
where
    IO: AsyncRead + AsyncWrite + Send + 'static,
{
    let (to_tx, mut to_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let sock = Arc::new(Socket {
        rx: Mutex::new((VecDeque::new(), false)),
        to_far: to_tx,
    });
    let (mut rd, mut wr) = tokio::io::split(io);
    let s2 = sock.clone();
    rt.spawn(async move {
        let mut buf = vec![0_u8; 16384];
        loop {
            let n = rd.read(&mut buf).await.unwrap_or(0);
            let mut g = s2.rx.lock().expect("rx");
            g.0.extend(&buf[..n]);
            g.1 |= n == 0;
            if n == 0 {
                break;
            }
        }
    });
    rt.spawn(async move {
        while let Some(b) = to_rx.recv().await {
            if wr.write_all(&b).await.is_err() {
                break;
            }
        }
    });
    sock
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

impl Got {
    /// The piece states the stream's status: the trailers, or a failure no trailers came with.
    pub fn coded(&self) -> bool {
        self.flags & PIECE_HAS_CODE != 0
    }
    pub fn failed(&self) -> bool {
        self.flags & PIECE_STREAM_FAILED != 0
    }
    /// A field block: the head, or the trailers.
    pub fn fields(&self) -> bool {
        self.flags & PIECE_FIELDS != 0
    }
    /// The stream's end (`PIECE_END`): no piece of it follows.
    pub fn end(&self) -> bool {
        self.flags & PIECE_END != 0
    }
}

/// Stream `stream`'s end, once it arrived: the status (code and class, from the trailers or a
/// failure), and the terminal piece after it (whether the stream failed, and its whole bytes:
/// empty on `OK`, else the decoded `grpc-message`).
pub fn over(got: &[Got], stream: u64) -> Option<(u32, u8, bool, Vec<u8>)> {
    let mut status = None;
    let mut bytes = Vec::new();
    for g in got.iter().filter(|g| g.stream == stream) {
        if g.coded() {
            status = Some((g.code, g.class));
        }
        if let Some((code, class)) = status {
            if !g.fields() {
                bytes.extend_from_slice(&g.bytes);
                if g.flags & PIECE_END_OF_FRAME != 0 {
                    return Some((code, class, g.failed(), bytes));
                }
            }
        }
    }
    None
}

pub struct Host {
    pub ops: &'static Ops,
    inst: *mut c_void,
    pub now: u64,
    pub framing: u64,
    pub sock: Option<Arc<Socket>>,
    pub wire_log: Vec<u8>,
    pub frame_log: Vec<u8>,
    pub got: Vec<Got>,
    deadline: Option<u64>,
    more: bool,
    caps: Caps,
    wire: Vec<u8>,
    frame: Vec<u8>,
    pieces: Vec<FramePiece>,
    heads: Vec<HeadSlots>,
    /// Each accepted stream's head words: (stream, method, target, authority).
    pub words: Vec<(u64, String, String, String)>,

    facts_text: String,
}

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

/// # Safety
/// The caller supplies this slot's concrete ABI input/output types, live nested ranges, and
/// the instance belonging to this door (or null only for an operation permitting no instance).
pub unsafe fn call<I, O>(
    op: Option<Op>,
    inst: *mut c_void,
    i: &mut I,
    o: &mut O,
    index: u32,
) -> Outcome {
    // SAFETY: `I` leads with an `InHead`, `O` with an `OutHead` (the table's own structs).
    unsafe {
        let ih = std::ptr::from_mut(i).cast::<InHead>();
        (*ih).size = size_of::<I>() as u32;
        (*ih).op = index;
        let oh = std::ptr::from_mut(o).cast::<OutHead>();
        (*oh).size = size_of::<O>() as u32;
    }
    // SAFETY: the slot is the door's own, called with the `in` and `out` built above.
    let raw = unsafe {
        (op.expect("every slot is filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
    };
    raw.outcome()
}
