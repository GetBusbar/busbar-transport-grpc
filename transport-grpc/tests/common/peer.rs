// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE TONIC PEER the host talks to (in memory or over a real socket), the socket the host holds
//! to it, and the host's dial-side ops and readings of what it got.

use std::collections::VecDeque;
use std::convert::Infallible;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use busbar_contract::abi::mechanism::call::{Field, Outcome};
use busbar_contract::abi::transport::check::check_locate;
use busbar_contract::abi::transport::{
    slot, EmitIn, EncodeIn, FramerOut, IngestIn, LocateIn, LocateOut, RefuseIn, PIECE_END,
    PIECE_END_OF_FRAME, PIECE_FIELDS, PIECE_HAS_CODE, PIECE_STREAM_FAILED,
};
use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;
use tonic::codec::{Codec, DecodeBuf, Decoder, EncodeBuf, Encoder};
use tonic::{Request, Response, Status};

use super::host::{Far, Got};
use super::{call, s, z, Host};

pub fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("runtime")
}

/// The socket the host holds: what the far end wrote and the host has not ingested (and whether
/// it has ended), and the way to the far end.
pub struct Socket {
    rx: Mutex<(VecDeque<u8>, bool)>,
    to_far: mpsc::UnboundedSender<Vec<u8>>,
}

impl Far for Socket {
    fn send(&self, bytes: Vec<u8>) {
        let _ = self.to_far.send(bytes);
    }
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

/// What `locate` answered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Located {
    pub authority: String,
    pub name: String,
    pub secure: bool,
    pub offer: Vec<u8>,
    /// The framer's own head lines for a request (`LocateIn::defaults_buf`), as written.
    pub defaults: String,
}

impl Host {
    /// `locate` `target`, judged by the kind's own check.
    pub fn locate(&mut self, target: &str) -> Result<Located, Outcome> {
        self.locate_as(target, false)
    }

    pub fn locate_as(&mut self, target: &str, accept: bool) -> Result<Located, Outcome> {
        let (mut a, mut n, mut p) = (vec![0_u8; 256], vec![0_u8; 256], vec![0_u8; 64]);

        let mut d = vec![0_u8; 256];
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
        let offer = p[..o.alpn_written as usize].to_vec();
        check_locate(r, &o, 256, 256, 64, &offer, 256).expect("locate passes the kind's check");
        if r != Outcome::Ready {
            return Err(r);
        }
        Ok(Located {
            authority: String::from_utf8_lossy(&a[..o.authority_written as usize]).into_owned(),
            name: String::from_utf8_lossy(&n[..o.name_written as usize]).into_owned(),
            secure: o.secure != 0,
            offer,
            defaults: String::from_utf8_lossy(&d[..o.defaults_written as usize]).into_owned(),
        })
    }

    /// `encode` an envelope: `path` as the target head word, then `fields`, then the one message
    /// `body`.
    pub fn encode(&mut self, path: &str, fields: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
        let all: Vec<Field> = fields
            .iter()
            .map(|(n, v)| Field {
                name: s(n),
                value: s(v),
            })
            .collect();
        let mut i: EncodeIn = z();
        i.target = s(path);
        i.fields = all.as_ptr();
        i.fields_len = all.len();
        i.body = body.as_ptr();
        i.body_len = body.len();
        i.sink = self.sink();

        i.sink.wire_cap = self.wire.len();
        let mut o: FramerOut = z();
        assert_eq!(
            // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
            // and the door instance for this synchronous call; the selected slot and index agree.
            unsafe { call(self.ops.encode, self.inst, &mut i, &mut o, slot::ENCODE) },
            Outcome::Ready
        );
        self.wire[..o.yielded.wire_len as usize].to_vec()
    }

    /// `emit` `bytes` on `stream`.
    pub fn emit(&mut self, stream: u64, bytes: &[u8], end: bool, deadline_ns: u64) -> Outcome {
        let mut i: EmitIn = z();
        i.framing = self.framing;
        i.stream = stream;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.end_of_frame = u32::from(end);
        i.deadline_ns = deadline_ns;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.emit, self.inst, &mut i, &mut o, slot::EMIT) };
        if self.take(r, &o) != Outcome::Ready {
            return r;
        }
        self.drain(slot::EMIT, stream)
    }

    /// `encode` a one-message call and `emit` it as one whole frame.
    pub fn ask(&mut self, stream: u64, path: &str, body: &[u8], deadline_ns: u64) {
        let c = self.encode(path, &[], body);
        assert_eq!(self.emit(stream, &c, true, deadline_ns), Outcome::Ready);
    }

    /// `refuse` accepted `stream` with the trailer block `bytes`, stating no neutral status.
    pub fn refuse(&mut self, stream: u64, bytes: &[u8]) -> Outcome {
        self.refuse_as(stream, bytes, 0)
    }

    /// `refuse` accepted `stream` with the trailer block `bytes` and the neutral `status`.
    pub fn refuse_as(&mut self, stream: u64, bytes: &[u8], status: u32) -> Outcome {
        let mut i: RefuseIn = z();
        i.framing = self.framing;
        i.stream = stream;
        i.has_stream = 1;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.status = status;
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.refuse, self.inst, &mut i, &mut o, slot::REFUSE) };
        if self.take(r, &o) != Outcome::Ready {
            return r;
        }
        self.drain(slot::REFUSE, stream)
    }

    /// Ingest whatever the far end sends until it stays quiet for `quiet` or `until` holds; the
    /// first op that fails ends the pump with its outcome.
    pub fn pump_until(&mut self, quiet: Duration, until: impl Fn(&[Got]) -> bool) -> Outcome {
        let mut idle = Duration::ZERO;
        let step = Duration::from_millis(5);
        while idle < quiet && !until(&self.got) {
            let (bytes, end) = {
                let sock = self.sock.as_ref().expect("a socket");
                let mut g = sock.rx.lock().expect("rx");
                let end = g.1;
                g.1 = false;
                (g.0.drain(..).collect::<Vec<u8>>(), end)
            };
            if bytes.is_empty() && !end {
                std::thread::sleep(step);
                idle += step;
                continue;
            }
            idle = Duration::ZERO;
            let mut i: IngestIn = z();
            i.framing = self.framing;
            i.bytes = bytes.as_ptr();
            i.len = bytes.len();
            i.end = u32::from(end);
            i.sink = self.sink();
            let mut o: FramerOut = z();
            // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
            // and the door instance for this synchronous call; the selected slot and index agree.
            let r = unsafe { call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST) };
            if self.take(r, &o) != Outcome::Ready {
                return r;
            }
            let r = self.drain(slot::INGEST, 0);
            if r != Outcome::Ready || end {
                return r;
            }
        }
        Outcome::Ready
    }

    /// Stream `stream`'s whole frames (pieces joined up to each end-of-frame) up to its status:
    /// the head, the messages and (on an accepted stream) the far end's empty last.
    pub fn frames(&self, stream: u64) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut cur = Vec::new();
        for g in self.got.iter().filter(|g| g.stream == stream) {
            if g.coded() {
                break;
            }
            cur.extend_from_slice(&g.bytes);
            if g.flags & PIECE_END_OF_FRAME != 0 {
                out.push(std::mem::take(&mut cur));
            }
        }
        out
    }

    /// Stream `stream`'s end (`over`), once it arrived.
    pub fn terminal(&self, stream: u64) -> Option<(u32, u8, bool, Vec<u8>)> {
        over(&self.got, stream)
    }

    /// Accepted stream `stream`'s head words: (method, target, authority).
    pub fn head_words(&self, stream: u64) -> Option<(String, String, String)> {
        self.words
            .iter()
            .find(|w| w.0 == stream)
            .map(|w| (w.1.clone(), w.2.clone(), w.3.clone()))
    }
}

/// The value of `name` in a head block frame.
pub fn field(block: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(block).ok()?;
    text.split("\r\n").find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// `payload` as one length-prefixed message.
pub fn lpm(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0];
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// A byte-blind codec: messages are bytes both ways.
#[derive(Debug, Clone, Default)]
pub struct RawCodec;

pub struct RawEncoder;
pub struct RawDecoder;

impl Codec for RawCodec {
    type Encode = Vec<u8>;
    type Decode = Bytes;
    type Encoder = RawEncoder;
    type Decoder = RawDecoder;
    fn encoder(&mut self) -> RawEncoder {
        RawEncoder
    }
    fn decoder(&mut self) -> RawDecoder {
        RawDecoder
    }
}

impl Encoder for RawEncoder {
    type Item = Vec<u8>;
    type Error = Status;
    fn encode(&mut self, item: Vec<u8>, dst: &mut EncodeBuf<'_>) -> Result<(), Status> {
        use bytes::BufMut;
        dst.put_slice(&item);
        Ok(())
    }
}

impl Decoder for RawDecoder {
    type Item = Bytes;
    type Error = Status;
    fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Bytes>, Status> {
        use bytes::Buf;
        let n = src.remaining();
        Ok(Some(src.copy_to_bytes(n)))
    }
}

type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// `/t.T/Unary`: answers `got:<message>`, and `;timeout=<grpc-timeout>` when the call carried one.
struct Unary;
impl tower::Service<Request<Bytes>> for Unary {
    type Response = Response<Vec<u8>>;
    type Error = Status;
    type Future = BoxFut<Result<Response<Vec<u8>>, Status>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: Request<Bytes>) -> Self::Future {
        let timeout = req
            .metadata()
            .get("grpc-timeout")
            .and_then(|v| v.to_str().ok())
            .map(|v| format!(";timeout={v}"))
            .unwrap_or_default();
        let meta = req
            .metadata()
            .get("x-meta")
            .and_then(|v| v.to_str().ok())
            .map(|v| format!(";meta={v}"))
            .unwrap_or_default();
        let mut out = b"got:".to_vec();
        out.extend_from_slice(req.get_ref());
        out.extend_from_slice(timeout.as_bytes());
        out.extend_from_slice(meta.as_bytes());
        Box::pin(async move {
            let mut r = Response::new(out);
            r.metadata_mut()
                .insert("x-answer", "yes".parse().expect("value"));
            Ok(r)
        })
    }
}

type MsgStream = Pin<Box<dyn futures::Stream<Item = Result<Vec<u8>, Status>> + Send>>;

/// `/t.T/List`: three messages, `a`, `bb`, `ccc`.
struct List;
impl tower::Service<Request<Bytes>> for List {
    type Response = Response<MsgStream>;
    type Error = Status;
    type Future = BoxFut<Result<Response<MsgStream>, Status>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<Bytes>) -> Self::Future {
        Box::pin(async move {
            let items: Vec<Result<Vec<u8>, Status>> =
                vec![Ok(b"a".to_vec()), Ok(b"bb".to_vec()), Ok(b"ccc".to_vec())];
            let s: MsgStream = Box::pin(futures::stream::iter(items));
            Ok(Response::new(s))
        })
    }
}

/// `/t.T/Fail`: `NOT_FOUND`, with a message that needs percent-encoding.
struct Fail;
impl tower::Service<Request<Bytes>> for Fail {
    type Response = Response<Vec<u8>>;
    type Error = Status;
    type Future = BoxFut<Result<Response<Vec<u8>>, Status>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Status>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, _: Request<Bytes>) -> Self::Future {
        Box::pin(async move { Err(Status::not_found("no such key: \u{2713} 100%")) })
    }
}

/// The text `Fail` answers, as the far end meant it.
pub const FAIL_TEXT: &str = "no such key: \u{2713} 100%";

/// Service `t.T`.
#[derive(Clone, Default)]
pub struct TestSvc;

impl tonic::server::NamedService for TestSvc {
    const NAME: &'static str = "t.T";
}

impl<B> tower::Service<http::Request<B>> for TestSvc
where
    B: http_body::Body<Data = Bytes> + Send + 'static,
    B::Error: Into<Box<dyn std::error::Error + Send + Sync>> + Send + 'static,
{
    type Response = http::Response<tonic::body::Body>;
    type Error = Infallible;
    type Future = BoxFut<Result<Self::Response, Infallible>>;
    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        Poll::Ready(Ok(()))
    }
    fn call(&mut self, req: http::Request<B>) -> Self::Future {
        let path = req.uri().path().to_owned();
        Box::pin(async move {
            let mut g = tonic::server::Grpc::new(RawCodec);
            Ok(match path.as_str() {
                "/t.T/Unary" => g.unary(Unary, req).await,
                "/t.T/List" => g.server_streaming(List, req).await,
                "/t.T/Fail" => g.unary(Fail, req).await,
                "/t.T/Hang" => std::future::pending().await,
                _ => Status::unimplemented("no such method").into_http(),
            })
        })
    }
}

/// Serve `t.T` with hyper's HTTP/2 server over `io`.
pub async fn serve_h2<IO>(io: IO)
where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let svc = hyper_util::service::TowerToHyperService::new(TestSvc);
    let _ = hyper::server::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new())
        .serve_connection(hyper_util::rt::TokioIo::new(io), svc)
        .await;
}
