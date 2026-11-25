// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The gRPC transport: gRPC calls over HTTP/2, accepted and dialled, as a framer on the transport
//! kind (IF §8.7). Core owns the listener, the socket, TLS and ALPN; this turns the connection's
//! bytes into streams and streams into bytes, over `hyper`'s HTTP/2 driven by the SDK's `MemIo`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod chan;
mod engine;
mod meta;
pub mod msg;

use busbar_plugin_abi::fail::{failed, refused, Fail};
use busbar_plugin_abi::host::{Host, HostExt};
use busbar_plugin_abi::need::ChainBytes;
use busbar_plugin_abi::plugin::{Describe, Endpoints, Open};
use busbar_plugin_abi::records::{tag as generic, Out, U32Rec, Writer};
use busbar_plugin_abi::transport::{
    self as t, tag, ConnInfo, FB_CLIENT, FB_SERVER, M_BEGIN, M_EMIT, M_INGEST, M_OFFER, M_TIMER,
    ROLE_CLIENT, ROLE_SERVER,
};
use busbar_plugin_abi::types::{Bytes, Slice};
use busbar_plugin_abi::Transport;

pub use engine::{H2Windows, Origin, Posture, Role, Session};
pub use meta::{setting, KEY};

/// The error numbers this plugin's failures carry (`Describe::errors`): none. Its refusals are
/// settings and protocol refusals that name their cause in their own words.
pub const ERRORS: &[u16] = &[];

/// The `grpc` transport: the instance's settings, and a [`Session`] per connection.
pub struct Grpc {
    posture: Posture,
}

impl Open for Grpc {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        // `open` is the plugin's migration (IF §47): this plugin's settings have one shape, so there
        // is nothing to convert and nothing to settle.
        let posture = config.with(meta::read_settings)?;
        Ok(Self { posture })
    }

    fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        // No endpoint: core states every client endpoint of a transport from its own config
        // (TRANSPORT-SECURITY-POLICY §5).
        meta::read_settings(config).map(|_| ())
    }

    fn describe(d: &mut Describe<'_>) {
        d.methods(M_BEGIN | M_INGEST | M_EMIT | M_TIMER | M_OFFER)
            .facts(FB_SERVER | FB_CLIENT)
            .schema(meta::SETTINGS_SCHEMA);
    }
}

impl Transport for Grpc {
    type Session = Session;

    fn begin(&self, _h: &Host, conn: &ConnInfo<'_>, out: &mut Out<'_>) -> Result<Session, Fail> {
        let alpn = conn.alpn.get();
        // `h2` agreed, or no agreement at all (cleartext: HTTP/2 by prior knowledge).
        if !(alpn.is_empty() || alpn == "h2") {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "begin: gRPC needs h2, and another protocol was agreed",
            ));
        }
        let origin = Origin {
            scheme: if alpn.is_empty() { "http" } else { "https" },
            authority: conn.peer.get().to_owned(),
        };
        let mut session = match conn.role {
            ROLE_SERVER => Session::accept(self.posture, origin),
            ROLE_CLIENT => Session::dial(self.posture, origin),
            _ => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "begin: gRPC serves accepted and dialled connections only",
                ));
            }
        };
        session.open(conn.leftover.get(), conn.mono_ns, out)?;
        Ok(session)
    }

    fn ingest(
        &self,
        h: &Host,
        s: &mut Session,
        bytes: Bytes<'_>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // Row 18: every byte goes to hyper's HTTP/2 connection, which keeps what it has not yet framed, so the
        // session takes its whole input. The one TAKEN of the answer, its first record (an error owes none).
        taken(out, bytes.get().len())?;
        s.ingest(bytes.get(), h.mono_ns(), out)
    }

    fn emit(
        &self,
        h: &Host,
        s: &mut Session,
        stream: u64,
        pieces: u32,
        arg: u32,
        _credit: u64,
        parts: Slice<'_, Bytes<'_>>,
        out: &mut Out<'_>,
    ) -> Result<(), Fail> {
        // At most four entries: one per piece of a set (E_END's is empty). Borrowed, on the stack.
        let mut lent: [&[u8]; 4] = [&[]; 4];
        let n = parts.get().len().min(lent.len());
        for (slot, part) in lent.iter_mut().zip(parts.get()) {
            *slot = part.get();
        }
        s.emit(stream, pieces, arg, &lent[..n], h.mono_ns(), out)
    }

    fn timer(&self, h: &Host, s: &mut Session, out: &mut Out<'_>) -> Result<(), Fail> {
        // Row 18: a timer has no input: TAKEN 0, the answer's first record.
        taken(out, 0)?;
        s.timer(h.mono_ns(), out)
    }

    fn offer(&self, _h: &Host, role: u32, out: &mut Out<'_>) -> Result<(), Fail> {
        offer(role, out)
    }
}

/// Row 18: the one TAKEN of an `ingest` or `timer` answer, the bytes of the call's input the session consumed.
/// Written by the trait methods only, first, before the session writes anything.
///
/// # Errors
///
/// F_LIMIT for an input longer than TAKEN can state; the answer does not fit the output buffer.
fn taken<W: Writer>(out: &mut W, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "an input longer than TAKEN can state")
    })?;
    out.put_pod(tag::TAKEN, &U32Rec { value, _r: 0 })?;
    Ok(())
}

/// The offer on `role` (IF §8.7 `offer`): ALPN `h2` alone, the protocol a gRPC client negotiates over
/// TLS; and on the dialling side the framer's own default head lines, which core adds to every call
/// that does not carry them before authentication signs the head.
///
/// # Errors
///
/// REFUSED `R_UNSUPPORTED` for a role this transport does not serve.
pub fn offer<W: Writer>(role: u32, out: &mut W) -> Result<(), Fail> {
    match role {
        t::ROLE_SERVER => out.put_text(tag::ALPN, "h2")?,
        t::ROLE_CLIENT => {
            out.put_text(tag::ALPN, "h2")?;
            out.put_pair(generic::PAIR, "content-type", msg::CONTENT_TYPE.as_bytes())?;
            out.put_pair(generic::PAIR, "te", b"trailers")?;
        }
        _ => return Err(Fail::unsupported()),
    }
    Ok(())
}

// The one `plugin!` line: this plugin's header, its stamp and its kind table. `former_names` is the
// 1.5.5 `module:` word `grpc` (IF §12.10 item 2).
busbar_plugin_abi::plugin!(Transport, Grpc, former_names: "grpc");

#[cfg(test)]
mod tests;
