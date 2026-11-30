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

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::typed::transport::{
    Conn, Declare, Emit, Methods, Role as Side, Sides, Sink, Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

pub use engine::{Answer, H2Windows, Origin, Posture, Role, Session};
pub use meta::{setting, KEY};

/// The error numbers this plugin's failures carry (`Declare::errors`): none. Its refusals are
/// settings and protocol refusals that name their cause in their own words.
pub const ERRORS: &[u16] = &[];

/// The `grpc` transport: the instance's settings, and a [`Session`] per connection.
pub struct Grpc {
    posture: Posture,
}

impl Plugin for Grpc {
    const SCHEMA: &'static str = meta::SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
        // `open` is the plugin's migration (IF §47): this plugin's settings have one shape, so there
        // is nothing to convert and nothing to settle.
        Ok(Self {
            posture: meta::read_settings(settings)?,
        })
    }
}

impl Transport for Grpc {
    type Session = Session;

    fn declare(d: &mut Declare<'_, '_>) {
        d.methods(
            Methods::BEGIN | Methods::INGEST | Methods::EMIT | Methods::TIMER | Methods::OFFER,
        )
        .sides(Sides::SERVER | Sides::CLIENT)
        .schema(meta::SETTINGS_SCHEMA);
    }

    fn begin(
        &self,
        _cx: Ctx<'_>,
        conn: &Conn<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<Session, Fail> {
        let alpn = conn.alpn();
        // `h2` agreed, or no agreement at all (cleartext: HTTP/2 by prior knowledge).
        if !(alpn.is_empty() || alpn == "h2") {
            return Err(Fail::refused_because(
                refused::R_INVALID,
                "begin: gRPC needs h2, and another protocol was agreed",
            ));
        }
        let origin = Origin {
            scheme: if alpn.is_empty() { "http" } else { "https" },
            authority: conn.peer().to_owned(),
        };
        let mut session = match conn.role() {
            Side::Server => Session::accept(self.posture, origin),
            Side::Client => Session::dial(self.posture, origin),
            _ => {
                return Err(Fail::refused_because(
                    refused::R_INVALID,
                    "begin: gRPC serves accepted and dialled connections only",
                ));
            }
        };
        session.open(conn.leftover(), conn.mono_ns(), out)?;
        Ok(session)
    }

    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        // Row 18: every byte goes to hyper's HTTP/2 connection, which keeps what it has not yet framed, so the
        // session takes its whole input. The one TAKEN of the answer, its first record (an error owes none).
        taken(out, rx.len())?;
        s.wall(cx.services().now_s());
        s.ingest(rx, cx.services().mono_ns(), out)
    }

    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        // At most four entries: one per piece of a set (E_END's is empty). Borrowed, on the stack.
        let (lent, n) = e.lend::<4>();
        s.wall(cx.services().now_s());
        s.emit(
            e.stream,
            e.pieces,
            e.arg,
            &lent[..n],
            cx.services().mono_ns(),
            out,
        )
    }

    fn timer(&self, cx: Ctx<'_>, s: &mut Session, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        // Row 18: a timer has no input: TAKEN 0, the answer's first record.
        taken(out, 0)?;
        s.wall(cx.services().now_s());
        s.timer(cx.services().mono_ns(), out)
    }

    fn offer(&self, _cx: Ctx<'_>, role: Side, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        offer(role, out)
    }
}

/// Row 18: the one TAKEN of an `ingest` or `timer` answer, the bytes of the call's input the session consumed.
/// Written by the trait methods only, first, before the session writes anything.
///
/// # Errors
///
/// F_LIMIT for an input longer than TAKEN can state; the answer does not fit the output buffer.
fn taken(out: &mut impl Sink, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "an input longer than TAKEN can state")
    })?;
    out.taken(value)?;
    Ok(())
}

/// The offer on `role` (IF §8.7 `offer`): ALPN `h2` alone, the protocol a gRPC client negotiates over
/// TLS; and on the dialling side the framer's own default head lines, which core adds to every call
/// that does not carry them before authentication signs the head.
///
/// # Errors
///
/// REFUSED `R_UNSUPPORTED` for a role this transport does not serve.
pub fn offer(role: Side, out: &mut impl Sink) -> Result<(), Fail> {
    match role {
        Side::Server => out.alpn("h2")?,
        Side::Client => {
            out.alpn("h2")?;
            out.line("content-type", msg::CONTENT_TYPE.as_bytes())?;
            out.line("te", b"trailers")?;
        }
        _ => return Err(Fail::unsupported()),
    }
    Ok(())
}

// The one `typed_plugin!` line: this plugin's header, its stamp and its kind table. `former_names` is the
// 1.5.5 `module:` word `grpc` (IF §12.10 item 2).
busbar_plugin_sdk::typed_plugin!(Transport, Grpc, former_names: "grpc");

#[cfg(test)]
mod tests;
