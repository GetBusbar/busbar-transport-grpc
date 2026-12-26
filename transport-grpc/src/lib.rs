// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! gRPC-over-HTTP/2 transport framer (accepted and dialled) over `hyper` and `MemIo`.
//! Core owns sockets, TLS, and ALPN; this crate frames bytes into streams and streams into bytes.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

// busbar:request-path
mod cold;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod chan;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
mod engine;
mod meta;
// busbar:request-path
#[cfg_attr(
    not(test),
    deny(
        clippy::disallowed_macros,
        clippy::disallowed_methods,
        clippy::disallowed_types,
        clippy::redundant_clone,
        clippy::format_push_string,
        clippy::needless_collect,
        clippy::or_fun_call,
        clippy::needless_pass_by_value,
        clippy::allow_attributes,
        clippy::allow_attributes_without_reason
    )
)]
pub mod msg;

use busbar_plugin_sdk::fail::{failed, refused};
use busbar_plugin_sdk::host::HostExt;
use busbar_plugin_sdk::typed::transport::{
    piece, Conn, Declare, Emit, Methods, Role as Side, Sides, Sink, Transport, Wire,
};
use busbar_plugin_sdk::typed::{Ctx, Fail, Plugin};

pub use engine::{Answer, H2Windows, Origin, Posture, Role, Session};
pub use meta::{setting, KEY};

/// The gRPC transport plugin instance.
pub struct Grpc {
    posture: Posture,
}

impl Plugin for Grpc {
    const SCHEMA: &'static str = meta::SETTINGS_SCHEMA;

    fn open(_cx: Ctx<'static>, settings: &[u8]) -> Result<Self, Fail> {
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

    fn begin(&self, cx: Ctx<'_>, conn: &Conn<'_>, out: &mut Wire<'_, '_>) -> Result<Session, Fail> {
        let alpn = conn.alpn();
        // Empty ALPN permits cleartext HTTP/2 by prior knowledge.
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
        session.open(conn.leftover(), cx.services().mono_ns(), out)?;
        Ok(session)
    }

    fn ingest(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        rx: &[u8],
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        // hyper buffers unframed bytes internally, so every call consumes all of rx; TAKEN must be first.
        taken(out, rx.len())?;
        s.ingest(rx, cx.services().mono_ns(), out)
    }

    fn emit(
        &self,
        cx: Ctx<'_>,
        s: &mut Session,
        e: &Emit<'_>,
        out: &mut Wire<'_, '_>,
    ) -> Result<(), Fail> {
        if e.pieces == piece::CONSUMED {
            s.consumed(e.stream, e.credit);
        }
        let (lent, n) = e.lend::<4>();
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
        // TAKEN must precede all other records even with no input.
        taken(out, 0)?;
        s.timer(cx.services().mono_ns(), out)
    }

    fn offer(&self, _cx: Ctx<'_>, role: Side, out: &mut Wire<'_, '_>) -> Result<(), Fail> {
        offer(role, out)
    }
}

fn taken(out: &mut impl Sink, n: usize) -> Result<(), Fail> {
    let value = u32::try_from(n).map_err(|_| {
        Fail::failed_because(failed::F_LIMIT, "an input longer than TAKEN can state")
    })?;
    out.taken(value)?;
    Ok(())
}

/// Declares supported ALPN (`h2`) and default client gRPC headers for `role`.
///
/// # Errors
///
/// Returns `R_UNSUPPORTED` for roles other than server or client.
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

busbar_plugin_sdk::typed_plugin!(Transport, Grpc, former_names: "grpc");

#[cfg(test)]
mod tests;
