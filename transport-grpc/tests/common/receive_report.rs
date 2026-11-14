// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `receive_report.rs`'s support: the shared core (`mod.rs`), the dropped-in door and the test
//! host with its ingest, plus the one-shot ingest that reads the retained-input report. Its host
//! holds no socket: no far end is ever reached.

use std::convert::Infallible;

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{slot, FramerOut, IngestIn};

#[path = "mod.rs"]
mod base;
pub use base::*;

#[path = "cdylib.rs"]
mod cdylib;
pub use cdylib::*;

#[path = "host.rs"]
mod host;
pub use host::*;

#[path = "ingest.rs"]
mod ingest;

/// No far end: these tests begin every framing without a socket.
impl Far for Infallible {
    fn send(&self, _: Vec<u8>) {
        match *self {}
    }
}

/// The host this test drives, which holds no socket.
pub type Host = host::Host<Infallible>;

impl Host {
    /// `ingest` `bytes` once, without re-calling on `YIELD_MORE`: its outcome, and the far-side
    /// byte count its answer reports the framing still holds unread (`framer.retained_input`).
    pub fn feed_reported(&mut self, bytes: &[u8]) -> (Outcome, Option<u64>) {
        let mut i: IngestIn = z();
        i.framing = self.framing;
        i.bytes = bytes.as_ptr();
        i.len = bytes.len();
        i.sink = self.sink();
        let mut o: FramerOut = z();
        // SAFETY: this fixture lends the matching concrete ABI frames and owns their nested buffers
        // and the door instance for this synchronous call; the selected slot and index agree.
        let r = unsafe { call(self.ops.ingest, self.inst, &mut i, &mut o, slot::INGEST) };
        let ext = o.head.extensions;
        let bytes: &[u8] = if ext.len == 0 {
            &[]
        } else {
            // SAFETY: the door's answer lease holds its extension bytes; the harness never releases.
            unsafe { std::slice::from_raw_parts(ext.ptr, ext.len) }
        };
        let retained = busbar_contract::abi::sdk::transport::receive::decode(bytes)
            .expect("a well-formed retained-input report");
        self.take(r, &o);
        (r, retained)
    }
}
