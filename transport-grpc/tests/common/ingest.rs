// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE HOST'S INGEST of far-side bytes it is handed, drained to the end of every `YIELD_MORE`.

use busbar_contract::abi::mechanism::call::Outcome;
use busbar_contract::abi::transport::{slot, FramerOut, IngestIn};

use super::host::{Far, Host};
use super::{call, z};

impl<S: Far> Host<S> {
    /// `ingest` `bytes` (`end` = the far side's last).
    pub fn feed(&mut self, bytes: &[u8], end: bool) -> Outcome {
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
        self.drain(slot::INGEST, 0)
    }
}
