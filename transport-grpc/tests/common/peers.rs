// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! `peers.rs`'s support: the shared core (`mod.rs`), the test host and its tonic peer, plus the
//! quiet-only pump the peer scenarios wait on.

use std::time::Duration;

use busbar_contract::abi::mechanism::call::Outcome;

#[path = "mod.rs"]
mod base;
pub use base::*;

#[path = "host.rs"]
mod host;
pub use host::*;

#[path = "peer.rs"]
mod peer;
pub use peer::*;

/// The host this test drives, over the socket its tonic peer bridges.
pub type Host = host::Host<Socket>;

impl Host {
    pub fn pump(&mut self, quiet: Duration) -> Outcome {
        self.pump_until(quiet, |_| false)
    }
}
