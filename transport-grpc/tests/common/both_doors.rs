// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The support of the tests that drive both doors' slots directly (`locate_deadline.rs`,
//! `stream_policy.rs`): the shared core (`mod.rs`) and the dropped-in door.

#[path = "mod.rs"]
mod base;
pub use base::*;

#[path = "cdylib.rs"]
mod cdylib;
pub use cdylib::*;
