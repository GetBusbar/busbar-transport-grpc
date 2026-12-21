// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Droppable `cdylib` wrapper for the `grpc` transport plugin.
//! Cannot `#![forbid(unsafe_code)]` because `export!` emits `#[unsafe(no_mangle)]` for `busbar_plugin`.

#![deny(missing_docs)]

pub use busbar_transport_grpc::PLUGIN;

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_transport_grpc::PLUGIN);
