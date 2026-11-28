// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `grpc` transport as a droppable busbar plugin: the `cdylib` a signed tarball carries (`kind: transport`,
//! identity `busbar-transport-grpc`, former name `grpc`). It re-exports the logic crate's header and, built
//! with the `dropped-in` feature, exports it as this image's ONE symbol, `busbar_plugin`, with
//! `busbar_plugin_sdk::export!` (whose one `#[unsafe(no_mangle)]` attribute is the only `unsafe` token a
//! plugin crate carries, so this crate cannot `forbid(unsafe_code)`; the logic crate holds none).

#![deny(missing_docs)]

pub use busbar_transport_grpc::PLUGIN;

#[cfg(feature = "dropped-in")]
busbar_plugin_sdk::export!(busbar_transport_grpc::PLUGIN);
