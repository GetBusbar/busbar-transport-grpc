// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **`grpc` transport as a droppable busbar plugin**: the `cdylib` a signed tarball of the wire
//! carries (`kind: transport`, key `grpc`).

#![forbid(unsafe_code)]

pub use busbar_transport_grpc::{door, linked, MACRO_DOOR};

busbar_contract::export_door!(busbar_transport_grpc::door);
