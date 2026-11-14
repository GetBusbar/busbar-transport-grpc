// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The **`grpc` transport as a droppable busbar plugin**: the `cdylib` a signed tarball of the wire
//! carries (`kind: transport`, key `grpc`).

#![forbid(unsafe_code)]

pub use busbar_transport_grpc::{door, linked, MACRO_DOOR};

/// The exported door: the macro's `#[no_mangle]` symbol is the one exemption.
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
#[expect(
    unsafe_code,
    reason = "the macro's #[no_mangle] symbol is the one exemption"
)]
mod exported {
    busbar_contract::export_door!(busbar_transport_grpc::door);
}
