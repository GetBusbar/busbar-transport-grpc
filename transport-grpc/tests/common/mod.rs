// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE CORE every `grpc` door integration test shares: zeroed frames, lent text, the linked door
//! and one slot call. Each test's own support root (`common/<test>.rs`) adds the layers only it
//! drives: the dropped-in door, the test host, its ingest, and the tonic peer.

#![allow(unsafe_code, missing_docs)]

use std::ffi::c_void;
use std::mem::{size_of, zeroed};

use busbar_contract::abi::mechanism::call::{AbiStr, InHead, Op, OutHead, Outcome};
use busbar_contract::abi::transport::Ops;

pub fn z<T>() -> T {
    // SAFETY: every `in`/`out` here is plain C data; all-zero is a valid value of each.
    unsafe { zeroed() }
}

pub fn s(text: &str) -> AbiStr {
    // SAFETY: `text` is the test's own text, live for every call it is passed to.
    unsafe { AbiStr::from_raw_parts(text.as_ptr(), text.len()) }
}

pub fn linked() -> &'static Ops {
    // SAFETY: `door()` answers the `'static` door of this crate.
    #[allow(unused_unsafe)]
    let d = unsafe { busbar_transport_grpc::door() };
    // SAFETY: the door's `'static` table.
    unsafe { &*(*d).ops().cast::<Ops>() }
}

/// # Safety
/// The caller supplies this slot's concrete ABI input/output types, live nested ranges, and
/// the instance belonging to this door (or null only for an operation permitting no instance).
pub unsafe fn call<I, O>(
    op: Option<Op>,
    inst: *mut c_void,
    i: &mut I,
    o: &mut O,
    index: u32,
) -> Outcome {
    // SAFETY: `I` leads with an `InHead`, `O` with an `OutHead` (the table's own structs).
    unsafe {
        let ih = std::ptr::from_mut(i).cast::<InHead>();
        (*ih).size = size_of::<I>() as u32;
        (*ih).op = index;
        let oh = std::ptr::from_mut(o).cast::<OutHead>();
        (*oh).size = size_of::<O>() as u32;
    }
    // SAFETY: the slot is the door's own, called with the `in` and `out` built above.
    #[allow(unused_unsafe)]
    let raw = unsafe {
        (op.expect("every slot is filled"))(
            inst,
            std::ptr::from_ref(i).cast(),
            std::ptr::from_mut(o).cast(),
        )
    };
    raw.outcome()
}
