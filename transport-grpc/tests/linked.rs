// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The `linked` entry the composition root folds, tied to the Statement the door states.

use busbar_contract::abi::mechanism::rendering;
use busbar_plugin_test::rendering_of;
use busbar_transport_grpc::{door, linked};

#[test]
fn the_linked_entry_states_the_framers_key_layers_and_session() {
    assert_eq!(linked::KEY, "grpc");
    assert!(linked::COMPOSES_OVER.is_empty());
    let d = (linked::door)();
    assert!(!d.ops().is_null());
    assert!(std::ptr::eq(d, door()), "one door");
}

/// The Statement, as the loader renders it from the door (`rendering_of`, safe), states the one
/// claim the linked entry names. (Its transport tail's claim rows, whose `session` the entry's
/// `SESSION` restates, and its `composes_over` count are rendered as tail facts no safe reader
/// reads back: left out, handoff sth-p-d.)
#[test]
fn the_linked_entry_equals_the_statement() {
    let statement = rendering::read(&rendering_of(door).expect("the door states itself"))
        .expect("a readable Statement");
    assert_eq!(statement.claims.len(), 1);
    let name = statement.claims[0].as_bytes();
    assert_eq!(name, linked::KEY.as_bytes());
}
