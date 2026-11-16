// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! **ONE `grpc` DOOR, BOTH WAYS IN**: the linked door (`busbar_transport_grpc::door`) and
//! this crate's built cdylib (the same door behind the one `export_door!`), each admitted through the
//! loader's ONE door validation on the plugin test facade's host (SDK-SAFE-TEST-HOST 3.1-3.4), give
//! the same Statement; the negative cases offer it changed and assert the refusal.

use busbar_contract::abi::mechanism::rendering;
use busbar_plugin_test::rendering_of;

/// This product's library, as the facade's host looks it up.
const LIB: &str = "busbar_transport_grpc_plugin";

/// This product's freshly built cdylib (`BUSBAR_PLUGIN_CDYLIB` in CI), for the cases that offer
/// it with a changed Statement. A missing artifact is a hard failure.
fn cdylib() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let profile = exe
        .parent()
        .and_then(|d| d.parent())
        .expect("target/<profile>");
    let file = format!(
        "{}{LIB}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    let path = match std::env::var_os("BUSBAR_PLUGIN_CDYLIB") {
        Some(path) => {
            let path = std::path::PathBuf::from(path);
            assert!(path.is_absolute(), "BUSBAR_PLUGIN_CDYLIB must be absolute");
            path
        }
        None => profile.join(file),
    };
    assert!(
        path.is_file(),
        "build this product's actual cdylib before testing: {}",
        path.display()
    );
    path
}

/// The Statement a compiled-in build holds for this door, as the loader renders it.
fn stated() -> Vec<u8> {
    rendering_of(busbar_transport_grpc::door).expect("the door states itself")
}

#[test]
fn the_statement_carries_the_declares_document() {
    let read = rendering::read(&stated()).unwrap();
    assert_eq!(
        busbar_contract::abi::mechanism::extensions::declares(&read.extensions.bytes),
        Some(&include_bytes!("../../transport-grpc/declares.json")[..]),
    );
}

/// The gRPC door offers no authentication point and makes no authentication call.
#[test]
fn the_statement_offers_no_auth_point() {
    let read = rendering::read(&stated()).unwrap();
    let points =
        busbar_contract::abi::transport::check::check_offered_points(&read.extensions.bytes)
            .map(|p| p.0);
    assert_eq!(points, Ok(0));
}

#[path = "support/negative.rs"]
mod negative;
