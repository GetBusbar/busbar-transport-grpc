// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DROPPED-IN DOOR: this product's freshly built cdylib, loaded and asked for its door.

use busbar_contract::abi::mechanism::door::Door;
use busbar_contract::abi::transport::Ops;
use busbar_plugin_loader::dispatch::load::{open_dropped_image, OpenedImage};

pub fn dropped() -> (&'static Ops, &'static OpenedImage) {
    let exe = std::env::current_exe().expect("the test binary has a path");
    let profile = exe
        .parent()
        .and_then(|d| d.parent())
        .expect("target/<profile>");
    let file = format!(
        "{}busbar_transport_grpc_plugin{}",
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
    // The test runner supplies this freshly built actual product cdylib; local runs use the same
    // product's deterministic target/profile path, with a missing image fatal. The loader opens it
    // (its one dlopen, LINT-RULES LR-123), runs the door function and validates the door; the image
    // is held open (leaked) for the test binary's life.
    let lib: &'static OpenedImage = Box::leak(Box::new(
        open_dropped_image(&path)
            .expect("load")
            .expect("the door symbol"),
    ));
    let d: *const Door = lib.door();
    // SAFETY: the dropped-in door's `'static` table.
    (unsafe { &*(*d).ops().cast::<Ops>() }, lib)
}
