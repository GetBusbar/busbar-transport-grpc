// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DROPPED-IN DOOR: this product's freshly built cdylib, loaded and asked for its door.

use busbar_contract::abi::mechanism::door::Door;
use busbar_contract::abi::mechanism::DOOR_SYMBOL;
use busbar_contract::abi::transport::Ops;

pub fn dropped() -> (&'static Ops, &'static libloading::Library) {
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
    // SAFETY: the test runner supplies this freshly built actual product cdylib; local runs
    // use the same product's deterministic target/profile path, with a missing image fatal.
    let lib: &'static libloading::Library = Box::leak(Box::new(
        unsafe { libloading::Library::new(path) }.expect("load"),
    ));
    // SAFETY: the one exported symbol, a `DoorFn`.
    let door: libloading::Symbol<'_, unsafe extern "C" fn() -> *const Door> =
        unsafe { lib.get(DOOR_SYMBOL) }.expect("the door symbol");
    // SAFETY: the exported door takes no argument and answers a `'static` door.
    let d = unsafe { door() };
    // SAFETY: the dropped-in door's `'static` table.
    (unsafe { &*(*d).ops().cast::<Ops>() }, lib)
}
