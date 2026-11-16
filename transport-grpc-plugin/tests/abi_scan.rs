// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! R131 `test-unsafe-outside-boundary` over this repository (SDK-SAFE-TEST-HOST r7 section 2.1, section 7 MR 8).
//!
//! Every test-reachable file in the repository (under `tests/`, `benches/`, `examples/`, or reached only from a
//! `#[cfg(test)]` module) must hold no `unsafe` and none of the raw back doors the safe test host replaces
//! (`dispatch::Frame`, `Plugin::call`, `LoadedDoor`, `LinkedRow::of_raw`, `.plugin(`, ...). Tests drive a plugin
//! through `busbar_plugin_test` (the facade) only.
//!
//! Copy this file unchanged to `tests/abi_scan.rs` of the plugin package. The package's only test dependency on
//! busbar is `busbar-plugin-test` under `[dev-dependencies]`.

use std::path::{Path, PathBuf};

use busbar_plugin_test::abi_scan::r131;

/// The repository root: the nearest ancestor of this package whose manifest declares `[workspace]`
/// (the package's own directory when it is not in a workspace).
fn repository_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    for dir in start.ancestors() {
        let manifest = dir.join("Cargo.toml");
        if let Ok(text) = std::fs::read_to_string(&manifest) {
            if text.lines().any(|l| l.trim() == "[workspace]") {
                return dir.to_path_buf();
            }
        }
    }
    start.to_path_buf()
}

#[test]
fn r131_holds_over_every_test_reachable_file() {
    let root = repository_root();
    let found: Vec<String> = r131(&root).iter().map(ToString::to_string).collect();
    assert!(
        found.is_empty(),
        "R131: {} finding(s) in test-reachable code; port each to busbar_plugin_test:\n{}",
        found.len(),
        found.join("\n")
    );
}
