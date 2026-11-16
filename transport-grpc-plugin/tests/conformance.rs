// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The SDK's conformance suites over this plugin (ABI-MIN3-INTERFACE §14): the transport suite's generic and
//! transport cases (offer per side, ALPN, STREAM_* answers, E_REFUSE, E_CLOSE, backpressure) and `migrate`. The
//! suites run the linked `PLUGIN` and, in CI, the release cdylib `BUSBAR_PLUGIN_CDYLIB` names, built in its own
//! step. The plugin-specific arms (C-GRPC-DEADLINE, C-TRANSPORT-DEFAULTS, C-TRANSPORT-REFUSE,
//! C-TRANSPORT-BACKPRESSURE, C-TRANSPORT-CLOSE) run against a real HTTP/2 peer in the logic crate's own tests.

use busbar_plugin_abi::fail::refused::R_CONFIG;
use busbar_plugin_abi::transport::ROLE_SERVER;
use busbar_plugin_test::fake_needs::FakeNeeds;
use busbar_plugin_test::suites::{self, MigrateExpect, TransportCase};
use busbar_transport_grpc_plugin::PLUGIN;

/// The h2 client preface, an empty SETTINGS frame, then HEADERS on stream 1 (END_HEADERS | END_STREAM) holding
/// `:method POST`, `:scheme http`, `:path /s.S/M`, `:authority test`, `content-type: application/grpc` and
/// `te: trailers` (HPACK: 0x83 0x86, then literals with incremental indexing).
const H2_CALL: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\
    \x00\x00\x00\x04\x00\x00\x00\x00\x00\
    \x00\x00\x3c\x01\x05\x00\x00\x00\x01\
    \x83\x86\x44\x06/s.S/M\x41\x04test\
    \x40\x0ccontent-type\x10application/grpc\
    \x40\x02te\x08trailers";

/// The transport suite over the empty bag (the defaults): one gRPC call, one stream.
#[test]
fn the_transport_suite_passes() {
    suites::transport(
        &PLUGIN,
        b"{}",
        &[TransportCase {
            role: ROLE_SERVER,
            alpn: "h2",
            input: &[H2_CALL],
            expect_streams: 1,
        }],
    );
}

/// The suite over a bag that sets every key, and over cleartext prior knowledge (no ALPN).
#[test]
fn the_transport_suite_passes_with_every_key_set() {
    suites::transport(
        &PLUGIN,
        br#"{"limits.upstream_request_timeout_secs":30,"limits.request_body_max_bytes":1048576}"#,
        &[
            TransportCase {
                role: ROLE_SERVER,
                alpn: "h2",
                input: &[H2_CALL],
                expect_streams: 1,
            },
            TransportCase {
                role: ROLE_SERVER,
                alpn: "",
                input: &[H2_CALL],
                expect_streams: 1,
            },
        ],
    );
}

/// A current bag is canonical already: `open` writes nothing back (this plugin has no older shape: no 1.5.5
/// config can hold a transport instance).
#[test]
fn a_current_bag_settles_nothing() {
    for bag in [
        &b"{}"[..],
        br#"{"limits.upstream_request_timeout_secs":30}"#,
        br#"{"limits.request_body_max_bytes":4096}"#,
    ] {
        suites::migrate(
            &PLUGIN,
            bag,
            FakeNeeds::new(),
            MigrateExpect::Settled {
                config: None,
                core_cfg: &[],
            },
        );
    }
}

/// A key this plugin does not know is an unknown setting (REFUSED R_CONFIG), never a newer one to convert.
#[test]
fn an_unknown_key_is_refused() {
    suites::migrate(
        &PLUGIN,
        br#"{"policy":"cheapest"}"#,
        FakeNeeds::new(),
        MigrateExpect::Refused(R_CONFIG),
    );
}
