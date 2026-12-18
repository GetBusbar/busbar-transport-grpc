// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

#[path = "../../../testing/settings/integer_token.rs"]
mod settings_profile;

use crate::meta::{
    read_settings, setting, DEFAULT_BODY_MAX, DEFAULT_TIMEOUT_SECS, SETTINGS_SCHEMA,
};

#[test]
fn settings_schema_matches_lifecycle() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    let validator = settings_profile::validator(&schema).unwrap();
    for (text, accepted) in [
        ("{}", true),
        ("null", false),
        ("[]", false),
        ("true", false),
        ("{\"unknown\":1}", false),
        ("{\"limits.upstream_request_timeout_secs\":1}", true),
        (
            "{\"limits.upstream_request_timeout_secs\":18446744073709551615}",
            true,
        ),
        ("{\"limits.upstream_request_timeout_secs\":0}", false),
        ("{\"limits.upstream_request_timeout_secs\":-1}", false),
        ("{\"limits.upstream_request_timeout_secs\":1.5}", false),
        ("{\"limits.upstream_request_timeout_secs\":\"1\"}", false),
        ("{\"limits.upstream_request_timeout_secs\":true}", false),
        ("{\"limits.upstream_request_timeout_secs\":null}", false),
        ("{\"limits.request_body_max_bytes\":1}", true),
        (
            "{\"limits.request_body_max_bytes\":18446744073709551615}",
            true,
        ),
        ("{\"limits.request_body_max_bytes\":0}", false),
        ("{\"limits.request_body_max_bytes\":-1}", false),
        ("{\"limits.request_body_max_bytes\":1.5}", false),
        ("{\"limits.request_body_max_bytes\":\"1\"}", false),
        ("{\"limits.request_body_max_bytes\":true}", false),
        ("{\"limits.request_body_max_bytes\":null}", false),
    ] {
        let value: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(validator.is_valid(&value), accepted, "schema: {text}");
        assert_eq!(
            read_settings(text.as_bytes()).is_ok(),
            accepted,
            "lifecycle: {text}"
        );
    }
    // Empty and blank bytes mean `{}`, as the declared defaults read.
    assert!(read_settings(b"").is_ok());
    assert!(read_settings(b" ").is_ok());
    assert!(read_settings(b"\n\t").is_ok());
}

#[test]
fn settings_schema_matches_declared_defaults() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    let properties = schema["properties"].as_object().unwrap();
    assert_eq!(properties.len(), 2);
    assert!(schema.get("required").is_none());
    for (key, default) in [
        (setting::REQUEST_TIMEOUT_SECS, DEFAULT_TIMEOUT_SECS),
        (setting::BODY_MAX_BYTES, DEFAULT_BODY_MAX),
    ] {
        let property = &properties[key];
        assert_eq!(property["default"].as_u64(), Some(default), "{key}");
        assert_eq!(property["type"], "integer");
        assert_eq!(property["minimum"], 1);
        assert_eq!(property["maximum"].as_u64(), Some(u64::MAX));
    }
}

#[test]
fn the_declared_defaults_are_what_an_empty_bag_reads() {
    let p = read_settings(b"{}").unwrap();
    assert_eq!(p.timeout.as_secs(), DEFAULT_TIMEOUT_SECS);
    assert_eq!(p.max_message_bytes as u64, DEFAULT_BODY_MAX);
    assert_eq!(
        p.keep_alive_interval,
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(p.keep_alive_timeout, std::time::Duration::from_secs(10));
    assert_eq!(
        p.windows,
        crate::engine::H2Windows {
            stream: 1 << 20,
            conn: 4 << 20,
        }
    );
    let p = read_settings(
        br#"{"limits.upstream_request_timeout_secs":7,"limits.request_body_max_bytes":4096}"#,
    )
    .unwrap();
    assert_eq!((p.timeout.as_secs(), p.max_message_bytes), (7, 4096));
}

#[test]
fn a_refused_key_is_named_with_its_unit() {
    let refused = read_settings(br#"{"limits.request_body_max_bytes":0}"#).unwrap_err();
    assert_eq!(refused.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
    assert!(refused
        .text()
        .contains("limits.request_body_max_bytes must be a count of bytes above 0"));
}

#[test]
fn settings_schema_integer_tokens_match_native_parser() {
    let schema: serde_json::Value = serde_json::from_str(SETTINGS_SCHEMA).unwrap();
    let profile = settings_profile::validator(&schema).unwrap();
    let standard = jsonschema::validator_for(&schema).unwrap();
    assert_eq!(schema["x-busbar-settings-profile"], "integer-token-v1");
    for (pointer, template, integer, kind) in [
        (
            r#"/properties/limits.upstream_request_timeout_secs"#,
            r#"{"limits.upstream_request_timeout_secs":TOKEN}"#,
            "1",
            "unsigned",
        ),
        (
            r#"/properties/limits.request_body_max_bytes"#,
            r#"{"limits.request_body_max_bytes":TOKEN}"#,
            "1",
            "unsigned",
        ),
    ] {
        assert_eq!(
            schema.pointer(pointer).unwrap()["x-busbar-integer-token"],
            kind
        );
        for (token, accepted) in [
            (integer.to_string(), true),
            (format!("{integer}.0"), false),
            (format!("{integer}e0"), false),
            (format!("{integer}E+0"), false),
        ] {
            let text = template.replace("TOKEN", &token);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert!(
                standard.is_valid(&value),
                "standard mathematical integer: {text}"
            );
            assert_eq!(profile.is_valid(&value), accepted, "profile: {text}");
            assert_eq!(
                read_settings(text.as_bytes()).is_ok(),
                accepted,
                "native: {text}"
            );
        }
        // Do not infer signed negative-zero behavior from a regular expression:
        // the profile must agree with the actual lifecycle parser.
        for token in [
            "null",
            "0",
            "-0",
            "-0.0",
            "0e0",
            "-1",
            "18446744073709551616",
        ] {
            let text = template.replace("TOKEN", token);
            let value: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(
                profile.is_valid(&value),
                read_settings(text.as_bytes()).is_ok(),
                "native sign/range: {text}"
            );
        }
    }
}

#[test]
fn deeply_nested_settings_are_refused() {
    let deep = format!("{{\"x\":{}{}}}", "[".repeat(129), "]".repeat(129));
    let refused = read_settings(deep.as_bytes()).unwrap_err();
    assert_eq!(refused.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
    assert!(refused.text().contains("JSON nesting exceeds 128"));
}

#[test]
fn malformed_settings_do_not_leak_raw_input() {
    let sentinel = "secret-token-value-9f3a";
    let bad = format!(r#"{{"limits.request_body_max_bytes": "{sentinel}" broken}}"#);
    let refused = read_settings(bad.as_bytes()).unwrap_err();
    assert_eq!(refused.code(), busbar_plugin_sdk::fail::refused::R_CONFIG);
    assert!(
        !refused.text().contains(sentinel),
        "raw parser error leaked input: {}",
        refused.text()
    );
}
