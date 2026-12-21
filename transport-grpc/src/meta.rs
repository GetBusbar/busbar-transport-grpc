// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Transport metadata, defaults, and JSON settings parser/validator.

use std::time::Duration;

use busbar_plugin_sdk::fail::{refused::R_CONFIG, Fail};
use busbar_plugin_sdk::json::{self, Category};
use serde::Deserialize;

use crate::engine::{H2Windows, Posture};
use crate::msg;

/// This transport's key: the protocol it serves.
pub const KEY: &str = "grpc";

/// The settings this transport reads.
pub mod setting {
    /// A dialled call's deadline when core states none, in seconds.
    pub const REQUEST_TIMEOUT_SECS: &str = "limits.upstream_request_timeout_secs";
    /// The largest message carried, in bytes.
    pub const BODY_MAX_BYTES: &str = "limits.request_body_max_bytes";
}

pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 300;

pub(crate) const DEFAULT_BODY_MAX: u64 = 33_554_432;

pub(crate) const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// Dialled HTTP/2 keep-alive PING interval. Matches gRFC A8's 5-minute minimum
/// so servers do not tear down long idle calls with GOAWAY `too_many_pings`.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(300);

const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// Static HTTP/2 flow-control windows (1 MiB stream, 4 MiB connection) shared by both sides.
/// Disables adaptive BDP PINGs and bounds stalled-reader buffering.
pub(crate) const H2_WINDOWS: H2Windows = H2Windows {
    stream: 1 << 20,
    conn: 4 << 20,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bag {
    #[serde(
        default,
        rename = "limits.upstream_request_timeout_secs",
        deserialize_with = "present"
    )]
    request_timeout: Option<Count>,
    #[serde(
        default,
        rename = "limits.request_body_max_bytes",
        deserialize_with = "present"
    )]
    body_max: Option<Count>,
}

/// Forces `Option` fields to deserialize through `T` when present so explicit `null` is rejected instead of treated as absent.
fn present<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

fn refuse(text: String) -> Fail {
    Fail::refused_because(R_CONFIG, text)
}

/// Unsigned integer JSON token (`u64`), rejecting strings, floats, signs, and booleans.
struct Count(Option<u64>);

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = json::Value::deserialize(d)?;
        Ok(Count(value.as_u64()))
    }
}

fn count(key: &str, unit: &str, raw: Option<Count>, default: u64) -> Result<u64, Fail> {
    match raw {
        None => Ok(default),
        Some(Count(n)) => n.filter(|n| *n > 0).ok_or_else(|| {
            refuse(msg::words(format_args!(
                "settings: {key} must be a count of {unit} above 0"
            )))
        }),
    }
}

/// Matches `busbar_plugin_sdk::json::MAX_JSON_DEPTH` to bound parser stack depth.
const MAX_JSON_DEPTH: usize = 128;

fn exceeds_max_depth(bytes: &[u8], max: usize) -> bool {
    let mut depth: usize = 0;
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'"' => {
                i += 1;
                while let Some(&c) = bytes.get(i) {
                    if c == b'"' {
                        i += 1;
                        break;
                    }
                    if c == b'\\' {
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'{' | b'[' => {
                depth += 1;
                if depth > max {
                    return true;
                }
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    false
}

/// Input-free reason for a JSON failure so raw parser excerpts never leak settings text.
fn json_error_reason(e: &json::Error) -> &'static str {
    match e.classify() {
        Category::Io => "io error while deserializing JSON",
        Category::Eof => "EOF while parsing JSON",
        Category::Data => "JSON value does not match the expected settings schema",
        Category::Syntax => "invalid JSON syntax",
    }
}

/// Parses and validates settings JSON (empty or whitespace defaults to `{}`).
pub(crate) fn read_settings(bytes: &[u8]) -> Result<Posture, Fail> {
    let bytes: &[u8] = if bytes.iter().all(u8::is_ascii_whitespace) {
        b"{}"
    } else {
        bytes
    };
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(refuse(
            "settings: the document must be an object".to_owned(),
        ));
    }
    if exceeds_max_depth(bytes, MAX_JSON_DEPTH) {
        return Err(refuse(msg::words(format_args!(
            "settings: JSON nesting exceeds {MAX_JSON_DEPTH} (keys: {}, {})",
            setting::REQUEST_TIMEOUT_SECS,
            setting::BODY_MAX_BYTES
        ))));
    }
    let bag: Bag = json::parse(bytes).map_err(|e| {
        refuse(msg::words(format_args!(
            "settings: {} (keys: {}, {})",
            json_error_reason(&e),
            setting::REQUEST_TIMEOUT_SECS,
            setting::BODY_MAX_BYTES
        )))
    })?;
    let secs = count(
        setting::REQUEST_TIMEOUT_SECS,
        "seconds",
        bag.request_timeout,
        DEFAULT_TIMEOUT_SECS,
    )?;
    let max = count(
        setting::BODY_MAX_BYTES,
        "bytes",
        bag.body_max,
        DEFAULT_BODY_MAX,
    )?;
    Ok(Posture {
        keep_alive_interval: Some(KEEP_ALIVE_INTERVAL),
        keep_alive_timeout: KEEP_ALIVE_TIMEOUT,
        windows: H2_WINDOWS,
        timeout: Duration::from_secs(secs),
        max_message_bytes: usize::try_from(max).unwrap_or(usize::MAX),
    })
}
