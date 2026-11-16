// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What this transport declares about itself: its key, the settings it reads and the JSON Schema it
//! publishes for them (`settings.schema.json`, D_SCHEMA).
//!
//! The plugin has no data and no older settings shape: no 1.5.5 config can hold a `transport`
//! instance (IF §8.7), so `open`'s migration (IF §7.2, round 31) is one marker read that always says
//! "current": a key this parser does not know is an unknown setting, never a newer one to convert.

use std::fmt;
use std::time::Duration;

use busbar_plugin_abi::fail::{refused::R_CONFIG, Fail};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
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

/// A dialled call's deadline when core states none, in seconds: core's own default for an upstream
/// request, restated in this transport's schema.
pub(crate) const DEFAULT_TIMEOUT_SECS: u64 = 300;

/// The largest message payload by default: 32 MiB.
pub(crate) const DEFAULT_BODY_MAX: u64 = 33_554_432;

/// The published settings schema, declared in `describe`.
pub(crate) const SETTINGS_SCHEMA: &str = include_str!("../settings.schema.json");

/// HTTP/2 keep-alive on a dialled connection: a PING this often (fixed here, not an operator
/// setting), so a far end gone silent is found while a call waits on it. No more often than gRPC
/// servers' default ping enforcement permits (gRFC A8: a minimum of 5 minutes, then GOAWAY
/// `too_many_pings` after two strikes), so a long idle call is not torn down for its own pings.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(300);

/// How long a keep-alive PING may go unanswered before the dialled connection is failed.
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP/2 static flow-control windows, both sides (fixed here, not an operator setting): 1 MiB per
/// stream, 4 MiB per connection. Static, so no BDP PING is sent and a stalled reader buffers at most
/// these (the adaptive window could grow to 16 MiB); one constant, so dial and accept cannot drift.
pub(crate) const H2_WINDOWS: H2Windows = H2Windows {
    stream: 1 << 20,
    conn: 4 << 20,
};

/// The document in the one shape this plugin accepts. A key that is present but of the wrong type
/// (`null` included) is refused; absent is `None`.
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

/// `Some` for any value the field's type accepts, so that `null` is the type's refusal and not
/// "absent".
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

/// A setting's value as written: `Some(n)` when it is a JSON number whose token is an unsigned
/// integer that fits a `u64`, `None` for anything else (a string, even one of digits; `true`;
/// `null`; an array or object; a sign, fraction or exponent; a value past `u64::MAX`).
///
/// Read through `deserialize_any`, not `sonic_rs::RawNumber`: `RawNumber` also takes a string of
/// digits (`"1"`) and hands it over unquoted, so a quoted count would pass the lifecycle while the
/// schema refuses it. With `arbitrary_precision`, `deserialize_any` hands a number as a one-entry
/// map from sonic-rs's own number token to the number's text, so the text is read exactly and a
/// string never passes for one.
struct Count(Option<u64>);

impl<'de> Deserialize<'de> for Count {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(CountVisitor)
    }
}

struct CountVisitor;

impl<'de> Visitor<'de> for CountVisitor {
    type Value = Count;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a count")
    }

    fn visit_u64<E: de::Error>(self, n: u64) -> Result<Count, E> {
        Ok(Count(Some(n)))
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Count, E> {
        Ok(Count(None))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Count, E> {
        Ok(Count(None))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Count, E> {
        Ok(Count(None))
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<Count, E> {
        Ok(Count(None))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Count, E> {
        Ok(Count(None))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Count, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(Count(None))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Count, A::Error> {
        let mut entries = 0_usize;
        let mut count = None;
        while let Some(is_number) = map.next_key_seed(NumberKey)? {
            entries += 1;
            if is_number && entries == 1 {
                let text: &'de str = map.next_value()?;
                count = text.parse::<u64>().ok();
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(Count(if entries == 1 { count } else { None }))
    }
}

/// A map key: `true` only for sonic-rs's own number token, told by its address
/// (`sonic_rs::is_number_token`), never by its spelling, so a document's key spelled the same is
/// an ordinary key.
struct NumberKey;

impl<'de> DeserializeSeed<'de> for NumberKey {
    type Value = bool;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<bool, D::Error> {
        d.deserialize_str(self)
    }
}

impl<'de> Visitor<'de> for NumberKey {
    type Value = bool;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a key")
    }

    fn visit_borrowed_str<E: de::Error>(self, key: &'de str) -> Result<bool, E> {
        Ok(sonic_rs::is_number_token(key))
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<bool, E> {
        Ok(false)
    }
}

/// A count above zero, as an unsigned integer token, in the words that name its key.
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

/// The settings blob's bytes, read (empty or blank bytes mean `{}`) and validated.
///
/// # Errors
///
/// REFUSED `R_CONFIG` naming the first thing wrong.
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
    let bag: Bag = sonic_rs::from_slice(bytes).map_err(|e| {
        refuse(msg::words(format_args!(
            "settings: {e} (keys: {}, {})",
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
