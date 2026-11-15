// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The door's statement passes the kind's own checks, its status rows class every canonical
//! `grpc-status`, and its settings read as their declarations say.

use busbar_contract::abi::transport::check::{
    check_claim_rows, check_claims, check_composes_over, check_fault_cover, check_fault_rows,
    check_settings, check_status_rows, check_tail,
};
use busbar_contract::abi::transport::{
    FAULT_CALLER, FAULT_HARD, FAULT_NONE, FAULT_TRANSIENT, ROLE_FRAMER, STATUS_CALLER_FAULT,
    STATUS_FAR_END_FAULT, STATUS_OTHER, STATUS_SUCCESS,
};

use super::{class_of, fault_of, read_settings, CLAIM_NAMES, STATEMENT, TAIL};
use crate::claims::CLAIMS;
use crate::meta::{COMPOSES_OVER, FAULT_ROWS, SETTINGS, STATUS_ROWS};

#[test]
fn the_tail_is_a_framer_that_names_no_other_transport() {
    assert_eq!(check_tail(&TAIL), Ok(()));

    assert_eq!(check_claim_rows(STATEMENT.claims_len(), &TAIL), Ok(()));
    assert_eq!(CLAIM_NAMES.len(), CLAIMS.len());
    assert_eq!(check_claims(CLAIMS), Ok(()));
    assert_eq!(check_composes_over(COMPOSES_OVER), Ok(()));
    assert_eq!(check_status_rows(STATUS_ROWS, CLAIMS.len() as u64), Ok(()));
    assert_eq!(check_fault_rows(FAULT_ROWS, CLAIMS.len() as u64), Ok(()));
    assert_eq!(check_fault_cover(STATUS_ROWS, FAULT_ROWS), Ok(()));
    assert_eq!(check_settings(SETTINGS), Ok(()));
    assert_eq!(TAIL.role, ROLE_FRAMER);

    assert!(COMPOSES_OVER.is_empty());
    assert_eq!(TAIL.composes_over_len(), 0);
}

#[test]
fn every_canonical_status_has_the_class_its_http_mapping_gives_it() {
    assert_eq!(class_of(0), STATUS_SUCCESS);
    for code in [1, 3, 5, 6, 7, 8, 9, 10, 11, 16] {
        assert_eq!(class_of(code), STATUS_CALLER_FAULT, "code {code}");
    }
    for code in [2, 4, 12, 13, 14, 15] {
        assert_eq!(class_of(code), STATUS_FAR_END_FAULT, "code {code}");
    }
    assert_eq!(class_of(17), STATUS_OTHER);
}

/// Every code gRPC defines, stated as the breaker's reading. Written out rather than derived from
/// the table, so a row that drifted fails here: which codes penalise the destination, which take it
/// down across every pool, and which are the caller's own and cost the destination nothing.
#[test]
fn every_canonical_status_has_the_breakers_fault_reading() {
    let expect: [(u16, u8); 17] = [
        (0, FAULT_CALLER),
        (1, FAULT_CALLER),
        (2, FAULT_TRANSIENT),
        (3, FAULT_CALLER),
        (4, FAULT_TRANSIENT),
        (5, FAULT_CALLER),
        (6, FAULT_CALLER),
        (7, FAULT_HARD),
        (8, FAULT_TRANSIENT),
        (9, FAULT_CALLER),
        (10, FAULT_TRANSIENT),
        (11, FAULT_CALLER),
        (12, FAULT_CALLER),
        (13, FAULT_TRANSIENT),
        (14, FAULT_TRANSIENT),
        (15, FAULT_TRANSIENT),
        (16, FAULT_HARD),
    ];
    for (code, fault) in expect {
        assert_eq!(fault_of(code), fault, "code {code}");
    }
    assert_eq!(FAULT_ROWS.len(), expect.len(), "one row per code, no more");

    assert_eq!(fault_of(17), FAULT_NONE);
    assert_eq!(fault_of(200), FAULT_NONE);
}

#[test]
fn settings_read_as_declared_and_refuse_what_is_not() {
    let p = read_settings(b"").expect("absent reads as {}");
    assert_eq!(p.timeout.as_secs(), 300);
    assert_eq!(p.max_message_bytes, 33_554_432);

    // No more often than gRPC servers' default ping enforcement allows (gRFC A8: 5 minutes, two
    // strikes, then GOAWAY `too_many_pings`), so an idle call is never torn down for its pings.
    assert_eq!(
        p.keep_alive_interval,
        Some(std::time::Duration::from_secs(300))
    );
    assert_eq!(p.keep_alive_timeout, std::time::Duration::from_secs(10));
    assert_eq!(p.windows, super::H2_WINDOWS);
    let p = read_settings(
        br#"{"limits.upstream_request_timeout_secs":5,"limits.request_body_max_bytes":1024}"#,
    )
    .expect("settings");
    assert_eq!((p.timeout.as_secs(), p.max_message_bytes), (5, 1024));
    let p = read_settings(
        br#"{"limits.upstream_request_timeout_secs":18446744073709551615,"limits.request_body_max_bytes":18446744073709551615}"#,
    )
    .expect("the schema maximum is accepted");
    assert_eq!(p.timeout, std::time::Duration::from_secs(u64::MAX));
    assert_eq!(p.max_message_bytes, usize::MAX);
    assert!(read_settings(b"not json").is_err());
    assert!(read_settings(br#"{"limits.upstream_request_timeout_secs":"5"}"#).is_err());
}

/// EACH DECLARED DEFAULT IS THE VALUE THE DOOR APPLIES when the setting is absent: the declaration
/// the host shows and validates, and the posture `open` reads from `{}`, never two facts.
#[test]
fn each_declared_default_is_the_value_an_absent_setting_reads_as() {
    use crate::meta::DEFAULT_TIMEOUT;
    use busbar_contract::abi::sdk::transport::DEFAULT_BODY_MAX;
    let p = read_settings(b"").expect("absent reads as {}");
    assert_eq!(DEFAULT_TIMEOUT.parse::<u64>(), Ok(p.timeout.as_secs()));
    assert_eq!(DEFAULT_BODY_MAX.parse::<usize>(), Ok(p.max_message_bytes));
}

/// AN ILL-TYPED OR ZERO SETTING IS REFUSED BY ITS NAME, in http's words (`settings: <key> must be a
/// count of <unit> above 0`, the kind's grammar): a zero timeout would fail every call at once, and
/// a zero ceiling would refuse every message.
#[test]
fn an_ill_typed_or_zero_setting_is_refused_by_its_name() {
    let why = |json: &[u8]| {
        read_settings(json)
            .err()
            .and_then(|r| r.text().map(str::to_owned))
    };
    let timeout =
        "settings: limits.upstream_request_timeout_secs must be a count of seconds above 0";
    let body = "settings: limits.request_body_max_bytes must be a count of bytes above 0";
    for (json, want) in [
        (
            &br#"{"limits.upstream_request_timeout_secs":"5"}"#[..],
            timeout,
        ),
        (br#"{"limits.upstream_request_timeout_secs":0}"#, timeout),
        (br#"{"limits.request_body_max_bytes":-1}"#, body),
        (br#"{"limits.request_body_max_bytes":0}"#, body),
    ] {
        assert_eq!(
            why(json).as_deref(),
            Some(want),
            "{}",
            String::from_utf8_lossy(json)
        );
    }
}

/// The tail states exactly the operations this door serves.
#[test]
fn the_tail_states_the_ops_the_door_serves() {
    use busbar_contract::abi::transport::{FACT_ACCEPTS, FACT_ADOPTS, FACT_DETACHES, FACT_DIALS};
    let ops = FACT_ACCEPTS | FACT_DIALS | FACT_DETACHES | FACT_ADOPTS;
    assert_eq!(TAIL.facts & ops, FACT_ACCEPTS | FACT_DIALS);
}

/// The claim declares only selector forms honored by routing.
#[test]
fn the_claim_declares_only_the_selector_forms_something_honours() {
    use busbar_contract::SelectorForm;
    assert_eq!(
        crate::claims::SELECTOR_FORMS,
        &[
            SelectorForm::ExactPath,
            SelectorForm::PrefixOneLevel,
            SelectorForm::PathPattern,
            SelectorForm::PathSuffix,
            SelectorForm::PathContains,
            SelectorForm::HeaderPresent,
            SelectorForm::HeaderPrefix,
        ]
    );
}

/// THE RETAINED-INPUT REPORT IS THE SDK'S ENCODING, byte for byte, for every count shape: the
/// envelope is encoded once and only its count is written per answer.
#[test]
fn the_retained_input_report_is_the_sdks_encoding() {
    use busbar_contract::abi::sdk::transport::receive;
    for n in [
        0,
        1,
        255,
        256,
        65_535,
        1 << 20,
        u64::from(u32::MAX),
        u64::MAX - 1,
        u64::MAX,
    ] {
        let report = super::retained_report(n);
        assert_eq!(report, receive::encode(n), "{n}");
        assert_eq!(receive::decode(&report), Ok(Some(n)));
        assert_eq!(report.capacity(), report.len(), "one exact allocation");
    }
}

/// A TOKEN'S HASH SPREADS a counter's tokens over both the bucket bits and the tag byte, so the
/// framing tables (keyed by the fleet's foldhash) stay one probe deep. The tables seed foldhash's
/// fast hasher at random per process, and how far 4096 sequential tokens spread depends on that
/// seed, so the hasher is measured at foldhash's fixed seed: the same algorithm, every run alike.
#[test]
fn token_hashes_spread_sequential_tokens() {
    use std::hash::BuildHasher;
    let table = super::Tokens::<()>::default();
    let _: &foldhash::fast::RandomState = table.hasher();
    let build = foldhash::fast::FixedState::default();
    let hashes: Vec<u64> = (1..=4096_u64).map(|t| build.hash_one(t)).collect();
    let low: std::collections::HashSet<u64> = hashes.iter().map(|h| h & 4095).collect();
    let top: std::collections::HashSet<u64> = hashes.iter().map(|h| h >> 57).collect();
    assert!(low.len() > 2500, "bucket bits: {}", low.len());
    assert_eq!(top.len(), 128, "every tag byte value is used");
}
