//! SenML packs from devices (`equus_express::senml`): the body of
//! `POST /api/senml`, as JSON and as CBOR, into `resolve`.
//!
//! Oracles: no panic; every resolved reading has a SenML name and unit
//! (RFC 8428 §4.5), a finite value, and a time inside the accepted range;
//! a pack yields at most one reading per record.
#![no_main]
#![forbid(unsafe_code)]

use equus_express::senml::{parse_cbor, parse_json, resolve, Error, Measured, Reading, MAX_RECORDS};
use libfuzzer_sys::fuzz_target;

fn name_ok(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty() && b.len() <= 256 && b[0].is_ascii_alphanumeric() && b.iter().all(|&c| c.is_ascii_alphanumeric() || b"-:./_".contains(&c))
}

fn check(n: usize, resolved: Result<Vec<Reading>, Error>) {
    assert!(n <= MAX_RECORDS);
    let Ok(readings) = resolved else { return };
    assert!(readings.len() <= n);
    for r in readings {
        assert!(name_ok(&r.name), "{:?}", r.name);
        if let Some(u) = &r.unit {
            assert!(!u.is_empty() && u.len() <= 32 && u.bytes().all(|c| c.is_ascii_alphanumeric() || b"%/._-".contains(&c)), "{u:?}");
        }
        match r.value {
            Measured::Number(v) | Measured::Sum(v) => assert!(v.is_finite(), "non-finite value accepted: {r:?}"),
            Measured::Other => {}
        }
        assert!(r.time_ns <= 100_000_000_000_000_000_000, "time out of range: {r:?}");
    }
}

fuzz_target!(|data: &[u8]| {
    if let Ok(records) = parse_json(data) {
        check(records.len(), resolve(records));
    }
    if let Ok(records) = parse_cbor(data) {
        check(records.len(), resolve(records));
    }
});
