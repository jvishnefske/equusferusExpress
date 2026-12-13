//! The access policy (`equus_express::policy`): the operator's TOML file
//! and every decision taken on it.
//!
//! Input: `<device id>\n<user sub>\n<resource>\n...\0<policy TOML>`.
//!
//! Oracles:
//! - `glob` agrees with a plain dynamic-programming matcher;
//! - `Policy::parse` and `allows` never panic;
//! - deny wins: copying every `[[grant]]` into `[[deny]]` yields a policy
//!   that allows nothing to anyone, for every action and resource, since a
//!   deny touches every request a grant would cover.
#![no_main]
#![forbid(unsafe_code)]

use equus_express::identity::{Device, Principal, Service, User};
use equus_express::policy::{glob, Action, Policy};
use libfuzzer_sys::fuzz_target;

const ACTIONS: [Action; 9] = [
    Action::Role,
    Action::ZenohPut,
    Action::ZenohSub,
    Action::ZenohGet,
    Action::RosPublish,
    Action::RosSubscribe,
    Action::RosCall,
    Action::RosServe,
    Action::KeySign,
];

const RESOURCES: [&str; 12] =
    ["admin", "device", "slot-1", "**", "*", "a/b", "devices/sensor-1/temp", "devices/*/temp", "devices/**", "@/x", "a//b", ""];

/// Reference glob: `*` matches any run of bytes, everything else itself.
fn glob_ref(p: &[u8], s: &[u8]) -> bool {
    let mut m = vec![vec![false; s.len() + 1]; p.len() + 1];
    m[0][0] = true;
    for i in 1..=p.len() {
        m[i][0] = m[i - 1][0] && p[i - 1] == b'*';
        for j in 1..=s.len() {
            m[i][j] = if p[i - 1] == b'*' { m[i - 1][j] || m[i][j - 1] } else { m[i - 1][j - 1] && p[i - 1] == s[j - 1] };
        }
    }
    m[p.len()][s.len()]
}

fn device(id: &str) -> Principal {
    Principal::Device(Device { id: id.into(), subject: format!("CN={id}"), fingerprint: "00".into(), sans: vec![], spki_der: vec![] })
}

fn user(sub: &str) -> Principal {
    Principal::User(User {
        sub: sub.into(),
        email: Some(format!("{sub}@example.com")),
        name: None,
        groups: vec![sub.into(), "admins".into()],
        via: "bearer",
    })
}

/// The same policy with every grant also written as a deny.
fn denying_copy(text: &str) -> Option<String> {
    let mut t: toml::Table = text.parse().ok()?;
    let grants = t.get("grant")?.as_array()?.clone();
    let mut denies = match t.get("deny") {
        Some(d) => d.as_array()?.clone(),
        None => Vec::new(),
    };
    denies.extend(grants);
    t.insert("deny".into(), toml::Value::Array(denies));
    toml::to_string(&t).ok()
}

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else { return };
    let (head, text) = s.split_once('\0').unwrap_or(("", s));
    let mut lines = head.split('\n');
    let dev = lines.next().unwrap_or("sensor-1");
    let sub = lines.next().unwrap_or("alice");
    let extra: Vec<&str> = lines.take(8).collect();

    for r in &extra {
        if r.len() <= 64 && dev.len() <= 64 {
            assert_eq!(glob(dev, r), glob_ref(dev.as_bytes(), r.as_bytes()), "glob({dev:?}, {r:?})");
        }
    }

    let Ok(policy) = Policy::parse(text) else { return };
    let principals = [
        device(dev),
        device("sensor-1"),
        device("a/b"),
        device("*"),
        user(sub),
        Principal::Service(Service { name: "signer" }),
        Principal::Anonymous,
    ];
    let resources: Vec<&str> = RESOURCES.iter().copied().chain(extra.iter().copied()).collect();
    for p in &principals {
        for a in ACTIONS {
            for r in &resources {
                let _ = policy.allows(p, a, r);
            }
        }
    }

    let Some(copy) = denying_copy(text) else { return };
    let Ok(strict) = Policy::parse(&copy) else { return };
    for p in &principals {
        for a in ACTIONS {
            for r in &resources {
                assert!(!strict.allows(p, a, r), "{} may {a:?} {r:?} although every grant is also a deny", p.label());
            }
        }
    }
});
