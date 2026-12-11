//! Mandatory access control. Every request through this server (an API
//! call, a Zenoh put or subscription, a ROS publish or service call, a
//! signature) is a decision here, and every decision is kept in the audit
//! trail. No grant, no access; a matching deny wins over any grant.
//!
//! ```toml
//! [[grant]]
//! who = ["group:equus-admins"]
//! roles = ["admin", "keys-admin"]
//! zenoh_sub = ["**"]
//! key_sign = ["slot-*"]
//!
//! [[grant]]
//! who = ["device:*"]
//! roles = ["device"]
//! zenoh_put = ["devices/${device}/**"]
//! zenoh_sub = ["devices/${device}/cmd/**"]
//!
//! [[deny]]
//! who = ["*"]
//! zenoh_put = ["@/**"]
//! ```
//!
//! `who`: `*` (any device or person), `anonymous`, `device:<glob>` (the
//! certificate's common name), `user:<sub>`, `email:<glob>`, `group:<name>`,
//! `service:<name>` (a holder of one of this server's own bearer tokens:
//! `signer`, `metrics`, `rollout`). `*` does not cover services: a machine
//! token gets only what a rule names it for.
//!
//! Resources are Zenoh key expressions, matched by inclusion: a request is
//! covered when the rule's expression includes all of the requested one, so
//! subscribing to `a/**` needs a rule that includes `a/**`, not just `a/b`.
//! ROS topic and service names use the same form without the leading `/`.
//! `${device}` and `${user}` stand for the caller's device id or subject; a
//! rule using one does not apply to a caller whose name is not a single
//! plain key-expression chunk, so a name cannot widen the rule.

use crate::identity::Principal;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use zenoh::key_expr::keyexpr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    /// A named role (`admin`, `keys`, `keys-admin`, `device`).
    Role,
    ZenohPut,
    ZenohSub,
    ZenohGet,
    RosPublish,
    RosSubscribe,
    RosCall,
    RosServe,
    /// Signing with a token key (the resource is its id, `slot-N`).
    KeySign,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleFile {
    who: Vec<String>,
    #[serde(default)]
    roles: Vec<String>,
    #[serde(default)]
    zenoh_put: Vec<String>,
    #[serde(default)]
    zenoh_sub: Vec<String>,
    #[serde(default)]
    zenoh_get: Vec<String>,
    #[serde(default)]
    ros_publish: Vec<String>,
    #[serde(default)]
    ros_subscribe: Vec<String>,
    #[serde(default)]
    ros_call: Vec<String>,
    #[serde(default)]
    ros_serve: Vec<String>,
    #[serde(default)]
    key_sign: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    grant: Vec<RuleFile>,
    #[serde(default)]
    deny: Vec<RuleFile>,
}

#[derive(Debug)]
enum Who {
    Anyone,
    Anonymous,
    Device(String),
    User(String),
    Email(String),
    Group(String),
    Service(String),
}

#[derive(Debug)]
struct Rule {
    who: Vec<Who>,
    roles: Vec<String>,
    zenoh_put: Vec<String>,
    zenoh_sub: Vec<String>,
    zenoh_get: Vec<String>,
    ros_publish: Vec<String>,
    ros_subscribe: Vec<String>,
    ros_call: Vec<String>,
    ros_serve: Vec<String>,
    key_sign: Vec<String>,
}

#[derive(Debug)]
pub struct Policy {
    grants: Vec<Rule>,
    denies: Vec<Rule>,
}

/// Plain `*` glob (any run of characters).
pub fn glob(pattern: &str, s: &str) -> bool {
    let (p, s) = (pattern.as_bytes(), s.as_bytes());
    let (mut pi, mut si, mut star, mut mark) = (0, 0, None, 0);
    while si < s.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some(pi);
            pi += 1;
            mark = si;
        } else if pi < p.len() && p[pi] == s[si] {
            pi += 1;
            si += 1;
        } else if let Some(st) = star {
            pi = st + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

fn parse_who(s: &str) -> Result<Who, String> {
    Ok(match s.split_once(':') {
        None if s == "*" => Who::Anyone,
        None if s == "anonymous" => Who::Anonymous,
        Some(("device", g)) => Who::Device(g.into()),
        Some(("user", u)) => Who::User(u.into()),
        Some(("email", g)) => Who::Email(g.into()),
        Some(("group", g)) => Who::Group(g.into()),
        Some(("service", g)) => Who::Service(g.into()),
        _ => return Err(format!("who = {s:?}: want *, anonymous, device:, user:, email:, group: or service:")),
    })
}

/// A name usable inside a key expression as exactly one chunk.
fn plain_chunk(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b'+' | b':'))
        && !s.starts_with('@')
}

/// Checks a policy pattern is a valid key expression once placeholders
/// are filled in with a sample chunk.
fn check_pattern(p: &str, field: &str) -> Result<String, String> {
    let p = p.trim_start_matches('/').to_string();
    let sample = p.replace("${device}", "x").replace("${user}", "x");
    keyexpr::new(sample.as_str()).map_err(|e| format!("{field} = {p:?}: not a key expression: {e}"))?;
    Ok(p)
}

impl Rule {
    fn from_file(r: RuleFile) -> Result<Rule, String> {
        if r.who.is_empty() {
            return Err("a rule without `who` matches nobody".into());
        }
        let ke = |v: Vec<String>, f: &str| v.iter().map(|p| check_pattern(p, f)).collect::<Result<Vec<_>, _>>();
        Ok(Rule {
            who: r.who.iter().map(|w| parse_who(w)).collect::<Result<_, _>>()?,
            roles: r.roles,
            zenoh_put: ke(r.zenoh_put, "zenoh_put")?,
            zenoh_sub: ke(r.zenoh_sub, "zenoh_sub")?,
            zenoh_get: ke(r.zenoh_get, "zenoh_get")?,
            ros_publish: ke(r.ros_publish, "ros_publish")?,
            ros_subscribe: ke(r.ros_subscribe, "ros_subscribe")?,
            ros_call: ke(r.ros_call, "ros_call")?,
            ros_serve: ke(r.ros_serve, "ros_serve")?,
            key_sign: r.key_sign,
        })
    }

    fn applies_to(&self, p: &Principal) -> bool {
        self.who.iter().any(|w| match (w, p) {
            (Who::Anonymous, Principal::Anonymous) => true,
            (Who::Anyone, Principal::Device(_) | Principal::User(_)) => true,
            (Who::Device(g), Principal::Device(d)) => glob(g, &d.id),
            (Who::User(s), Principal::User(u)) => *s == u.sub,
            (Who::Email(g), Principal::User(u)) => u.email.as_deref().is_some_and(|e| glob(g, e)),
            (Who::Group(g), Principal::User(u)) => u.groups.iter().any(|x| x == g),
            (Who::Service(g), Principal::Service(s)) => g == s.name,
            _ => false,
        })
    }

    fn patterns(&self, a: Action) -> &[String] {
        match a {
            Action::Role => &self.roles,
            Action::ZenohPut => &self.zenoh_put,
            Action::ZenohSub => &self.zenoh_sub,
            Action::ZenohGet => &self.zenoh_get,
            Action::RosPublish => &self.ros_publish,
            Action::RosSubscribe => &self.ros_subscribe,
            Action::RosCall => &self.ros_call,
            Action::RosServe => &self.ros_serve,
            Action::KeySign => &self.key_sign,
        }
    }

    /// A grant covers a request when it includes all of it.
    fn covers(&self, p: &Principal, a: Action, resource: &str) -> bool {
        self.patterns(a).iter().any(|pat| match a {
            Action::Role => pat == resource,
            Action::KeySign => glob(pat, resource),
            _ => key_match(pat, p, resource, Match::Includes),
        })
    }

    /// A deny touches a request when they share any key: subscribing to
    /// `**` past a deny on `secret/**` would deliver secret samples.
    fn touches(&self, p: &Principal, a: Action, resource: &str) -> bool {
        self.patterns(a).iter().any(|pat| match a {
            Action::Role => pat == resource,
            Action::KeySign => glob(pat, resource),
            _ => key_match(pat, p, resource, Match::Intersects),
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Match {
    /// A grant: the pattern includes all of the request. A placeholder that
    /// cannot be filled makes the grant not apply.
    Includes,
    /// A deny: the pattern and the request share a key. A placeholder that
    /// cannot be filled stands for any one segment (fail closed).
    Intersects,
}

/// Whether pattern `pat` (placeholders filled for `p`) matches `resource`.
fn key_match(pat: &str, p: &Principal, resource: &str, m: Match) -> bool {
    let unfillable = m == Match::Intersects;
    let mut filled = pat.to_string();
    for (ph, value) in [
        (
            "${device}",
            match p {
                Principal::Device(d) => Some(d.id.as_str()),
                _ => None,
            },
        ),
        (
            "${user}",
            match p {
                Principal::User(u) => Some(u.sub.as_str()),
                _ => None,
            },
        ),
    ] {
        if filled.contains(ph) {
            match value {
                Some(v) if plain_chunk(v) => filled = filled.replace(ph, v),
                // A deny reads it as any one segment, so it still covers
                // every key it could name; a grant does not apply.
                _ if unfillable => filled = filled.replace(ph, "*"),
                _ => return false,
            }
        }
    }
    match (keyexpr::new(filled.as_str()), keyexpr::new(resource)) {
        (Ok(rule), Ok(req)) if m == Match::Includes => rule.includes(req),
        (Ok(rule), Ok(req)) => rule.intersects(req),
        // A request that is not a key expression is refused by its caller;
        // here a deny applies to it and a grant does not.
        _ => unfillable,
    }
}

impl Policy {
    pub fn parse(text: &str) -> Result<Policy, String> {
        let f: PolicyFile = toml::from_str(text).map_err(|e| e.to_string())?;
        let rules = |v: Vec<RuleFile>, kind: &str| {
            v.into_iter()
                .enumerate()
                .map(|(i, r)| Rule::from_file(r).map_err(|e| format!("[[{kind}]] #{}: {e}", i + 1)))
                .collect::<Result<Vec<_>, _>>()
        };
        Ok(Policy { grants: rules(f.grant, "grant")?, denies: rules(f.deny, "deny")? })
    }

    /// The decision for `p` doing `a` on `resource` (a role name, a key
    /// expression, a ROS name without its leading `/`, or a key id).
    pub fn allows(&self, p: &Principal, a: Action, resource: &str) -> bool {
        let denied = self.denies.iter().any(|r| r.applies_to(p) && r.touches(p, a, resource));
        !denied && self.grants.iter().any(|r| r.applies_to(p) && r.covers(p, a, resource))
    }

    pub fn summary(&self) -> (usize, usize) {
        (self.grants.len(), self.denies.len())
    }
}

/// A ROS graph name as the policy's resource: `/turtle1/cmd_vel` becomes
/// `turtle1/cmd_vel`. None for a name that is not a plain ROS name.
pub fn ros_resource(name: &str) -> Option<String> {
    let n = name.strip_prefix('/').unwrap_or(name);
    let ok = !n.is_empty()
        && n.split('/').all(|seg| {
            !seg.is_empty()
                && seg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        });
    ok.then(|| n.to_string())
}

#[derive(Debug, Clone, Serialize)]
pub struct AuditEntry {
    pub at: u64,
    pub who: String,
    pub action: Action,
    pub resource: String,
    pub allowed: bool,
}

/// The decisions, newest last (a bounded ring), and their totals.
pub struct Audit {
    entries: Mutex<(VecDeque<AuditEntry>, u64, u64)>,
    cap: usize,
}

impl Audit {
    pub fn new(cap: usize) -> Self {
        Audit { entries: Mutex::new((VecDeque::with_capacity(cap), 0, 0)), cap }
    }

    pub fn record(&self, who: &Principal, action: Action, resource: &str, allowed: bool) {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        let label = who.label();
        if allowed {
            tracing::debug!(who = %label, ?action, resource, "allow");
        } else {
            tracing::info!(who = %label, ?action, resource, "deny");
        }
        let mut g = self.entries.lock().unwrap();
        if g.0.len() == self.cap {
            g.0.pop_front();
        }
        g.0.push_back(AuditEntry { at, who: label, action, resource: resource.into(), allowed });
        if allowed {
            g.1 += 1;
        } else {
            g.2 += 1;
        }
    }

    /// (newest-first entries, allowed total, denied total)
    pub fn snapshot(&self, limit: usize) -> (Vec<AuditEntry>, u64, u64) {
        let g = self.entries.lock().unwrap();
        (g.0.iter().rev().take(limit).cloned().collect(), g.1, g.2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::{Device, User};

    fn device(id: &str) -> Principal {
        Principal::Device(Device { id: id.into(), subject: format!("CN={id}"), fingerprint: "00".into(), sans: vec![], spki_der: vec![] })
    }

    fn user(sub: &str, email: &str, groups: &[&str]) -> Principal {
        Principal::User(User {
            sub: sub.into(),
            email: Some(email.into()),
            name: None,
            groups: groups.iter().map(|g| g.to_string()).collect(),
            via: "bearer",
        })
    }

    const POLICY: &str = r#"
        [[grant]]
        who = ["group:admins"]
        roles = ["admin", "keys-admin"]
        zenoh_sub = ["**"]
        zenoh_put = ["**"]
        ros_subscribe = ["**"]
        key_sign = ["slot-*"]

        [[grant]]
        who = ["device:sensor-*"]
        roles = ["device"]
        zenoh_put = ["devices/${device}/**"]
        zenoh_sub = ["devices/${device}/cmd/**"]

        [[grant]]
        who = ["device:bot_*"]
        ros_publish = ["/robots/${device}/odom"]

        [[grant]]
        who = ["email:*@example.org"]
        zenoh_sub = ["public/*"]

        [[deny]]
        who = ["*"]
        zenoh_put = ["@/**"]
    "#;

    #[test]
    fn grants_roles_and_key_expressions_by_inclusion() {
        let p = Policy::parse(POLICY).unwrap();
        let admin = user("u1", "a@example.org", &["admins"]);
        assert!(p.allows(&admin, Action::Role, "admin"));
        assert!(!p.allows(&admin, Action::Role, "device"));
        assert!(p.allows(&admin, Action::ZenohSub, "anything/**"));

        let reader = user("u2", "r@example.org", &[]);
        assert!(p.allows(&reader, Action::ZenohSub, "public/news"));
        assert!(p.allows(&reader, Action::ZenohSub, "public/*"));
        assert!(!p.allows(&reader, Action::ZenohSub, "public/**"), "a/** is wider than a/*");
        assert!(!p.allows(&reader, Action::ZenohSub, "public/a/b"));
        assert!(!p.allows(&reader, Action::Role, "admin"));
    }

    #[test]
    fn device_placeholders_scope_a_device_to_its_own_keys() {
        let p = Policy::parse(POLICY).unwrap();
        let d = device("sensor-7");
        assert!(p.allows(&d, Action::ZenohPut, "devices/sensor-7/temp"));
        assert!(!p.allows(&d, Action::ZenohPut, "devices/sensor-8/temp"));
        assert!(!p.allows(&d, Action::ZenohPut, "devices/*/temp"), "a wildcard reaches other devices");
        assert!(p.allows(&d, Action::ZenohSub, "devices/sensor-7/cmd/**"));
        assert!(!p.allows(&d, Action::ZenohSub, "devices/sensor-7/**"));
        // ROS names allow only [A-Za-z0-9_], so ROS rules suit ROS-style device names.
        assert_eq!(ros_resource("/robots/sensor-7/odom"), None);
        let bot = device("bot_7");
        assert!(p.allows(&bot, Action::RosPublish, &ros_resource("/robots/bot_7/odom").unwrap()));
        assert!(!p.allows(&bot, Action::RosPublish, &ros_resource("/robots/bot_8/odom").unwrap()));
        assert!(!p.allows(&device("camera-1"), Action::ZenohPut, "devices/camera-1/x"), "not sensor-*");
    }

    #[test]
    fn a_crafted_device_name_cannot_widen_a_rule() {
        let p = Policy::parse(POLICY).unwrap();
        for id in ["sensor-*", "sensor-a/**", "sensor-$*", "sensor-@x"] {
            let d = device(id);
            assert!(!p.allows(&d, Action::ZenohPut, "devices/sensor-other/x"), "{id}");
        }
    }

    #[test]
    fn deny_wins_and_anonymous_gets_nothing() {
        let p = Policy::parse(POLICY).unwrap();
        let admin = user("u1", "a@example.org", &["admins"]);
        assert!(!p.allows(&admin, Action::ZenohPut, "@/router/config"));
        assert!(!p.allows(&admin, Action::ZenohPut, "@/**"));
        assert!(!p.allows(&Principal::Anonymous, Action::ZenohSub, "public/news"));
    }

    #[test]
    fn a_deny_refuses_any_request_that_reaches_its_keys() {
        let p = Policy::parse(
            r#"
            [[grant]]
            who = ["*"]
            zenoh_sub = ["**"]
            zenoh_put = ["**"]
            [[deny]]
            who = ["*"]
            zenoh_sub = ["secret/**"]
            zenoh_put = ["secret/**"]
            [[deny]]
            who = ["device:*"]
            zenoh_sub = ["private/${user}/**"]
        "#,
        )
        .unwrap();
        let u = user("u1", "a@example.org", &[]);
        assert!(p.allows(&u, Action::ZenohSub, "public/**"));
        for wide in ["**", "*/x", "secret/**", "secret/a", "*/**", "s*/**"] {
            assert!(!p.allows(&u, Action::ZenohSub, wide), "{wide} reaches secret/**");
        }
        assert!(!p.allows(&u, Action::ZenohPut, "**"), "a wildcard delete is a put");
        // ${user} cannot be filled for a device: it stands for any segment.
        let d = device("sensor-1");
        assert!(!p.allows(&d, Action::ZenohSub, "private/x/y"));
        assert!(p.allows(&d, Action::ZenohSub, "public/x"));
    }

    #[test]
    fn a_service_gets_only_what_a_rule_names_it_for() {
        let p = Policy::parse(
            r#"
            [[grant]]
            who = ["*"]
            roles = ["admin", "signer"]
            [[grant]]
            who = ["service:signer"]
            roles = ["signer"]
        "#,
        )
        .unwrap();
        let signer = Principal::Service(crate::identity::Service { name: "signer" });
        let metrics = Principal::Service(crate::identity::Service { name: "metrics" });
        assert!(p.allows(&signer, Action::Role, "signer"));
        assert!(!p.allows(&signer, Action::Role, "admin"), "`*` is devices and people");
        assert!(!p.allows(&metrics, Action::Role, "signer"));
        assert!(!p.allows(&metrics, Action::Role, "metrics"), "no grant, no access");
        assert_eq!(signer.label(), "service:signer");
    }

    #[test]
    fn key_ids_match_by_glob() {
        let p = Policy::parse(POLICY).unwrap();
        let admin = user("u1", "a@example.org", &["admins"]);
        assert!(p.allows(&admin, Action::KeySign, "slot-3"));
        assert!(!p.allows(&device("sensor-1"), Action::KeySign, "slot-3"));
    }

    #[test]
    fn bad_policies_are_refused_with_the_rule() {
        let e = Policy::parse("[[grant]]\nwho=[\"group:a\"]\nzenoh_put=[\"a//b\"]").unwrap_err();
        assert!(e.contains("[[grant]] #1") && e.contains("zenoh_put"), "{e}");
        assert!(Policy::parse("[[grant]]\nwho=[\"nobody\"]").is_err());
        assert!(Policy::parse("[[grant]]\nwho=[]").is_err());
        assert!(Policy::parse("[[grant]]\nwho=[\"*\"]\nzenoh=[\"a\"]").is_err(), "unknown field");
    }

    #[test]
    fn ros_names_map_to_key_expressions() {
        assert_eq!(ros_resource("/turtle1/cmd_vel").as_deref(), Some("turtle1/cmd_vel"));
        assert_eq!(ros_resource("rosapi/topics").as_deref(), Some("rosapi/topics"));
        for bad in ["", "/", "//a", "/a//b", "/a/*", "/a/**", "/1abc", "/a b", "/a/~x", "/a/"] {
            assert_eq!(ros_resource(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn glob_matches_runs() {
        assert!(glob("*", ""));
        assert!(glob("sensor-*", "sensor-1"));
        assert!(glob("*@example.org", "a@example.org"));
        assert!(!glob("*@example.org", "a@example.org.evil"));
        assert!(glob("a*b*c", "aXbYc"));
        assert!(!glob("a*b*c", "aXbY"));
    }

    #[test]
    fn audit_keeps_the_newest_and_counts_all() {
        let a = Audit::new(2);
        for i in 0..3 {
            a.record(&Principal::Anonymous, Action::ZenohSub, &format!("k{i}"), i != 1);
        }
        let (e, allowed, denied) = a.snapshot(10);
        assert_eq!(e.iter().map(|x| x.resource.as_str()).collect::<Vec<_>>(), ["k2", "k1"]);
        assert_eq!((allowed, denied), (2, 1));
    }
}
