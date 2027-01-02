//! Mesh enrolment: `POST /api/enroll` takes a certificate request with an
//! operator's bearer token and answers `{certificate, ca, serial}` at once.
//!
//! * **Who may enrol.** The token is checked with the issuer's
//!   introspection endpoint. It must be active, from this issuer, issued to
//!   EQUUS_ENROLL_CLIENT_ID, carry the audience EQUUS_ENROLL_AUDIENCE, and
//!   belong to an account the policy gives the `enroll` role (an `email:`
//!   rule matches only an address the issuer marks verified).
//! * **What is issued.** `profile` names it: `node` (a board), `tool` (an
//!   operator tool) or `router` (the router's TLS certificate, for names in
//!   EQUUS_ROUTER_NAMES only). The common-name rules are the CA tool's own,
//!   so a name accepted here is never refused there.
//! * **Who signs.** Not this server: it runs the CA tool (EQUUS_MW_PKI_BIN,
//!   `mw-pki`), whose key is in a PKCS#11 token, with only the token's
//!   settings in its environment. The tool sets every field of the
//!   certificate and keeps only the request's public key.
//! * **Limits.** The endpoint is reachable without a session, so each
//!   client address gets a burst and then a steady rate before anything
//!   else is looked at.

use crate::app::{no_store, rate_address, AppState, ConnInfo, Refusal};
use crate::config::ConsoleConfig;
use crate::identity::Principal;
use crate::policy::Action;
use crate::store::{is_uuid, now_rfc3339, uuid, CertRequest};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use axum::Extension;
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const PROFILES: [&str; 3] = ["node", "tool", "router"];
pub const MAX_BODY: usize = 64 * 1024;
pub const MAX_CSR: usize = 8 * 1024;
pub const MAX_CERT: usize = 16 * 1024;
const MAX_ROUTER_SANS: usize = 8;
const PKI_TIMEOUT: Duration = Duration::from_secs(60);

/// The CA tool's token settings and PIN: passed through to it, and nothing
/// else of this server's environment is (besides PATH and HOME).
pub const PKI_ENV: [&str; 10] = [
    "PKCS11_MODULE",
    "PKCS11_TOKEN",
    "MW_PKI_PIN",
    "SOFTHSM2_CONF",
    "TPM2_PKCS11_STORE",
    "TPM2_PKCS11_TCTI",
    "TPM2_PKCS11_BACKEND",
    "TPM2_PKCS11_LOG_LEVEL",
    "TPM2TOOLS_TCTI",
    "TSS2_LOG",
];

/// `kd240-` and exactly 16 lowercase hex digits.
pub fn node_cn_ok(cn: &str) -> bool {
    cn.strip_prefix("kd240-").is_some_and(|id| id.len() == 16 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

/// `tool-<id>`: the id 1 to 63 of `[a-z0-9-]`, starting with `[a-z0-9]`,
/// with no trailing and no doubled dash.
pub fn tool_cn_ok(cn: &str) -> bool {
    let Some(id) = cn.strip_prefix("tool-") else { return false };
    let b = id.as_bytes();
    let alnum = |c: u8| c.is_ascii_digit() || c.is_ascii_lowercase();
    !b.is_empty() && b.len() <= 63 && b.iter().all(|&c| alnum(c) || c == b'-') && alnum(b[0]) && alnum(b[b.len() - 1]) && !id.contains("--")
}

/// A DNS name as a router certificate may carry it: 1 to 253 characters of
/// lowercase letters, digits, dots and hyphens, in labels of at most 63
/// that neither start nor end with a hyphen.
pub fn dns_name_ok(name: &str) -> bool {
    let label = |l: &str| {
        let b = l.as_bytes();
        let alnum = |c: u8| c.is_ascii_digit() || c.is_ascii_lowercase();
        !b.is_empty() && b.len() <= 63 && alnum(b[0]) && alnum(b[b.len() - 1]) && b.iter().all(|&c| alnum(c) || c == b'-')
    };
    !name.is_empty() && name.len() <= 253 && name.split('.').all(label)
}

/// One PEM certificate request and nothing else.
pub fn csr_ok(csr: &str) -> bool {
    let t = csr.trim();
    csr.len() <= MAX_CSR
        && t.starts_with("-----BEGIN CERTIFICATE REQUEST-----")
        && t.ends_with("-----END CERTIFICATE REQUEST-----")
        && t.len() > "-----BEGIN CERTIFICATE REQUEST----------END CERTIFICATE REQUEST-----".len()
}

/// A PEM certificate (the signer may append the chain).
pub fn certificate_ok(pem: &str) -> bool {
    let t = pem.trim();
    pem.len() <= MAX_CERT && t.starts_with("-----BEGIN CERTIFICATE-----") && t.contains("-----END CERTIFICATE-----")
}

/// Which certificate a CN asks for when the body names no profile.
/// `router` is never inferred: a server certificate is issued only when it
/// is asked for by name.
pub fn infer_profile(cn: &str) -> Option<&'static str> {
    if cn.starts_with("kd240-") {
        Some("node")
    } else if cn.starts_with("tool-") {
        Some("tool")
    } else {
        None
    }
}

#[derive(Debug, PartialEq)]
pub struct Plan {
    pub profile: &'static str,
    /// The SAN list of a server certificate (the CN first); None for a
    /// client certificate.
    pub sans: Option<Vec<String>>,
}

fn bad(msg: impl Into<String>) -> Refusal {
    Refusal(StatusCode::BAD_REQUEST, msg.into())
}

fn router_plan(cn: &str, dns: Option<&Value>, router_names: &[String]) -> Result<Plan, Refusal> {
    if router_names.is_empty() {
        return Err(Refusal::new(StatusCode::FORBIDDEN, "this server issues no router certificates (its router name list is empty)"));
    }
    if !dns_name_ok(cn) {
        return Err(bad("cn must be a DNS name for the router profile"));
    }
    let names: Vec<String> = match dns {
        None => vec![cn.to_string()],
        Some(Value::Array(a)) if (1..=MAX_ROUTER_SANS).contains(&a.len()) && a.iter().all(|n| n.as_str().is_some_and(dns_name_ok)) => {
            a.iter().map(|n| n.as_str().unwrap().to_string()).collect()
        }
        Some(_) => return Err(bad(format!("dns must be an array of 1 to {MAX_ROUTER_SANS} DNS names"))),
    };
    // The CA tool takes the certificate's CN from the first SAN.
    let mut sans = vec![cn.to_string()];
    for n in names {
        if !sans.contains(&n) {
            sans.push(n);
        }
    }
    if let Some(refused) = sans.iter().find(|n| !router_names.contains(n)) {
        return Err(Refusal::new(StatusCode::FORBIDDEN, format!("{refused} is not one of this server's router names")));
    }
    Ok(Plan { profile: "router", sans: Some(sans) })
}

/// What to issue for this body, or the refusal to answer with. Nothing
/// here has a side effect.
pub fn plan(body: &Value, router_names: &[String]) -> Result<Plan, Refusal> {
    let named = match body.get("profile") {
        None => None,
        Some(p) => Some(
            p.as_str()
                .and_then(|p| PROFILES.iter().find(|x| **x == p).copied())
                .ok_or_else(|| bad(format!("profile must be one of {}", PROFILES.join(", "))))?,
        ),
    };
    // A string and nothing else: an array or a number never reaches the
    // CA tool's arguments.
    let cn = body.get("cn").and_then(Value::as_str).ok_or_else(|| bad("cn must be a string"))?;
    let profile = named
        .or_else(|| infer_profile(cn))
        .ok_or_else(|| bad("cn must be kd240-<16 hex digits> or tool-<id>, or profile must say which"))?;
    if body.get("dns").is_some() && profile != "router" {
        return Err(bad("dns belongs to the router profile only"));
    }
    match profile {
        "router" => router_plan(cn, body.get("dns"), router_names),
        "node" if node_cn_ok(cn) => Ok(Plan { profile, sans: None }),
        "node" => Err(bad("cn must be kd240-<16 hex digits>")),
        _ if tool_cn_ok(cn) => Ok(Plan { profile, sans: None }),
        _ => Err(bad("cn must be tool-<id>: 1 to 63 of [a-z0-9-], no leading, trailing or doubled dash")),
    }
}

/// Members a request body may have: every endpoint reads a handful.
pub const MAX_MEMBERS: usize = 32;

/// A request body as decoded: its members, or none kept when there are too many.
enum BodyObject {
    Members(serde_json::Map<String, Value>),
    TooMany,
}

/// Decodes a body member by member: at most MAX_MEMBERS are kept, and the
/// members past them are skipped, never built.
impl<'de> Deserialize<'de> for BodyObject {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Members;

        impl<'de> Visitor<'de> for Members {
            type Value = BodyObject;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<BodyObject, A::Error> {
                let mut members = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if members.len() == MAX_MEMBERS && !members.contains_key(&key) {
                        map.next_value::<IgnoredAny>()?;
                        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                        return Ok(BodyObject::TooMany);
                    }
                    members.insert(key, map.next_value()?);
                }
                Ok(BodyObject::Members(members))
            }
        }

        d.deserialize_map(Members)
    }
}

/// The body as a JSON object, or the refusal.
pub fn json_object(body: &[u8]) -> Result<Value, Refusal> {
    let mut de = serde_json::Deserializer::from_slice(body);
    match BodyObject::deserialize(&mut de).and_then(|b| de.end().map(|()| b)) {
        Ok(BodyObject::Members(m)) => Ok(Value::Object(m)),
        Ok(BodyObject::TooMany) => Err(bad(format!("the body has more than {MAX_MEMBERS} members"))),
        Err(e) if e.is_data() => Err(bad("the body must be a JSON object")),
        Err(_) => Err(bad("bad body")),
    }
}

/// Why an introspected token may not enrol at all, before the policy is
/// asked about its account; None when it may go on.
pub fn token_refusal(claims: &Value, issuer: &str, client_id: &str, audience: &str) -> Option<String> {
    if claims.get("active").and_then(Value::as_bool) != Some(true) {
        return Some("the token is not active".into());
    }
    if claims.get("iss").and_then(Value::as_str).map(|i| i.trim_end_matches('/')) != Some(issuer) {
        return Some("the token is from another issuer".into());
    }
    let from = claims.get("azp").and_then(Value::as_str).or_else(|| claims.get("client_id").and_then(Value::as_str));
    if from != Some(client_id) {
        return Some(format!("the token is not from client {client_id}"));
    }
    let meant = match claims.get("aud") {
        Some(Value::Array(a)) => a.iter().any(|x| x.as_str() == Some(audience)),
        Some(Value::String(s)) => s == audience,
        _ => false,
    };
    if !meant {
        return Some(format!("the token is not meant for {audience}"));
    }
    None
}

/// Per-address token buckets, the in-flight request ids, and the one
/// signing at a time (the token serialises anyway, and a queue keeps
/// errors per request).
#[derive(Default)]
pub struct Enroll {
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
    in_flight: Mutex<HashSet<String>>,
    signing: tokio::sync::Mutex<()>,
}

impl Enroll {
    /// True when `addr` has used up its budget. Full buckets are dropped,
    /// which bounds the map to the clients that are busy; past a hard cap
    /// new clients are refused, not admitted.
    pub fn rate_limited(&self, addr: IpAddr, burst: u32, per_min: u32, now: Instant) -> bool {
        let burst = f64::from(burst);
        let refill = |(tokens, at): (f64, Instant)| (tokens + now.duration_since(at).as_secs_f64() * f64::from(per_min) / 60.0).min(burst);
        let mut b = self.buckets.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if b.len() > 1000 {
            b.retain(|_, v| refill(*v) < burst);
        }
        if !b.contains_key(&addr) && b.len() > 10_000 {
            return true;
        }
        let tokens = refill(*b.get(&addr).unwrap_or(&(burst, now)));
        if tokens < 1.0 {
            b.insert(addr, (tokens, now));
            return true;
        }
        b.insert(addr, (tokens - 1.0, now));
        false
    }
}

pub fn configured(c: &ConsoleConfig) -> bool {
    c.pki_bin.is_some() && c.pki_key.is_some() && c.pki_ca.is_some()
}

/// The serial number of a PEM certificate, uppercase hex.
pub fn serial_of(pem: &str) -> Option<String> {
    let (_, p) = x509_parser::pem::parse_x509_pem(pem.as_bytes()).ok()?;
    let cert = p.parse_x509().ok()?;
    Some(cert.tbs_certificate.serial.to_str_radix(16).to_uppercase())
}

/// The CA tool's arguments: `client` as `cn` (clientAuth), or `server` with
/// the SANs (serverAuth, its CN taken from the first one).
pub fn pki_args(key: &str, ca: &Path, csr: &Path, out: &Path, cn: &str, sans: Option<&[String]>) -> Vec<std::ffi::OsString> {
    let mut a: Vec<std::ffi::OsString> = Vec::new();
    match sans {
        Some(sans) => {
            a.extend(["server".into(), "--key".into(), key.into(), ca.into(), csr.into(), out.into()]);
            a.extend(sans.iter().map(Into::into));
        }
        None => a.extend(["client".into(), "--key".into(), key.into(), ca.into(), csr.into(), cn.into(), out.into()]),
    }
    a
}

/// Runs the CA tool for one request and returns the leaf certificate
/// (PEM). The request and the certificate pass through a private
/// directory that is removed afterwards.
async fn sign_with_pki(app: &AppState, csr: &str, cn: &str, sans: Option<&[String]>) -> Result<String, String> {
    let c = &app.cfg.console;
    let (Some(bin), Some(key), Some(ca)) = (&c.pki_bin, &c.pki_key, &c.pki_ca) else {
        return Err("the CA tool is not configured".into());
    };
    let _one = app.enroll.signing.lock().await;
    let dir = std::env::temp_dir().join(format!("enroll-{}", uuid()));
    tokio::fs::DirBuilder::new().mode(0o700).create(&dir).await.map_err(|e| format!("{}: {e}", dir.display()))?;
    let result = async {
        let csr_path = dir.join("board.csr");
        let out_path = dir.join("board.crt");
        {
            use tokio::io::AsyncWriteExt;
            let mut f =
                tokio::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&csr_path).await.map_err(|e| e.to_string())?;
            f.write_all(csr.as_bytes()).await.map_err(|e| e.to_string())?;
            f.flush().await.map_err(|e| e.to_string())?;
        }
        let mut cmd = tokio::process::Command::new(bin);
        cmd.args(pki_args(key, ca, &csr_path, &out_path, cn, sans))
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()))
            .env("HOME", std::env::var_os("HOME").unwrap_or_else(|| std::env::temp_dir().into()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        for name in PKI_ENV {
            if let Some(v) = std::env::var_os(name) {
                cmd.env(name, v);
            }
        }
        let out = tokio::time::timeout(PKI_TIMEOUT, cmd.output())
            .await
            .map_err(|_| "the CA tool timed out".to_string())?
            .map_err(|e| format!("{}: {e}", bin.display()))?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            return Err(err.trim().chars().take(300).collect());
        }
        let pem = tokio::fs::read_to_string(&out_path).await.map_err(|e| format!("the CA tool wrote no certificate: {e}"))?;
        if !certificate_ok(&pem) {
            return Err("the CA tool wrote something that is not a certificate".into());
        }
        Ok(pem)
    }
    .await;
    let _ = tokio::fs::remove_dir_all(&dir).await;
    result
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let t = headers.get(header::AUTHORIZATION)?.to_str().ok()?.strip_prefix("Bearer ")?;
    let ok = !t.is_empty() && t.len() <= 8192 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"._~+/=-".contains(&b));
    ok.then_some(t)
}

pub async fn enroll(
    State(app): State<AppState>,
    Extension(conn): Extension<ConnInfo>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, Refusal> {
    let c = &app.cfg.console;
    let Some(oidc) = app.oidc.as_ref().filter(|_| configured(c)) else {
        return Err(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, "enrolment is not configured on this server"));
    };
    let addr = rate_address(&app, &conn, &headers);
    if app.enroll.rate_limited(addr, c.enroll_burst, c.enroll_per_min, Instant::now()) {
        return Err(Refusal::new(StatusCode::TOO_MANY_REQUESTS, "too many enrolment attempts; wait a minute"));
    }
    let token = bearer(&headers).ok_or_else(|| Refusal::new(StatusCode::UNAUTHORIZED, "a bearer token is required (mwctl auth token)"))?;
    let claims = oidc.introspect(token).await.map_err(|e| {
        tracing::error!("{e}");
        Refusal::new(StatusCode::BAD_GATEWAY, "could not check the token with the sign-in provider")
    })?;
    let audience = c.enroll_audience.as_deref().unwrap_or(oidc.client_id());
    let said = |k: &str| claims.get(k).and_then(Value::as_str).unwrap_or("unknown").to_string();
    if let Some(why) = token_refusal(&claims, oidc.issuer(), &c.enroll_client_id, audience) {
        // Anyone can send an inactive or made-up token: those go to the
        // server log only, so they cannot grow the journal. A real token
        // that is refused is worth a journal line.
        if claims.get("active").and_then(Value::as_bool) == Some(true) {
            app.journal.record(&said("email"), "enroll_denied", json!({"reason": why}));
        } else {
            tracing::warn!("enroll refused from {addr}: {why}");
        }
        return Err(Refusal(StatusCode::FORBIDDEN, why));
    }
    let user = crate::oidc::user_from_claims(&claims, oidc.groups_claim(), "introspection")
        .map_err(|_| Refusal::new(StatusCode::FORBIDDEN, "this account may not enrol boards"))?;
    let principal = Principal::User(user.clone());
    let allowed = app.policy.allows(&principal, Action::Role, "enroll");
    app.audit.record(&principal, Action::Role, "enroll", allowed);
    if !allowed {
        let why = "this account may not enrol boards";
        app.journal.record(&said("email"), "enroll_denied", json!({"reason": why}));
        return Err(Refusal::new(StatusCode::FORBIDDEN, why));
    }
    let who = user.email.clone().map(|e| e.to_lowercase()).unwrap_or_else(|| format!("user:{}", user.sub));

    let body = json_object(&body)?;
    let plan = plan(&body, &c.router_names)?;
    let cn = body["cn"].as_str().expect("plan checked cn").to_string();
    let csr = body.get("csr").and_then(Value::as_str).filter(|c| csr_ok(c)).ok_or_else(|| bad("csr must be a PEM certificate request"))?;
    let request_id = match body.get("request_id") {
        None => None,
        Some(Value::String(s)) if is_uuid(s) => Some(s.clone()),
        Some(_) => return Err(bad("request_id must be a lowercase UUID")),
    };
    let csr = format!("{}\n", csr.trim());
    let csr_hash: String = Sha256::digest(csr.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    // Everything that can fail without side effects happens before the CA signs.
    let ca_path = c.pki_ca.as_ref().expect("configured");
    let ca = tokio::fs::read_to_string(ca_path).await.map_err(|e| {
        tracing::error!("{}: {e}", ca_path.display());
        Refusal::new(StatusCode::INTERNAL_SERVER_ERROR, "internal error")
    })?;

    if let Some(id) = &request_id {
        // A repeat of an enrolment that already issued (the client lost the
        // answer and retried) gets the stored certificate, not a second one.
        let prior = app.requests.load()?.into_iter().find(|r| r.via.as_deref() == Some("mwctl") && r.request_id.as_deref() == Some(id));
        if let Some(p) = prior {
            let prior_profile = p.profile.as_deref().or_else(|| infer_profile(&p.identity));
            if p.requested_by != who
                || p.identity != cn
                || p.csr_sha256.as_deref() != Some(&csr_hash)
                || prior_profile != Some(plan.profile)
            {
                return Err(Refusal::new(StatusCode::CONFLICT, "request_id was already used for a different enrolment"));
            }
            app.journal.record(
                &who,
                "enroll_repeated",
                json!({"rid": p.rid, "identity": p.identity, "profile": prior_profile, "serial": p.serial}),
            );
            return Ok(no_store(json!({"certificate": p.certificate, "ca": ca, "serial": p.serial})));
        }
        if !app.enroll.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner).insert(id.clone()) {
            return Err(Refusal::new(StatusCode::CONFLICT, "this request_id is being signed right now; retry in a moment"));
        }
    }
    let signed = sign_with_pki(&app, &csr, &cn, plan.sans.as_deref()).await;
    if let Some(id) = &request_id {
        app.enroll.in_flight.lock().unwrap_or_else(std::sync::PoisonError::into_inner).remove(id);
    }
    let certificate = match signed {
        Ok(c) => c,
        Err(e) => {
            tracing::error!("the CA tool failed: {e}");
            app.journal.record(&who, "enroll_failed", json!({"identity": cn, "profile": plan.profile}));
            return Err(Refusal::new(StatusCode::UNPROCESSABLE_ENTITY, "the CA did not issue a certificate for this request"));
        }
    };
    let serial = serial_of(&certificate);
    let now = now_rfc3339();
    let rec = CertRequest {
        rid: uuid(),
        request_id,
        identity: cn,
        profile: Some(plan.profile.into()),
        csr: None,
        requested_by: who.clone(),
        requested_at: now.clone(),
        status: "issued".into(),
        claimed_at: None,
        serial: serial.clone(),
        certificate: Some(certificate.clone()),
        csr_sha256: Some(csr_hash),
        error: None,
        note: None,
        completed_at: Some(now),
        via: Some("mwctl".into()),
    };
    // The certificate exists now: record that first, then the request
    // list, and hand the certificate back even if the list cannot be saved.
    app.journal.record(
        &who,
        "cert_enrolled",
        json!({"rid": rec.rid, "identity": rec.identity, "profile": plan.profile, "serial": serial, "via": "mwctl"}),
    );
    let rid = rec.rid.clone();
    if let Err(e) = app.requests.update(|l| {
        l.push(rec);
        Ok::<_, crate::store::StoreError>(((), true))
    }) {
        tracing::error!("enrolment {rid} issued but not saved to the request list: {e}");
    }
    Ok(no_store(json!({"certificate": certificate, "ca": ca, "serial": serial})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names() -> Vec<String> {
        vec!["mesh.example.com".into(), "router.example.com".into(), "tool-router".into()]
    }

    fn refused(body: Value, router: &[String]) -> (u16, String) {
        let r = plan(&body, router).unwrap_err();
        (r.0.as_u16(), r.1)
    }

    #[test]
    fn the_node_profile_takes_exactly_a_board_name() {
        assert!(node_cn_ok("kd240-0123456789abcdef"));
        for bad in [
            "kd240-0123456789abcde",
            "kd240-0123456789abcdef0",
            "kd240-0123456789ABCDEF",
            "kd240-0123456789abcdeg",
            "kd241-0123456789abcdef",
            "",
        ] {
            assert!(!node_cn_ok(bad), "{bad}");
        }
        assert_eq!(plan(&json!({"cn": "kd240-0123456789abcdef"}), &[]).unwrap(), Plan { profile: "node", sans: None });
        assert_eq!(plan(&json!({"cn": "kd240-0123456789abcdef", "profile": "node"}), &[]).unwrap().profile, "node");
        assert_eq!(refused(json!({"cn": "kd240-xyz"}), &[]), (400, "cn must be kd240-<16 hex digits>".into()));
        assert_eq!(refused(json!({"cn": "tool-a", "profile": "node"}), &[]).0, 400);
    }

    #[test]
    fn the_tool_profile_refuses_every_form_the_ca_tool_would() {
        for ok in ["tool-laptop", "tool-a-b", "tool-a", "tool-0", &format!("tool-{}", "a".repeat(63))] {
            assert!(tool_cn_ok(ok), "{ok}");
            assert_eq!(plan(&json!({"cn": ok}), &[]).unwrap().profile, "tool");
        }
        for bad in
            ["tool-", "tool-a-", "tool--a", "tool-a--b", "tool-A", "tool-a_b", "tool-a.b", "tool", &format!("tool-{}", "a".repeat(64))]
        {
            assert!(!tool_cn_ok(bad), "{bad}");
        }
        assert_eq!(refused(json!({"cn": "tool-a--b", "profile": "tool"}), &[]).0, 400);
        assert_eq!(refused(json!({"cn": "kd240-0123456789abcdef", "profile": "tool"}), &[]).0, 400);
    }

    #[test]
    fn an_unknown_profile_is_refused_and_the_router_profile_is_never_inferred() {
        assert_eq!(
            refused(json!({"cn": "tool-a", "profile": "admin"}), &names()),
            (400, "profile must be one of node, tool, router".into())
        );
        assert_eq!(refused(json!({"cn": "tool-a", "profile": 7}), &names()).0, 400);
        // A router name asked for without the profile is not a client CN.
        assert_eq!(refused(json!({"cn": "mesh.example.com"}), &names()).0, 400);
        // `tool-router` is both a router name and a tool CN: unnamed, it is a tool.
        assert_eq!(plan(&json!({"cn": "tool-router"}), &names()).unwrap(), Plan { profile: "tool", sans: None });
        assert_eq!(refused(json!({"cn": ["tool-laptop"]}), &names()), (400, "cn must be a string".into()));
        assert_eq!(
            refused(json!({"cn": "tool-a", "dns": ["a.example.com"]}), &names()),
            (400, "dns belongs to the router profile only".into())
        );
    }

    #[test]
    fn the_router_profile_issues_only_for_allowlisted_names_cn_first() {
        let p = plan(&json!({"cn": "mesh.example.com", "profile": "router"}), &names()).unwrap();
        assert_eq!(p, Plan { profile: "router", sans: Some(vec!["mesh.example.com".into()]) });
        let p = plan(&json!({"cn": "mesh.example.com", "profile": "router", "dns": ["router.example.com", "mesh.example.com"]}), &names())
            .unwrap();
        assert_eq!(p.sans.unwrap(), ["mesh.example.com", "router.example.com"]);

        assert_eq!(
            refused(json!({"cn": "other.example.com", "profile": "router"}), &names()),
            (403, "other.example.com is not one of this server's router names".into())
        );
        assert_eq!(refused(json!({"cn": "mesh.example.com", "profile": "router", "dns": ["evil.example.com"]}), &names()).0, 403);
        // Refused outright while the list is empty.
        assert_eq!(refused(json!({"cn": "mesh.example.com", "profile": "router"}), &[]).0, 403);
    }

    #[test]
    fn the_router_profile_checks_every_name_as_a_dns_name_before_the_allowlist() {
        for bad_cn in ["Mesh.example.com", "mesh..example.com", "-mesh.example.com", "mesh.example.com-", "mesh example.com", ""] {
            assert_eq!(refused(json!({"cn": bad_cn, "profile": "router"}), &names()).0, 400, "{bad_cn}");
        }
        let nine: Vec<String> = (0..9).map(|i| format!("n{i}.example.com")).collect();
        for bad_dns in [json!("mesh.example.com"), json!([]), json!(nine), json!(["Mesh.example.com"]), json!([7]), json!(["a b"])] {
            let (status, msg) = refused(json!({"cn": "mesh.example.com", "profile": "router", "dns": bad_dns}), &names());
            assert_eq!((status, msg.as_str()), (400, "dns must be an array of 1 to 8 DNS names"));
        }
        assert!(dns_name_ok(&format!("{}.example.com", "a".repeat(63))));
        assert!(!dns_name_ok(&format!("{}.example.com", "a".repeat(64))));
        assert!(!dns_name_ok(&"a.".repeat(127)));
    }

    #[test]
    fn the_ca_tool_gets_client_or_server_arguments() {
        let (ca, csr, out) = (Path::new("/ca.pem"), Path::new("/t/board.csr"), Path::new("/t/board.crt"));
        let s = |v: Vec<std::ffi::OsString>| v.into_iter().map(|x| x.into_string().unwrap()).collect::<Vec<_>>();
        assert_eq!(
            s(pki_args("zenoh-ca", ca, csr, out, "tool-a", None)),
            ["client", "--key", "zenoh-ca", "/ca.pem", "/t/board.csr", "tool-a", "/t/board.crt"]
        );
        let sans = vec!["mesh.example.com".to_string(), "router.example.com".to_string()];
        assert_eq!(
            s(pki_args("zenoh-ca", ca, csr, out, "mesh.example.com", Some(&sans))),
            ["server", "--key", "zenoh-ca", "/ca.pem", "/t/board.csr", "/t/board.crt", "mesh.example.com", "router.example.com"]
        );
    }

    #[test]
    fn a_token_must_be_active_from_this_issuer_this_client_and_for_this_audience() {
        let ok = json!({"active": true, "iss": "https://auth.example.com/realms/r", "azp": "mwctl", "aud": ["admin", "account"]});
        let check = |c: &Value| token_refusal(c, "https://auth.example.com/realms/r", "mwctl", "admin");
        assert_eq!(check(&ok), None);
        let with = |k: &str, v: Value| {
            let mut c = ok.clone();
            c[k] = v;
            c
        };
        assert_eq!(check(&with("active", json!(false))).unwrap(), "the token is not active");
        assert_eq!(check(&with("active", json!("true"))).unwrap(), "the token is not active");
        assert_eq!(check(&json!({})).unwrap(), "the token is not active");
        assert_eq!(check(&with("iss", json!("https://evil.example.com/realms/r"))).unwrap(), "the token is from another issuer");
        assert_eq!(check(&with("azp", json!("admin"))).unwrap(), "the token is not from client mwctl");
        assert_eq!(check(&with("aud", json!("account"))).unwrap(), "the token is not meant for admin");
        assert_eq!(check(&with("aud", json!(["account"]))).unwrap(), "the token is not meant for admin");
        // `client_id` stands in when the issuer sends no `azp`.
        let mut no_azp = ok.clone();
        no_azp.as_object_mut().unwrap().remove("azp");
        assert!(check(&no_azp).is_some());
        no_azp["client_id"] = json!("mwctl");
        assert_eq!(check(&no_azp), None);
        assert_eq!(check(&with("aud", json!("admin"))), None, "a single audience string");
    }

    #[test]
    fn each_address_gets_a_burst_then_a_steady_rate() {
        let e = Enroll::default();
        let a: IpAddr = "203.0.113.5".parse().unwrap();
        let b: IpAddr = "203.0.113.6".parse().unwrap();
        let t0 = Instant::now();
        for i in 0..3 {
            assert!(!e.rate_limited(a, 3, 6, t0), "attempt {i} is in the burst");
        }
        assert!(e.rate_limited(a, 3, 6, t0), "the burst is spent");
        assert!(!e.rate_limited(b, 3, 6, t0), "another address has its own bucket");
        assert!(e.rate_limited(a, 3, 6, t0 + Duration::from_secs(5)), "half a token is not one");
        assert!(!e.rate_limited(a, 3, 6, t0 + Duration::from_secs(11)), "6 a minute: one every 10 s");
        assert!(e.rate_limited(a, 3, 6, t0 + Duration::from_secs(12)));
        // A long rest refills to the burst and no further.
        let later = t0 + Duration::from_secs(3600);
        for _ in 0..3 {
            assert!(!e.rate_limited(a, 3, 6, later));
        }
        assert!(e.rate_limited(a, 3, 6, later));
    }

    #[test]
    fn bodies_and_pem_blocks_are_checked_for_shape() {
        assert!(json_object(b"{\"cn\": \"x\"}").is_ok());
        for (body, msg) in [
            (&b"[]"[..], "the body must be a JSON object"),
            (b"null", "the body must be a JSON object"),
            (b"7", "the body must be a JSON object"),
            (b"{", "bad body"),
            (b"", "bad body"),
        ] {
            let r = json_object(body).unwrap_err();
            assert_eq!((r.0.as_u16(), r.1.as_str()), (400, msg));
        }
        let members = |n: usize| format!("{{{}}}", (0..n).map(|i| format!("\"k{i}\": {i}")).collect::<Vec<_>>().join(","));
        assert_eq!(json_object(members(MAX_MEMBERS).as_bytes()).unwrap().as_object().unwrap().len(), MAX_MEMBERS);
        let r = json_object(members(MAX_MEMBERS + 1).as_bytes()).unwrap_err();
        assert_eq!((r.0.as_u16(), r.1), (400, format!("the body has more than {MAX_MEMBERS} members")));
        // A repeated member replaces the earlier one (as before), so it never counts twice.
        let again = format!("{}, \"k0\": \"last\"}}", &members(MAX_MEMBERS)[..members(MAX_MEMBERS).len() - 1]);
        assert_eq!(json_object(again.as_bytes()).unwrap()["k0"], "last");
        // The skipped members are still parsed: a broken one is a bad body, not a long one.
        let broken = format!("{}, \"x\": }}", &members(MAX_MEMBERS + 1)[..members(MAX_MEMBERS + 1).len() - 1]);
        assert_eq!(json_object(broken.as_bytes()).unwrap_err().1, "bad body");
        assert_eq!(json_object(b"{} {}").unwrap_err().1, "bad body", "one object per body");
        let csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n";
        assert!(csr_ok(csr));
        assert!(!csr_ok("-----BEGIN CERTIFICATE REQUEST----------END CERTIFICATE REQUEST-----"));
        assert!(!csr_ok(&format!("{csr}trailing")));
        assert!(!csr_ok(&format!("-----BEGIN CERTIFICATE REQUEST-----\n{}\n-----END CERTIFICATE REQUEST-----", "A".repeat(MAX_CSR))));
        assert!(!csr_ok("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"));
        assert!(certificate_ok("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"));
        assert!(!certificate_ok("MIIB"));
    }

    #[test]
    fn the_bearer_header_is_one_token_of_token_characters() {
        let h = |v: &str| {
            let mut m = HeaderMap::new();
            m.insert(header::AUTHORIZATION, v.parse().unwrap());
            m
        };
        assert_eq!(bearer(&h("Bearer abc.def-_~+/=")), Some("abc.def-_~+/="));
        assert_eq!(bearer(&h("Bearer ")), None);
        assert_eq!(bearer(&h("Bearer a b")), None);
        assert_eq!(bearer(&h("Basic abc")), None);
        assert_eq!(bearer(&h(&format!("Bearer {}", "a".repeat(8193)))), None);
        assert_eq!(bearer(&HeaderMap::new()), None);
    }
}
