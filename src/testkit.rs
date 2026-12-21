//! What the router tests share: an app over an in-memory chip and
//! database with its files in a scratch directory, requests as each kind of
//! caller sends them, a stand-in identity provider (introspection) and a
//! stand-in CA tool.

use crate::app::{App, AppState, ConnInfo, Stats};
use crate::config::{Config, ConsoleConfig, OidcConfig, Pkcs11Config};
use crate::identity::{Device, User};
use crate::oidc::Oidc;
use crate::store::testdir::TestDir;
use crate::{devices, enroll, keys, otlp, policy, store, tls};
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use tower::ServiceExt;

pub static DEVICES: std::sync::LazyLock<tls::testpki::Ca> = std::sync::LazyLock::new(|| tls::testpki::Ca::new("devices"));
pub static PROXIES: std::sync::LazyLock<tls::testpki::Ca> = std::sync::LazyLock::new(|| tls::testpki::Ca::new("proxies"));

pub const ORIGIN: &str = "https://equus.example.com";
pub const ISSUER: &str = "https://auth.example.com/realms/test";
pub const SIGNER_TOKEN: &str = "signer-token-5f1c2a";
pub const METRICS_TOKEN: &str = "metrics-token-9be07d";

/// An app and the directory its files live in (removed when dropped).
pub struct Kit {
    pub app: AppState,
    pub dir: TestDir,
}

impl std::ops::Deref for Kit {
    type Target = AppState;
    fn deref(&self) -> &AppState {
        &self.app
    }
}

pub fn oidc_config() -> OidcConfig {
    OidcConfig {
        issuer: ISSUER.into(),
        client_id: "admin".into(),
        client_secret: Some("client-secret-77aa".into()),
        audience: "admin".into(),
        scopes: "openid profile email".into(),
        groups_claim: "groups".into(),
        session_lifetime: std::time::Duration::from_secs(3600),
    }
}

impl Kit {
    /// `policy` is the policy text; `change` adjusts the settings; `oidc`
    /// is the sign-in side (None: off).
    pub fn build(policy: &str, change: impl FnOnce(&mut Config), oidc: Option<Oidc>, otlp: Option<otlp::Exporter>) -> Kit {
        let dir = TestDir::new("kit");
        let mut cfg = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            public_url: Some(url::Url::parse(ORIGIN).unwrap()),
            tls_cert: "/dev/null".into(),
            tls_key: "/dev/null".into(),
            client_ca: None,
            proxy_ca: None,
            proxy_names: vec![],
            oidc: None,
            policy: "/dev/null".into(),
            db: ":memory:".into(),
            zenoh_connect: vec![],
            rosbridge: None,
            pkcs11: Pkcs11Config { module: "/dev/null".into(), token: None, pin: String::new(), so_pin: None },
            otlp: None,
            console: ConsoleConfig {
                data_dir: dir.path().to_path_buf(),
                audit_max_bytes: 10 * 1024 * 1024,
                signer_token: Some(SIGNER_TOKEN.into()),
                metrics_token: Some(METRICS_TOKEN.into()),
                enroll_client_id: "mwctl".into(),
                enroll_burst: 10,
                enroll_per_min: 10,
                ..ConsoleConfig::default()
            },
        };
        change(&mut cfg);
        let app = Arc::new(App {
            policy: policy::Policy::parse(policy).unwrap(),
            audit: policy::Audit::new(100),
            oidc,
            keys: keys::KeyStore::new(Box::new(keys::fake::FakeChip::default()), "fake".into()),
            db: devices::Db::memory(),
            zenoh: OnceLock::new(),
            stats: Stats::default(),
            trust: tls::testpki::trust(&DEVICES, Some((&PROXIES, &["traefik"]))),
            otlp,
            requests: store::Requests::new(&cfg.console.data_dir),
            journal: store::Journal::file(&cfg.console.data_dir, cfg.console.audit_max_bytes),
            enroll: enroll::Enroll::default(),
            http: reqwest::Client::new(),
            fleet: crate::fleet::Fleet::open(&cfg.console.data_dir, crate::fleet::testing::targets()).unwrap(),
            cfg,
        });
        Kit { app, dir }
    }

    /// A signed-in browser session for `email` (verified) in `groups`; the
    /// cookie value.
    pub fn session(&self, email: &str, groups: &[&str]) -> String {
        self.app.oidc.as_ref().expect("the kit has sign-in").insert_session(user(email, groups))
    }

    pub fn audit_log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("audit.log")).unwrap_or_default()
    }

    pub fn journal_actions(&self) -> Vec<String> {
        self.audit_log().lines().map(|l| serde_json::from_str::<Value>(l).unwrap()["action"].as_str().unwrap().to_string()).collect()
    }
}

pub fn user(email: &str, groups: &[&str]) -> User {
    User {
        sub: format!("sub-{email}"),
        email: Some(email.into()),
        name: None,
        groups: groups.iter().map(ToString::to_string).collect(),
        via: "session",
    }
}

pub fn device(id: &str) -> Device {
    Device { id: id.into(), subject: format!("CN={id}"), fingerprint: "ab".repeat(32), sans: vec![], spki_der: vec![0x30, 0] }
}

/// One request, as a device, a browser, a tool or nobody sends it.
pub struct Call {
    method: &'static str,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    conn: ConnInfo,
}

pub struct Reply {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Reply {
    pub fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or(Value::Null)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
    pub fn error(&self) -> String {
        self.json()["error"].as_str().unwrap_or_default().to_string()
    }
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).and_then(|v| v.to_str().ok())
    }
}

impl Call {
    fn new(method: &'static str, path: &str) -> Call {
        Call {
            method,
            path: path.into(),
            headers: vec![],
            body: vec![],
            conn: ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: None, proxy: None },
        }
    }
    pub fn get(path: &str) -> Call {
        Call::new("GET", path)
    }
    pub fn post(path: &str) -> Call {
        Call::new("POST", path)
    }
    pub fn method(method: &'static str, path: &str) -> Call {
        Call::new(method, path)
    }
    pub fn header(mut self, k: &str, v: &str) -> Call {
        self.headers.push((k.into(), v.into()));
        self
    }
    pub fn json(mut self, v: Value) -> Call {
        self.body = v.to_string().into_bytes();
        self.header("content-type", "application/json")
    }
    pub fn raw(mut self, content_type: &str, body: &[u8]) -> Call {
        self.body = body.to_vec();
        self.header("content-type", content_type)
    }
    pub fn bearer(self, token: &str) -> Call {
        self.header("authorization", &format!("Bearer {token}"))
    }
    /// A browser with this session cookie, on this server's own page.
    pub fn session(self, cookie: &str) -> Call {
        self.header("cookie", &format!("{}={cookie}", crate::oidc::SESSION_COOKIE)).header("origin", ORIGIN)
    }
    /// The cookie alone, as a request from no page (or another site's) has it.
    pub fn cookie_only(self, cookie: &str) -> Call {
        self.header("cookie", &format!("{}={cookie}", crate::oidc::SESSION_COOKIE))
    }
    pub fn device(mut self, id: &str) -> Call {
        self.conn.device = Some(device(id));
        self
    }
    pub fn peer(mut self, addr: &str) -> Call {
        self.conn.peer = format!("{addr}:40000").parse().unwrap();
        self
    }
    pub fn via_mtls_proxy(mut self) -> Call {
        self.conn.proxy = Some("traefik".into());
        self
    }
    pub async fn send(self, app: &AppState) -> Reply {
        let mut req = Request::builder().method(self.method).uri(&self.path);
        for (k, v) in &self.headers {
            req = req.header(k, v);
        }
        let mut req = req.body(Body::from(self.body)).unwrap();
        req.extensions_mut().insert(self.conn);
        let r = crate::router(app.clone()).oneshot(req).await.unwrap();
        let (parts, body) = r.into_parts();
        Reply { status: parts.status, headers: parts.headers, body: body.collect().await.unwrap().to_bytes().to_vec() }
    }
}

/// A stand-in identity provider: its introspection endpoint answers from a
/// table of tokens, and remembers how it was asked.
#[derive(Clone, Default)]
pub struct FakeIdp {
    pub tokens: Arc<Mutex<HashMap<String, Value>>>,
    pub fail: Arc<Mutex<bool>>,
    pub calls: Arc<Mutex<Vec<(String, String)>>>,
    pub url: String,
}

impl FakeIdp {
    pub async fn start() -> FakeIdp {
        let mut idp = FakeIdp::default();
        let me = idp.clone();
        let router = axum::Router::new().route(
            "/introspect",
            axum::routing::post(move |headers: HeaderMap, body: String| {
                let me = me.clone();
                async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    me.calls.lock().unwrap().push((auth, body.clone()));
                    if *me.fail.lock().unwrap() {
                        return (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            axum::Json(json!({"error": "server_error", "error_description": "secret detail"})),
                        );
                    }
                    let token = url::form_urlencoded::parse(body.as_bytes())
                        .find(|(k, _)| k == "token")
                        .map(|(_, v)| v.into_owned())
                        .unwrap_or_default();
                    let claims = me.tokens.lock().unwrap().get(&token).cloned().unwrap_or_else(|| json!({"active": false}));
                    (StatusCode::OK, axum::Json(claims))
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        idp.url = format!("http://{}/introspect", l.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(l, router).await.unwrap() });
        idp
    }

    /// A token the provider calls active, with `change` applied to the
    /// claims an operator's token normally has.
    pub fn token(&self, name: &str, email: &str, change: impl FnOnce(&mut Value)) -> String {
        let mut claims = json!({
            "active": true, "iss": ISSUER, "azp": "mwctl", "aud": ["admin", "account"],
            "sub": format!("sub-{email}"), "email": email, "email_verified": true,
        });
        change(&mut claims);
        let token = format!("tok-{name}-8842aa");
        self.tokens.lock().unwrap().insert(token.clone(), claims);
        token
    }

    pub fn oidc(&self) -> Oidc {
        Oidc::for_tests(oidc_config(), Some(self.url.clone()))
    }
}

/// A stand-in CA tool: a script that records how it was run and writes a
/// certificate, or refuses a common name that contains `refused`.
pub struct FakePki {
    pub dir: TestDir,
    pub bin: PathBuf,
    pub ca: PathBuf,
    pub certificate: String,
}

impl FakePki {
    pub fn new() -> FakePki {
        use std::os::unix::fs::PermissionsExt;
        let dir = TestDir::new("pki");
        let ca = tls::testpki::Ca::new("mesh-ca");
        let leaf = ca.leaf("issued");
        let pem = |der: &[u8], label: &str| {
            use base64::Engine;
            let b64 = base64::engine::general_purpose::STANDARD.encode(der);
            let lines: Vec<&str> = b64.as_bytes().chunks(64).map(|c| std::str::from_utf8(c).unwrap()).collect();
            format!("-----BEGIN {label}-----\n{}\n-----END {label}-----\n", lines.join("\n"))
        };
        let certificate = pem(&leaf, "CERTIFICATE");
        std::fs::write(dir.path().join("cert.pem"), &certificate).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pem(&ca.der, "CERTIFICATE")).unwrap();
        let bin = dir.path().join("mw-pki");
        let script = format!(
            "#!/bin/sh\nd='{d}'\nprintf '%s\\n' \"$@\" > \"$d/argv\"\nexport -p > \"$d/env\"\nprintf x >> \"$d/runs\"\n\
             if [ \"$1\" = client ]; then cn=\"$6\"; out=\"$7\"; else out=\"$6\"; cn=\"$7\"; fi\n\
             case \"$cn\" in *refused*) echo \"mw-pki: will not sign $cn (pin 4411)\" >&2; exit 1;; esac\n\
             while IFS= read -r line; do printf '%s\\n' \"$line\"; done < \"$d/cert.pem\" > \"$out\"\n",
            d = dir.path().display()
        );
        std::fs::write(&bin, script).unwrap();
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o700)).unwrap();
        FakePki { bin, ca: ca_path, certificate, dir }
    }

    pub fn configure(&self, cfg: &mut Config) {
        cfg.console.pki_bin = Some(self.bin.clone());
        cfg.console.pki_key = Some("zenoh-ca".into());
        cfg.console.pki_ca = Some(self.ca.clone());
    }

    pub fn runs(&self) -> usize {
        std::fs::read_to_string(self.dir.path().join("runs")).map(|s| s.len()).unwrap_or(0)
    }

    pub fn argv(&self) -> Vec<String> {
        std::fs::read_to_string(self.dir.path().join("argv")).unwrap_or_default().lines().map(str::to_string).collect()
    }

    pub fn env(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("env")).unwrap_or_default()
    }
}

/// A PEM certificate request for `cn`, from a fresh key.
pub fn csr(cn: &str) -> String {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params.distinguished_name.push(rcgen::DnType::CommonName, cn);
    params.serialize_request(&key).unwrap().pem().unwrap()
}
