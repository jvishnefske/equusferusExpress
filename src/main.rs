//! equus-express: one TLS port for devices and people.
//!
//! * Devices present a client certificate (mTLS); people sign in with
//!   OpenID Connect or send a bearer token, on the same port.
//! * `/api/...` the device API and its admin reads; `/admin` the admin page.
//! * `/zenoh` and `/ros` WebSockets, terminated here and checked operation
//!   by operation, then carried to zenohd and rosbridge.
//! * `/api/subtle/...` a SubtleCrypto-shaped API over keys in a PKCS#11
//!   token (middleware's SecureChip), CSRs included, no key export.
//!
//! Every access goes through the policy (EQUUS_POLICY), and every decision
//! is in the audit trail. Settings: src/config.rs.

mod admin;
mod app;
mod certs;
#[cfg(test)]
mod console_tests;
mod devices;
mod enroll;
mod fleet;
#[cfg(test)]
mod fleet_tests;
mod keys;
mod live;
mod metrics;
mod oidc;
mod ros_ws;
mod sensors;
mod store;
mod subtle;
#[cfg(test)]
mod testkit;
mod tls;
#[cfg(test)]
mod trace;
mod ws;
mod zenoh_ws;

use app::{App, AppState, Stats};
use axum::extract::DefaultBodyLimit;
use axum::routing::{get, post};
use axum::Router;
use equus_express::{config, identity, otlp, policy, senml};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

pub(crate) fn router(app: AppState) -> Router {
    let csp = axum::http::HeaderValue::from_str(&admin::content_security_policy(app.cfg.console.grafana_url.as_ref()))
        .expect("an origin is a header value");
    Router::new()
        .route("/", get(admin::root))
        .route("/health", get(admin::health))
        .route("/healthz", get(admin::healthz))
        // device API (mTLS)
        .route("/api/register", post(devices::register))
        .route("/api/device/info", get(devices::info))
        .route("/api/telemetry", post(devices::telemetry))
        .route("/api/device/status", post(devices::status))
        .route("/api/device/{id}/config", get(devices::config))
        .route("/api/senml", post(sensors::ingest).layer(DefaultBodyLimit::max(senml::MAX_BODY)))
        // admin
        .route("/admin", get(admin::page))
        .route("/static/{name}", get(admin::asset))
        .route("/api/admin/devices", get(devices::admin_devices))
        .route("/api/admin/telemetry/{id}", get(devices::admin_telemetry))
        .route("/api/admin/status", get(admin::status))
        .route("/api/admin/audit", get(admin::audit))
        .route("/api/admin/sensors", get(sensors::admin_latest))
        // keys
        .route("/api/subtle/keys", get(subtle::list))
        .route("/api/subtle/generateKey", post(subtle::generate_key))
        .route("/api/subtle/sign", post(subtle::sign))
        .route("/api/subtle/verify", post(subtle::verify))
        .route("/api/subtle/digest", post(subtle::digest))
        .route("/api/subtle/csr", post(subtle::csr))
        .route("/api/subtle/{method}", post(subtle::unsupported).get(subtle::unsupported))
        .route("/api/admin/journal", get(admin::journal))
        // the owner's console: certificate requests, the signer's queue,
        // mesh enrolment, the broker view and Prometheus metrics
        .route("/api/me", get(metrics::me))
        .route("/api/config", get(metrics::config))
        .route("/api/channels", get(metrics::channels))
        .route("/metrics", get(metrics::metrics))
        .route("/api/certs", get(certs::list).post(certs::request))
        .route("/api/certs/{rid}/cert.pem", get(certs::download))
        .route("/api/certs/{rid}/cancel", post(certs::cancel))
        .route("/api/signer/pending", get(certs::signer_pending))
        .route("/api/signer/claim", post(certs::signer_claim))
        .route("/api/signer/result", post(certs::signer_result))
        .route("/api/nodes", get(fleet::nodes))
        .route("/api/nodes/scan", post(fleet::rescan))
        .route("/api/nodes/{id}", get(fleet::node))
        .route("/api/nodes/{id}/labels", axum::routing::put(fleet::set_labels))
        .route("/api/targets", get(fleet::targets))
        .route("/api/enroll", post(enroll::enroll).layer(DefaultBodyLimit::max(enroll::MAX_BODY)))
        // sign-in
        .route("/login", get(admin::login))
        .route("/auth/login", get(admin::login))
        .route("/auth/callback", get(admin::callback))
        .route("/logout", post(admin::logout).get(admin::logout_needs_post))
        .route("/auth/logout", post(admin::logout).get(admin::logout_needs_post))
        .route("/auth/signed-out", get(admin::signed_out))
        .route("/auth/me", get(admin::me))
        // terminated WebSockets
        .route("/zenoh", get(zenoh_ws::handler))
        .route("/ros", get(ros_ws::handler))
        .layer(DefaultBodyLimit::max(1 << 20))
        .layer(axum::middleware::map_response(move |r: axum::response::Response| {
            let csp = csp.clone();
            async move { admin::security_headers(r, &csp) }
        }))
        .with_state(app)
}

/// Connects to zenohd in the background, retrying, so the server comes up
/// (and serves everything else) while zenohd is down.
fn connect_zenoh(app: AppState) {
    if app.cfg.zenoh_connect.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let endpoints = serde_json::to_string(&app.cfg.zenoh_connect).unwrap();
        let mut delay = Duration::from_secs(1);
        loop {
            let mut c = zenoh::Config::default();
            let set = c
                .insert_json5("mode", r#""client""#)
                .and_then(|_| c.insert_json5("connect/endpoints", &endpoints))
                .and_then(|_| c.insert_json5("scouting/multicast/enabled", "false"));
            if let Err(e) = set {
                tracing::error!("zenoh config: {e}");
                return;
            }
            match zenoh::open(c).await {
                Ok(s) => {
                    tracing::info!("connected to zenohd at {endpoints}");
                    let _ = app.zenoh.set(s);
                    return;
                }
                Err(e) => {
                    tracing::warn!("zenohd {endpoints}: {e}; retrying in {}s", delay.as_secs());
                    tokio::time::sleep(delay).await;
                    delay = (delay * 2).min(Duration::from_secs(30));
                }
            }
        }
    });
}

async fn start() -> Result<(), String> {
    let cfg = config::Config::from_env()?;
    let policy_text = tokio::fs::read_to_string(&cfg.policy).await.map_err(|e| format!("{}: {e}", cfg.policy.display()))?;
    let policy = policy::Policy::parse(&policy_text).map_err(|e| format!("{}: {e}", cfg.policy.display()))?;
    let (tls, trust) = tls::server_config(
        &cfg.tls_cert,
        &cfg.tls_key,
        cfg.client_ca.as_deref(),
        cfg.proxy_ca.as_deref().map(|ca| (ca, cfg.proxy_names.as_slice())),
    )?;
    let db = devices::Db::open(&cfg.db)?;

    let p11 = cfg.pkcs11.clone();
    let chip =
        tokio::task::spawn_blocking(move || keys::Pkcs11Chip::open(&p11.module, p11.token.as_deref(), &p11.pin, p11.so_pin.as_deref()))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| format!("PKCS#11 ({}): {e}", cfg.pkcs11.module.display()))?;
    let token = chip.token.clone();
    let keys = keys::KeyStore::new(Box::new(chip), token.clone());

    let oidc = match (&cfg.oidc, &cfg.public_url) {
        (Some(o), Some(public)) => Some(oidc::Oidc::discover(o.clone(), public).await?),
        _ => None,
    };
    let otlp = match &cfg.otlp {
        Some(o) => {
            tracing::info!(url = %o.url, "exporting SenML readings over OTLP");
            Some(otlp::Exporter::start(o.clone())?)
        }
        None => None,
    };
    let console = &cfg.console;
    tokio::fs::create_dir_all(&console.data_dir).await.map_err(|e| format!("{}: {e}", console.data_dir.display()))?;
    let targets = match &console.targets_dir {
        Some(dir) => fleet::load_targets(dir)?,
        None => Vec::new(),
    };
    let fleet = fleet::Fleet::open(&console.data_dir, targets).map_err(|e| e.to_string())?;
    let requests = store::Requests::new(&console.data_dir);
    let journal = store::Journal::file(&console.data_dir, console.audit_max_bytes);
    for (name, set) in [("EQUUS_SIGNER_TOKEN", console.signer_token.is_some()), ("EQUUS_METRICS_TOKEN", console.metrics_token.is_some())] {
        if !set {
            tracing::warn!("{name} is not set; the related function is off");
        }
    }
    if !enroll::configured(console) {
        tracing::warn!("EQUUS_MW_PKI_BIN, EQUUS_MW_PKI_KEY and EQUUS_MW_PKI_CA are not all set; enrolment answers 503");
    }
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
    let listener = tokio::net::TcpListener::bind(cfg.listen).await.map_err(|e| format!("{}: {e}", cfg.listen))?;
    tracing::info!(
        listen = %cfg.listen,
        token = %token,
        mtls = cfg.client_ca.is_some(),
        proxy = %cfg.proxy_names.join(","),
        oidc = oidc.as_ref().map(|o| o.discovery.issuer.as_str()).unwrap_or("off"),
        "equus-express up"
    );
    let app: AppState = Arc::new(App {
        cfg,
        policy,
        audit: policy::Audit::new(1000),
        oidc,
        keys,
        db,
        zenoh: OnceLock::new(),
        stats: Stats::default(),
        trust,
        otlp,
        requests,
        journal,
        enroll: enroll::Enroll::default(),
        http,
        fleet,
    });
    connect_zenoh(app.clone());
    if let Some(every) = app.cfg.console.fleet_scan {
        fleet::start(app.clone(), every);
    }
    tls::serve(listener, tls, router(app.clone()), app).await;
    Ok(())
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,zenoh=warn,zenoh_transport=warn".into()),
        )
        .init();
    match start().await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!("{e}");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::ConnInfo;
    use crate::identity::Device;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use tower::ServiceExt;

    const POLICY: &str = r#"
        [[grant]]
        who = ["device:sensor-*"]
        roles = ["device"]

        [[grant]]
        who = ["device:keybot"]
        roles = ["keys-admin"]
        key_sign = ["slot-1"]

        [[grant]]
        who = ["device:ops"]
        roles = ["admin"]
    "#;

    fn app() -> AppState {
        app_with(None)
    }

    fn app_with(otlp: Option<otlp::Exporter>) -> AppState {
        // The directory outlives the test: these tests keep nothing in it.
        let kit = crate::testkit::Kit::build(POLICY, |_| {}, None, otlp);
        kit.app.clone()
    }

    use crate::testkit::DEVICES;

    fn dev(id: &str) -> Option<Device> {
        Some(Device { id: id.into(), subject: format!("CN={id}"), fingerprint: "ab".repeat(32), sans: vec![], spki_der: vec![0x30, 0] })
    }

    async fn call(app: &AppState, who: Option<Device>, method: &str, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let mut req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_default()).unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: who, proxy: None });
        let r = router(app.clone()).oneshot(req).await.unwrap();
        let status = r.status();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn a_device_registers_reports_and_reads_only_its_own() {
        let a = app();
        let s7 = || dev("sensor-7");
        let (st, _) = call(&a, s7(), "POST", "/api/register", Some(json!({"device_id": "sensor-7", "public_key": "x"}))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) =
            call(&a, s7(), "POST", "/api/telemetry", Some(json!({"device_id": "sensor-7", "timestamp": "t1", "data": {"temp": 21.5}})))
                .await;
        assert_eq!(st, StatusCode::OK);
        let (st, _) =
            call(&a, s7(), "POST", "/api/device/status", Some(json!({"device_id": "sensor-7", "status": "busy", "timestamp": "t2"}))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, info) = call(&a, s7(), "GET", "/api/device/info", None).await;
        assert_eq!((st, info["status"].as_str(), info["ip_address"].as_str()), (StatusCode::OK, Some("busy"), Some("10.0.0.9")));
        let (st, cfg) = call(&a, s7(), "GET", "/api/device/sensor-7/config", None).await;
        assert_eq!((st, cfg["config"]["telemetry_interval"].as_i64()), (StatusCode::OK, Some(60)));

        // Claiming another device, in the body or the path, is refused.
        let (st, _) = call(&a, s7(), "POST", "/api/telemetry", Some(json!({"device_id": "sensor-8", "timestamp": "t", "data": {}}))).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        let (st, _) = call(&a, s7(), "GET", "/api/device/sensor-8/config", None).await;
        assert_eq!(st, StatusCode::FORBIDDEN);
        // No certificate, no device API; a device the policy does not name either.
        assert_eq!(call(&a, None, "GET", "/api/device/info", None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&a, dev("camera-1"), "GET", "/api/device/info", None).await.0, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn admin_reads_need_the_admin_role() {
        let a = app();
        assert_eq!(call(&a, None, "GET", "/api/admin/devices", None).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(call(&a, dev("sensor-7"), "GET", "/api/admin/devices", None).await.0, StatusCode::FORBIDDEN);
        assert_eq!(call(&a, dev("sensor-7"), "GET", "/admin", None).await.0, StatusCode::FORBIDDEN);
        let (_, audit) = call(&a, None, "GET", "/api/admin/audit", None).await;
        assert_eq!(audit["error"], "unauthenticated");
        let (entries, _, denied) = a.audit.snapshot(10);
        assert!(denied >= 3 && entries.iter().all(|e| !e.allowed));
    }

    #[tokio::test]
    async fn the_subtle_api_signs_in_the_token_and_never_exports() {
        let a = app();
        let bot = || dev("keybot");
        let ecdsa = json!({"name": "ECDSA", "hash": "SHA-256"});

        let (st, e) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/generateKey",
            Some(json!({"algorithm": {"name": "ECDSA", "namedCurve": "P-256"}, "extractable": true, "keyUsages": ["sign"]})),
        )
        .await;
        assert_eq!((st, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("NotSupportedError")));
        let (st, e) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/generateKey",
            Some(json!({"algorithm": {"name": "RSASSA-PKCS1-v1_5"}, "extractable": false, "keyUsages": ["sign"]})),
        )
        .await;
        assert_eq!((st, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("NotSupportedError")));

        let (st, pair) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/generateKey",
            Some(json!({"algorithm": {"name": "ECDSA", "namedCurve": "P-256"}, "extractable": false, "keyUsages": ["sign", "verify"]})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(pair["privateKey"]["id"], "slot-1");
        assert_eq!(pair["privateKey"]["extractable"], false);
        assert_eq!(pair["publicKey"]["jwk"]["crv"], "P-256");

        let data = "aGVsbG8"; // "hello"
        let (st, s) = call(&a, bot(), "POST", "/api/subtle/sign", Some(json!({"algorithm": ecdsa, "key": "slot-1", "data": data}))).await;
        assert_eq!(st, StatusCode::OK);
        let sig = s["signature"].as_str().unwrap().to_string();
        assert_eq!(subtle::b64(&sig).unwrap().len(), 64, "raw r||s as WebCrypto returns");
        let (_, v) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/verify",
            Some(json!({"algorithm": ecdsa, "key": "slot-1.pub", "signature": sig, "data": data})),
        )
        .await;
        assert_eq!(v["valid"], true);
        let (_, v) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/verify",
            Some(json!({"algorithm": ecdsa, "key": "slot-1", "signature": sig, "data": "aGVsbG9v"})),
        )
        .await;
        assert_eq!(v["valid"], false);

        let (st, csr) = call(
            &a,
            bot(),
            "POST",
            "/api/subtle/csr",
            Some(json!({"key": "slot-1", "subject": {"commonName": "keybot"}, "subjectAltNames": {"dns": ["keybot.local"]}})),
        )
        .await;
        assert_eq!(st, StatusCode::OK);
        assert!(csr["pem"].as_str().unwrap().contains("BEGIN CERTIFICATE REQUEST"));

        // A second key the policy does not let the bot sign with.
        call(
            &a,
            bot(),
            "POST",
            "/api/subtle/generateKey",
            Some(json!({"algorithm": {"name": "ECDSA", "namedCurve": "P-256"}, "extractable": false, "keyUsages": ["sign"]})),
        )
        .await;
        let (st, _) = call(&a, bot(), "POST", "/api/subtle/sign", Some(json!({"algorithm": ecdsa, "key": "slot-2", "data": data}))).await;
        assert_eq!(st, StatusCode::FORBIDDEN);

        for m in ["exportKey", "wrapKey", "importKey", "deriveBits"] {
            let (st, e) = call(&a, bot(), "POST", &format!("/api/subtle/{m}"), Some(json!({}))).await;
            assert_eq!((st, e["error"].as_str()), (StatusCode::BAD_REQUEST, Some("NotSupportedError")), "{m}");
        }
        // A device with no key role sees no keys.
        assert_eq!(call(&a, dev("sensor-7"), "GET", "/api/subtle/keys", None).await.0, StatusCode::FORBIDDEN);
        let (_, list) = call(&a, bot(), "GET", "/api/subtle/keys", None).await;
        assert_eq!(list["keys"].as_array().unwrap().len(), 2);
    }

    /// A request as the trusted proxy (or not) sends it, with headers.
    async fn proxied(
        app: &AppState,
        proxy: bool,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().method(method).uri(path);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        if body.is_some() {
            req = req.header("content-type", "application/json");
        }
        let mut req = req.body(body.map(|b| Body::from(b.to_string())).unwrap_or_default()).unwrap();
        let conn = ConnInfo { peer: "172.16.0.2:40000".parse().unwrap(), device: None, proxy: proxy.then(|| "traefik".to_string()) };
        req.extensions_mut().insert(conn);
        let r = router(app.clone()).oneshot(req).await.unwrap();
        let status = r.status();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    #[tokio::test]
    async fn the_trusted_proxy_forwards_device_certificates_and_nobody_else_can() {
        let a = app();
        let fwd = tls::testpki::traefik_header(&[&DEVICES.leaf("sensor-7")]);
        let hdr = [("x-forwarded-tls-client-cert", fwd.as_str()), ("x-forwarded-for", "203.0.113.5, 198.51.100.7")];
        let (st, _) = proxied(&a, true, "POST", "/api/register", &hdr, Some(json!({"device_id": "sensor-7"}))).await;
        assert_eq!(st, StatusCode::OK);
        let (st, info) = proxied(&a, true, "GET", "/api/device/info", &hdr, None).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!(info["device_id"], "sensor-7");
        assert_eq!(info["ip_address"], "198.51.100.7", "the address the proxy saw, not the proxy's");

        // The same header on a connection that is not the proxy is ignored.
        assert_eq!(proxied(&a, false, "GET", "/api/device/info", &hdr, None).await.0, StatusCode::UNAUTHORIZED);
        // A certificate from another CA, through the proxy, is refused.
        let rogue = tls::testpki::traefik_header(&[&tls::testpki::Ca::new("rogue").leaf("sensor-7")]);
        let (st, _) = proxied(&a, true, "GET", "/api/device/info", &[("x-forwarded-tls-client-cert", rogue.as_str())], None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED);
        // Two forwarded certificates are a bad request.
        let two = [("x-forwarded-tls-client-cert", fwd.as_str()), ("x-forwarded-tls-client-cert", fwd.as_str())];
        assert_eq!(proxied(&a, true, "GET", "/api/device/info", &two, None).await.0, StatusCode::BAD_REQUEST);
        // Through the proxy without a device certificate: anonymous, as a browser is before signing in.
        assert_eq!(proxied(&a, true, "GET", "/api/device/info", &[], None).await.0, StatusCode::UNAUTHORIZED);
    }

    async fn senml(app: &AppState, who: Option<Device>, ct: &str, body: Vec<u8>) -> (StatusCode, Value) {
        let mut req = Request::builder().method("POST").uri("/api/senml").header("content-type", ct).body(Body::from(body)).unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: who, proxy: None });
        let r = router(app.clone()).oneshot(req).await.unwrap();
        let status = r.status();
        let bytes = r.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }

    const PACK: &str = r#"[{"bn":"urn:dev:sensor-7:","n":"temperature","u":"Cel","v":21.5},
        {"n":"humidity","u":"%RH","v":41.2},{"n":"co2","u":"ppm","v":612},{"n":"pressure","u":"Pa","v":101325},
        {"n":"door","vb":true}]"#;

    #[tokio::test]
    async fn a_device_pushes_self_describing_readings_out_over_otlp() {
        // A collector that keeps what it is sent.
        let got = Arc::new(std::sync::Mutex::new(Vec::<(String, Value)>::new()));
        let g = got.clone();
        let collector = Router::new().route(
            "/v1/metrics",
            post(move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let g = g.clone();
                async move {
                    let auth = headers.get("authorization").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
                    g.lock().unwrap().push((auth, serde_json::from_slice(&body).unwrap()));
                    "{}"
                }
            }),
        );
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        tokio::spawn(async move { axum::serve(l, collector).await.unwrap() });
        let x = otlp::Exporter::start(otlp::OtlpConfig {
            url: otlp::metrics_url(&format!("http://127.0.0.1:{port}")).unwrap(),
            headers: otlp::parse_headers("Authorization=Bearer%20t0ken").unwrap(),
        })
        .unwrap();
        let a = app_with(Some(x));

        let (st, r) = senml(&a, dev("sensor-7"), "application/senml+json", PACK.into()).await;
        assert_eq!(st, StatusCode::OK);
        assert_eq!((r["accepted"].as_u64(), r["skipped"].as_u64(), r["exported"].as_u64()), (Some(4), Some(1), Some(4)));

        let mut waited = 0;
        while got.lock().unwrap().is_empty() && waited < 50 {
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            waited += 1;
        }
        let got = got.lock().unwrap();
        let (auth, body) = got.first().expect("the collector got a batch");
        assert_eq!(auth, "Bearer t0ken");
        let metrics = body["resourceMetrics"][0]["scopeMetrics"][0]["metrics"].as_array().unwrap();
        let names: Vec<&str> = metrics.iter().map(|m| m["name"].as_str().unwrap()).collect();
        for n in ["equus.sensor.temperature", "equus.sensor.humidity", "equus.sensor.co2", "equus.sensor.pressure"] {
            assert!(names.contains(&n), "{n} in {names:?}");
        }
        let co2 = metrics.iter().find(|m| m["name"] == "equus.sensor.co2").unwrap();
        assert_eq!(co2["gauge"]["dataPoints"][0]["asDouble"], 612.0);
        let attrs = co2["gauge"]["dataPoints"][0]["attributes"].as_array().unwrap();
        assert!(attrs.iter().any(|a| a["key"] == "device.id" && a["value"]["stringValue"] == "sensor-7"), "the certificate's name");
    }

    #[tokio::test]
    async fn senml_is_for_devices_and_must_be_readable() {
        let a = app();
        assert_eq!(senml(&a, None, "application/senml+json", PACK.into()).await.0, StatusCode::UNAUTHORIZED);
        assert_eq!(senml(&a, dev("camera-1"), "application/senml+json", PACK.into()).await.0, StatusCode::FORBIDDEN, "no device role");
        assert_eq!(senml(&a, dev("sensor-7"), "text/plain", PACK.into()).await.0, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let huge = vec![b' '; senml::MAX_BODY + 1];
        assert_eq!(senml(&a, dev("sensor-7"), "application/senml+json", huge).await.0, StatusCode::PAYLOAD_TOO_LARGE);
        let (st, e) = senml(&a, dev("sensor-7"), "application/senml+json", br#"[{"n":"a","v":1,"x_":0}]"#.to_vec()).await;
        assert_eq!(st, StatusCode::BAD_REQUEST);
        assert!(e["message"].as_str().unwrap().contains("must-understand"), "{e}");

        // CBOR, and the latest value kept per sensor; an older reading does not replace a newer one.
        use ciborium::value::Value as C;
        let pack = |v: f64, t: f64| {
            let p = C::Array(vec![C::Map(vec![
                (C::Integer((-2).into()), C::Text("urn:dev:sensor-7:".into())),
                (C::Integer(0.into()), C::Text("co2".into())),
                (C::Integer(1.into()), C::Text("ppm".into())),
                (C::Integer(2.into()), C::Float(v)),
                (C::Integer(6.into()), C::Float(t)),
            ])]);
            let mut b = Vec::new();
            ciborium::ser::into_writer(&p, &mut b).unwrap();
            b
        };
        assert_eq!(senml(&a, dev("sensor-7"), "application/senml+cbor", pack(700.0, 1.7e9 + 60.0)).await.0, StatusCode::OK);
        assert_eq!(senml(&a, dev("sensor-7"), "application/senml+cbor", pack(650.0, 1.7e9)).await.0, StatusCode::OK);
        assert_eq!(call(&a, dev("sensor-7"), "GET", "/api/admin/sensors", None).await.0, StatusCode::FORBIDDEN);
        let (st, l) = call(&a, dev("ops"), "GET", "/api/admin/sensors", None).await;
        assert_eq!(st, StatusCode::OK);
        let co2 = l["sensors"].as_array().unwrap().iter().find(|s| s["quantity"] == "co2").unwrap().clone();
        assert_eq!((co2["value"].as_f64(), co2["unit"].as_str(), co2["device_id"].as_str()), (Some(700.0), Some("ppm"), Some("sensor-7")));
    }

    #[tokio::test]
    async fn a_foreign_page_cannot_use_a_browsers_client_certificate() {
        let a = app();
        let ws = [
            ("connection", "upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ];
        let mut req = Request::builder()
            .method("POST")
            .uri("/api/telemetry")
            .header("origin", "https://evil.example")
            .header("content-type", "application/json")
            .body(Body::from(json!({"device_id": "sensor-7", "timestamp": "t", "data": {}}).to_string()))
            .unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: dev("sensor-7"), proxy: None });
        assert_eq!(router(a.clone()).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN, "foreign POST");

        let mut b = Request::builder().method("GET").uri("/zenoh").header("origin", "https://evil.example");
        for (k, v) in ws {
            b = b.header(k, v);
        }
        let mut req = b.body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: dev("sensor-7"), proxy: None });
        assert_eq!(router(a.clone()).oneshot(req).await.unwrap().status(), StatusCode::FORBIDDEN, "foreign WebSocket");

        // Through the proxy, the forwarded certificate gets the same rule.
        let fwd = tls::testpki::traefik_header(&[&DEVICES.leaf("sensor-7")]);
        let hdr = [("x-forwarded-tls-client-cert", fwd.as_str()), ("origin", "https://evil.example")];
        let (st, _) =
            proxied(&a, true, "POST", "/api/telemetry", &hdr, Some(json!({"device_id": "sensor-7", "timestamp": "t", "data": {}}))).await;
        assert_eq!(st, StatusCode::FORBIDDEN, "foreign POST through the proxy");

        // A device client (no Origin) is unaffected, and so is a foreign GET.
        assert_eq!(call(&a, dev("sensor-7"), "POST", "/api/register", Some(json!({}))).await.0, StatusCode::OK);
        let mut req = Request::builder().uri("/api/device/info").header("origin", "https://evil.example").body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "10.0.0.9:5000".parse().unwrap(), device: dev("sensor-7"), proxy: None });
        assert_eq!(router(a).oneshot(req).await.unwrap().status(), StatusCode::OK, "a read: the browser hides the answer anyway");
    }

    #[tokio::test]
    async fn every_answer_carries_the_security_headers() {
        let mut req = Request::builder().uri("/health").body(Body::empty()).unwrap();
        req.extensions_mut().insert(ConnInfo { peer: "127.0.0.1:1".parse().unwrap(), device: None, proxy: None });
        let r = router(app()).oneshot(req).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let csp = r.headers().get("content-security-policy").unwrap().to_str().unwrap();
        assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
        assert!(r.headers().contains_key("strict-transport-security"));
    }
}
