//! Numbers about the system: the broker snapshot (`/api/channels`) and
//! the Prometheus text exposition (`/metrics`).
//!
//! `/metrics` needs the `metrics` role, which the policy gives
//! `service:metrics` (the bearer of EQUUS_METRICS_TOKEN): Prometheus
//! scrapes with a token, not a session.

use crate::app::{no_store, AppState, Refusal};
use crate::identity::Principal;
use crate::store::STATUSES;
use axum::extract::State;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::time::Duration;

/// A NATS server's `/varz` and `/connz` as the page shows them.
pub fn broker_snapshot(varz: &Value, connz: &Value) -> Value {
    let clients: Vec<Value> = connz
        .get("connections")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|c| {
                    let named = |k: &str| c.get(k).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
                    let identity = named("authorized_user")
                        .or_else(|| named("name"))
                        .unwrap_or_else(|| format!("cid-{}", c.get("cid").cloned().unwrap_or(Value::Null)));
                    json!({
                        "cid": c.get("cid"),
                        "identity": identity,
                        "ip": c.get("ip"),
                        "uptime": c.get("uptime"),
                        "subscriptions": c.get("subscriptions"),
                        "in_msgs": c.get("in_msgs"),
                        "out_msgs": c.get("out_msgs"),
                        "in_bytes": c.get("in_bytes"),
                        "out_bytes": c.get("out_bytes"),
                        "pending_bytes": c.get("pending_bytes"),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    json!({
        "connections": varz.get("connections"),
        "total_connections": varz.get("total_connections"),
        "in_msgs": varz.get("in_msgs"),
        "out_msgs": varz.get("out_msgs"),
        "in_bytes": varz.get("in_bytes"),
        "out_bytes": varz.get("out_bytes"),
        "subscriptions": varz.get("subscriptions"),
        "slow_consumers": varz.get("slow_consumers"),
        "max_connections": varz.get("max_connections"),
        "clients": clients,
    })
}

/// Asks the broker's monitoring port. Err says why it could not.
pub async fn broker(app: &AppState) -> Result<Value, String> {
    let base = app.cfg.console.nats_monitor.as_ref().ok_or("no broker monitor is configured")?;
    let get = |path: &'static str| async move {
        let url = format!("{}{path}", base.as_str().trim_end_matches('/'));
        let r = app.http.get(&url).timeout(Duration::from_secs(3)).send().await.map_err(|e| e.without_url().to_string())?;
        if !r.status().is_success() {
            return Err(format!("NATS {path} returned {}", r.status().as_u16()));
        }
        r.json::<Value>().await.map_err(|e| e.without_url().to_string())
    };
    let (varz, connz) = tokio::try_join!(get("/varz"), get("/connz?limit=1024"))?;
    Ok(broker_snapshot(&varz, &connz))
}

pub async fn channels(State(app): State<AppState>, p: Principal) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    match broker(&app).await {
        Ok(s) => Ok(no_store(s)),
        Err(e) => Err(Refusal::new(StatusCode::SERVICE_UNAVAILABLE, format!("NATS monitor unreachable: {e}"))),
    }
}

/// Prometheus text exposition, one HELP and TYPE per metric name.
#[derive(Default)]
pub struct Exposition {
    text: String,
    seen: Vec<String>,
}

pub fn label_value(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}

impl Exposition {
    /// `labels` is empty or `{name="value",...}`. A name ending in `_total`
    /// is a counter; anything else a gauge.
    pub fn sample(&mut self, name: &str, help: &str, value: f64, labels: &str) {
        if !self.seen.iter().any(|n| n == name) {
            self.seen.push(name.to_string());
            let kind = if name.ends_with("_total") { "counter" } else { "gauge" };
            let _ = writeln!(self.text, "# HELP {name} {help}\n# TYPE {name} {kind}");
        }
        let value = if value.is_finite() { value } else { 0.0 };
        let _ = writeln!(self.text, "{name}{labels} {value}");
    }

    pub fn finish(self) -> String {
        self.text
    }
}

fn num(v: &Value, k: &str) -> f64 {
    v.get(k).and_then(Value::as_f64).unwrap_or(0.0)
}

/// The broker's part: what the admin console has always exported.
pub fn broker_metrics(x: &mut Exposition, snapshot: Option<&Value>) {
    const UP: &str = "NATS monitor reachable (1) or not (0)";
    let Some(s) = snapshot else {
        x.sample("pubsub_up", UP, 0.0, "");
        return;
    };
    x.sample("pubsub_up", UP, 1.0, "");
    for (name, help, key) in [
        ("pubsub_connections", "Open client connections", "connections"),
        ("pubsub_connections_total", "Client connections accepted since start", "total_connections"),
        ("pubsub_subscriptions", "Active subscriptions", "subscriptions"),
        ("pubsub_in_msgs_total", "Messages received by the broker", "in_msgs"),
        ("pubsub_out_msgs_total", "Messages sent by the broker", "out_msgs"),
        ("pubsub_in_bytes_total", "Bytes received by the broker", "in_bytes"),
        ("pubsub_out_bytes_total", "Bytes sent by the broker", "out_bytes"),
        ("pubsub_slow_consumers_total", "Clients disconnected or flagged as slow", "slow_consumers"),
    ] {
        x.sample(name, help, num(s, key), "");
    }
    let mut per: BTreeMap<String, (f64, f64, f64)> = BTreeMap::new();
    for c in s.get("clients").and_then(Value::as_array).into_iter().flatten() {
        let e = per.entry(c.get("identity").and_then(Value::as_str).unwrap_or("").to_string()).or_default();
        e.0 += 1.0;
        e.1 += num(c, "in_msgs");
        e.2 += num(c, "out_msgs");
    }
    for (identity, (conns, inm, outm)) in per {
        let labels = format!("{{identity=\"{}\"}}", label_value(&identity));
        x.sample("pubsub_identity_connections", "Open connections per certificate identity", conns, &labels);
        x.sample("pubsub_identity_in_msgs_total", "Messages received per identity", inm, &labels);
        x.sample("pubsub_identity_out_msgs_total", "Messages sent per identity", outm, &labels);
    }
}

pub async fn metrics(State(app): State<AppState>, p: Principal) -> Result<Response, Refusal> {
    app.role(&p, "metrics")?;
    let mut x = Exposition::default();
    if app.cfg.console.nats_monitor.is_some() {
        broker_metrics(&mut x, broker(&app).await.ok().as_ref());
    }
    let requests = app.requests.load()?;
    for status in STATUSES {
        let n = requests.iter().filter(|r| r.status == status).count();
        x.sample("admin_cert_requests", "Certificate requests by status", n as f64, &format!("{{status=\"{status}\"}}"));
    }
    crate::live::own_metrics(&app, &mut x).await;
    crate::fleet::metrics(&app, &mut x);
    Ok(([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], x.finish()).into_response())
}

/// What the page needs to know about this deployment.
pub async fn config(State(app): State<AppState>, p: Principal) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    let c = &app.cfg.console;
    Ok(no_store(json!({
        "grafana_url": c.grafana_url.as_ref().map(|u| u.as_str().trim_end_matches('/').to_string()),
        "grafana_dashboard": c.grafana_dashboard,
        "broker": c.nats_monitor.is_some(),
        "enrolment": crate::enroll::configured(c) && app.oidc.is_some(),
        "signer": c.signer_token.is_some(),
    })))
}

/// Who is signed in (the console's own shape; `/auth/me` has the full
/// principal).
pub async fn me(State(app): State<AppState>, p: Principal) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    Ok(no_store(json!({"email": crate::certs::who(&p)})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_broker_snapshot_names_each_connection_by_its_certificate() {
        let varz = json!({"connections": 2, "total_connections": 9, "in_msgs": 100, "out_msgs": 90, "in_bytes": 1000, "out_bytes": 900,
            "subscriptions": 4, "slow_consumers": 1, "max_connections": 64});
        let connz = json!({"connections": [
            {"cid": 5, "authorized_user": "CN=sensor-7,OU=device", "ip": "10.0.0.7", "uptime": "1m", "subscriptions": 1, "in_msgs": 60, "out_msgs": 2, "in_bytes": 600, "out_bytes": 20, "pending_bytes": 0},
            {"cid": 6, "name": "backend", "in_msgs": 40, "out_msgs": 88},
            {"cid": 7},
        ]});
        let s = broker_snapshot(&varz, &connz);
        assert_eq!((s["connections"].as_u64(), s["slow_consumers"].as_u64(), s["max_connections"].as_u64()), (Some(2), Some(1), Some(64)));
        let ids: Vec<&str> = s["clients"].as_array().unwrap().iter().map(|c| c["identity"].as_str().unwrap()).collect();
        assert_eq!(ids, ["CN=sensor-7,OU=device", "backend", "cid-7"]);
        assert_eq!(s["clients"][0]["ip"], "10.0.0.7");
        assert_eq!(broker_snapshot(&json!({}), &json!({}))["clients"], json!([]));
    }

    #[test]
    fn the_exposition_types_each_metric_once_and_escapes_labels() {
        let s = broker_snapshot(
            &json!({"connections": 2, "total_connections": 9, "in_msgs": 100}),
            &json!({"connections": [{"cid": 1, "name": "a\"b\\c\nd", "in_msgs": 3}, {"cid": 2, "name": "a\"b\\c\nd", "in_msgs": 4}]}),
        );
        let mut x = Exposition::default();
        broker_metrics(&mut x, Some(&s));
        let t = x.finish();
        assert!(t.contains("# TYPE pubsub_up gauge\npubsub_up 1\n"), "{t}");
        assert!(t.contains("# TYPE pubsub_connections_total counter\npubsub_connections_total 9\n"));
        assert!(t.contains("pubsub_identity_connections{identity=\"a\\\"b\\\\c\\nd\"} 2\n"));
        assert!(t.contains("pubsub_identity_in_msgs_total{identity=\"a\\\"b\\\\c\\nd\"} 7\n"));
        assert_eq!(t.matches("# HELP pubsub_identity_connections ").count(), 1);

        let mut down = Exposition::default();
        broker_metrics(&mut down, None);
        assert_eq!(down.finish(), "# HELP pubsub_up NATS monitor reachable (1) or not (0)\n# TYPE pubsub_up gauge\npubsub_up 0\n");
    }
}
