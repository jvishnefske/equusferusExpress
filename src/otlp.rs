//! Sensor readings out as OpenTelemetry metrics, pushed over OTLP/HTTP with
//! the protocol's JSON encoding to EQUUS_OTLP_ENDPOINT (a collector: Grafana
//! Alloy, the OpenTelemetry Collector, or Grafana Cloud's OTLP gateway).
//!
//! A SenML number is a gauge and a SenML sum a cumulative sum, named
//! `equus.sensor.<quantity>` (`equus.sensor.temperature`), with the SenML
//! unit as the metric's unit (`%RH` as `%`). Each point carries the device
//! (`device.id`, its certificate's name, not anything the device says), its
//! full SenML name (`sensor.name`) and the SenML unit (`senml.unit`).
//!
//! Points queue (bounded) and go out in batches of up to 1000 or every
//! second, each batch retried with backoff; what cannot be queued or sent
//! is counted, never left to grow.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;

const QUEUE: usize = 10_000;
const BATCH: usize = 1000;
const FLUSH: Duration = Duration::from_secs(1);
const ATTEMPTS: u32 = 4;

#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    pub quantity: String,
    pub unit: Option<String>,
    pub device: String,
    pub sensor: String,
    pub value: f64,
    /// A SenML sum (s), exported as a cumulative sum; else a gauge.
    pub sum: bool,
    pub time_ns: u128,
}

#[derive(Default)]
pub struct ExportStats {
    pub sent: AtomicU64,
    pub dropped: AtomicU64,
    pub failed: AtomicU64,
}

#[derive(Debug, Clone)]
pub struct OtlpConfig {
    /// The metrics URL: EQUUS_OTLP_ENDPOINT with /v1/metrics appended
    /// unless it already ends so.
    pub url: url::Url,
    /// EQUUS_OTLP_HEADERS: `key=value,key=value`, values URL-encoded (the
    /// OTEL_EXPORTER_OTLP_HEADERS convention).
    pub headers: Vec<(String, String)>,
}

pub fn metrics_url(endpoint: &str) -> Result<url::Url, String> {
    let mut u = url::Url::parse(endpoint).map_err(|e| format!("EQUUS_OTLP_ENDPOINT={endpoint}: {e}"))?;
    if !matches!(u.scheme(), "http" | "https") {
        return Err(format!("EQUUS_OTLP_ENDPOINT={endpoint}: want http:// or https://"));
    }
    if !u.path().ends_with("/v1/metrics") {
        let p = format!("{}/v1/metrics", u.path().trim_end_matches('/'));
        u.set_path(&p);
    }
    Ok(u)
}

pub fn parse_headers(s: &str) -> Result<Vec<(String, String)>, String> {
    let mut out = Vec::new();
    for pair in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or_else(|| format!("EQUUS_OTLP_HEADERS: {pair:?} is not key=value"))?;
        let k = k.trim();
        if k.is_empty() || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
            return Err(format!("EQUUS_OTLP_HEADERS: {k:?} is not a header name"));
        }
        // Percent-decoding only: a value may hold `&`, `=` or `+` as they are
        // (a token, a Basic credential). The value is a secret, so errors name
        // only the header.
        // What the HTTP client takes as a header value: printable ASCII and tabs.
        let v: Vec<u8> = percent_encoding::percent_decode_str(v.trim()).collect();
        if !v.iter().all(|&b| b == b'\t' || (b' '..=b'~').contains(&b)) {
            return Err(format!("EQUUS_OTLP_HEADERS: the value of {k} is not printable ASCII once decoded"));
        }
        out.push((k.to_string(), String::from_utf8_lossy(&v).into_owned()));
    }
    Ok(out)
}

/// `equus.sensor.<quantity>`, the quantity kept to letters, digits and `_`.
pub fn metric_name(quantity: &str) -> String {
    let q: String = quantity.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c.to_ascii_lowercase() } else { '_' }).collect();
    format!("equus.sensor.{}", if q.is_empty() { "value".into() } else { q })
}

fn otlp_unit(senml: Option<&str>) -> String {
    match senml {
        Some("%RH") => "%".into(),
        Some(u) => u.to_string(),
        None => String::new(),
    }
}

fn kv(k: &str, v: &str) -> Value {
    json!({"key": k, "value": {"stringValue": v}})
}

/// An ExportMetricsServiceRequest, in OTLP's JSON encoding.
pub fn encode(points: &[Point], version: &str) -> Value {
    let mut metrics: BTreeMap<(String, String, bool), Vec<Value>> = BTreeMap::new();
    for p in points {
        let mut attrs = vec![kv("device.id", &p.device), kv("sensor.name", &p.sensor)];
        if let Some(u) = &p.unit {
            attrs.push(kv("senml.unit", u));
        }
        metrics
            .entry((metric_name(&p.quantity), otlp_unit(p.unit.as_deref()), p.sum))
            .or_default()
            .push(json!({"attributes": attrs, "timeUnixNano": p.time_ns.to_string(), "asDouble": p.value}));
    }
    let metrics: Vec<Value> = metrics
        .into_iter()
        .map(|((name, unit, sum), points)| {
            let mut m = json!({"name": name, "unit": unit, "description": "SenML reading pushed by a device"});
            if sum {
                // AGGREGATION_TEMPORALITY_CUMULATIVE
                m["sum"] = json!({"aggregationTemporality": 2, "isMonotonic": false, "dataPoints": points});
            } else {
                m["gauge"] = json!({"dataPoints": points});
            }
            m
        })
        .collect();
    json!({"resourceMetrics": [{
        "resource": {"attributes": [kv("service.name", "equus-express"), kv("service.version", version)]},
        "scopeMetrics": [{"scope": {"name": "equus-express/senml", "version": version}, "metrics": metrics}]
    }]})
}

#[derive(Clone)]
pub struct Exporter {
    tx: mpsc::Sender<Point>,
    pub stats: Arc<ExportStats>,
    pub url: url::Url,
}

impl Exporter {
    pub fn start(cfg: OtlpConfig) -> Result<Exporter, String> {
        let mut headers = reqwest::header::HeaderMap::new();
        for (k, v) in &cfg.headers {
            let name = reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(|e| format!("{k}: {e}"))?;
            let mut value = reqwest::header::HeaderValue::from_str(v).map_err(|e| format!("{k}: {e}"))?;
            value.set_sensitive(true);
            headers.insert(name, value);
        }
        let http =
            reqwest::Client::builder().timeout(Duration::from_secs(10)).default_headers(headers).build().map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel(QUEUE);
        let stats = Arc::new(ExportStats::default());
        tokio::spawn(run(rx, http, cfg.url.clone(), stats.clone()));
        Ok(Exporter { tx, stats, url: cfg.url })
    }

    /// Queues points; returns how many did not fit (counted as dropped).
    pub fn send(&self, points: Vec<Point>) -> usize {
        let mut dropped = 0;
        for p in points {
            if self.tx.try_send(p).is_err() {
                dropped += 1;
            }
        }
        self.stats.dropped.fetch_add(dropped as u64, Ordering::Relaxed);
        dropped
    }
}

async fn run(mut rx: mpsc::Receiver<Point>, http: reqwest::Client, url: url::Url, stats: Arc<ExportStats>) {
    let version = env!("CARGO_PKG_VERSION");
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + FLUSH;
        while batch.len() < BATCH {
            match tokio::time::timeout_at(deadline, rx.recv()).await {
                Ok(Some(p)) => batch.push(p),
                _ => break,
            }
        }
        let body = encode(&batch, version).to_string();
        let mut delay = Duration::from_millis(500);
        let mut sent = false;
        for attempt in 1..=ATTEMPTS {
            let r = http.post(url.clone()).header(reqwest::header::CONTENT_TYPE, "application/json").body(body.clone()).send().await;
            match r {
                Ok(resp) if resp.status().is_success() => {
                    sent = true;
                    break;
                }
                // 4xx other than throttling will not get better on retry.
                Ok(resp) if resp.status().is_client_error() && resp.status().as_u16() != 429 => {
                    tracing::warn!("OTLP {url}: {} (not retried)", resp.status());
                    break;
                }
                Ok(resp) => tracing::warn!("OTLP {url}: {} (attempt {attempt})", resp.status()),
                Err(e) => tracing::warn!("OTLP {url}: {e} (attempt {attempt})"),
            }
            if attempt < ATTEMPTS {
                tokio::time::sleep(delay).await;
                delay *= 2;
            }
        }
        let n = batch.len() as u64;
        if sent {
            stats.sent.fetch_add(n, Ordering::Relaxed);
        } else {
            stats.failed.fetch_add(n, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(q: &str, unit: &str, v: f64, sum: bool) -> Point {
        Point {
            quantity: q.into(),
            unit: Some(unit.into()),
            device: "sensor-7".into(),
            sensor: format!("urn:dev:sensor-7:{q}"),
            value: v,
            sum,
            time_ns: 1_700_000_000_000_000_000,
        }
    }

    #[test]
    fn readings_encode_as_otlp_json_gauges_and_sums() {
        let v = encode(
            &[
                point("temperature", "Cel", 21.5, false),
                point("humidity", "%RH", 41.0, false),
                point("temperature", "Cel", 21.6, false),
                point("energy", "J", 9.0, true),
            ],
            "0.2.0",
        );
        let rm = &v["resourceMetrics"][0];
        assert_eq!(rm["resource"]["attributes"][0]["value"]["stringValue"], "equus-express");
        let metrics = rm["scopeMetrics"][0]["metrics"].as_array().unwrap();
        let by_name = |n: &str| metrics.iter().find(|m| m["name"] == n).unwrap();
        let t = by_name("equus.sensor.temperature");
        assert_eq!(t["unit"], "Cel");
        assert_eq!(t["gauge"]["dataPoints"].as_array().unwrap().len(), 2);
        let dp = &t["gauge"]["dataPoints"][0];
        assert_eq!(dp["asDouble"], 21.5);
        assert_eq!(dp["timeUnixNano"], "1700000000000000000", "fixed64 is a JSON string");
        assert!(dp["attributes"].as_array().unwrap().iter().any(|a| a["key"] == "device.id" && a["value"]["stringValue"] == "sensor-7"));
        assert_eq!(by_name("equus.sensor.humidity")["unit"], "%");
        let e = by_name("equus.sensor.energy");
        assert_eq!(e["sum"]["aggregationTemporality"], 2);
        assert!(e.get("gauge").is_none());
    }

    #[test]
    fn names_urls_and_headers() {
        assert_eq!(metric_name("co2"), "equus.sensor.co2");
        assert_eq!(metric_name("Temp/Outside.1"), "equus.sensor.temp_outside_1");
        assert_eq!(metrics_url("http://alloy:4318").unwrap().as_str(), "http://alloy:4318/v1/metrics");
        assert_eq!(metrics_url("https://otlp.example/otlp/").unwrap().as_str(), "https://otlp.example/otlp/v1/metrics");
        assert_eq!(metrics_url("http://c:4318/v1/metrics").unwrap().path(), "/v1/metrics");
        assert!(metrics_url("grpc://c:4317").is_err());
        assert_eq!(
            parse_headers("Authorization=Basic%20dXNlcjp0b2tlbg==, X-Scope-OrgID=tenant1").unwrap(),
            vec![("Authorization".into(), "Basic dXNlcjp0b2tlbg==".into()), ("X-Scope-OrgID".into(), "tenant1".into())]
        );
        assert!(parse_headers("novalue").is_err());
        assert!(parse_headers("bad name=x").is_err());
    }

    #[test]
    fn header_values_are_percent_decoded_and_nothing_else() {
        // Found by fuzzing: an `&` in a value cut it short, as if it began
        // a second form field.
        assert_eq!(parse_headers("X-Api-Key=ab&cd=e+f").unwrap(), vec![("X-Api-Key".into(), "ab&cd=e+f".into())]);
        assert_eq!(parse_headers("X-Api-Key=a%26b%2Bc").unwrap(), vec![("X-Api-Key".into(), "a&b+c".into())]);
        // A value the HTTP client would refuse at startup is refused here,
        // without echoing the secret.
        for bad in ["X-Api-Key=a%0Ab", "X-Api-Key=a%00", "X-Api-Key=%FF", "X-Api-Key=caf\u{e9}", "X-Api-Key=%7F"] {
            let e = parse_headers(bad).unwrap_err();
            assert!(e.contains("X-Api-Key") && !e.contains('%'), "{bad}: {e}");
        }
    }
}
