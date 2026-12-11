//! Numbers this server keeps about itself, for `/metrics`.

use crate::app::{AppState, Stats};
use crate::metrics::Exposition;
use std::sync::atomic::Ordering;

/// This server's own part of the Prometheus exposition.
pub async fn own_metrics(app: &AppState, x: &mut Exposition) {
    let (_, allowed, denied) = app.audit.snapshot(0);
    const DECISIONS: &str = "Policy decisions since start";
    x.sample("equus_policy_decisions_total", DECISIONS, allowed as f64, "{decision=\"allow\"}");
    x.sample("equus_policy_decisions_total", DECISIONS, denied as f64, "{decision=\"deny\"}");
    let connected = if app.zenoh.get().is_some() { 1.0 } else { 0.0 };
    x.sample("equus_zenoh_connected", "This server's Zenoh session is up (1) or not (0)", connected, "");
    const SOCKETS: &str = "Open terminated WebSockets";
    x.sample("equus_websockets", SOCKETS, Stats::get(&app.stats.zenoh_open) as f64, "{kind=\"zenoh\"}");
    x.sample("equus_websockets", SOCKETS, Stats::get(&app.stats.ros_open) as f64, "{kind=\"ros\"}");
    x.sample(
        "equus_zenoh_samples_dropped_total",
        "Samples dropped for WebSocket clients too slow to read them",
        Stats::get(&app.stats.zenoh_dropped) as f64,
        "",
    );
    if let Some(o) = &app.otlp {
        const POINTS: &str = "SenML readings handed to the OTLP exporter, by outcome";
        for (outcome, n) in [("sent", &o.stats.sent), ("dropped", &o.stats.dropped), ("failed", &o.stats.failed)] {
            x.sample("equus_otlp_points_total", POINTS, n.load(Ordering::Relaxed) as f64, &format!("{{outcome=\"{outcome}\"}}"));
        }
    }
}
