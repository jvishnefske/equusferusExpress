//! Self-describing sensor readings: a device POSTs a SenML pack to
//! /api/senml (as itself: its certificate, with the `device` role); the
//! numbers go out as OpenTelemetry metrics (otlp.rs) and the latest value
//! of each is kept for the admin page.

use crate::app::{ApiError, AppState};
use crate::identity::Principal;
use crate::otlp::Point;
use crate::senml::{self, Measured};
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::Json;
use rusqlite::params;
use serde_json::{json, Value};

pub async fn ingest(State(app): State<AppState>, p: Principal, headers: HeaderMap, body: Bytes) -> Result<Json<Value>, ApiError> {
    let d = crate::devices::device(&app, &p)?;
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    let ct = ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    let records = match ct.as_str() {
        "application/senml+json" | "application/json" => senml::parse_json(&body),
        "application/senml+cbor" | "application/cbor" => senml::parse_cbor(&body),
        other => {
            return Err(ApiError::Dom(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported_media_type",
                format!("content type {other:?}: send application/senml+json or application/senml+cbor"),
            ))
        }
    };
    let readings = records.and_then(senml::resolve).map_err(|e| ApiError::BadRequest(e.to_string()))?;

    let mut points = Vec::new();
    let mut skipped = 0usize;
    for r in &readings {
        let (value, sum) = match r.value {
            Measured::Number(v) => (v, false),
            Measured::Sum(v) => (v, true),
            Measured::Other => {
                skipped += 1;
                continue;
            }
        };
        points.push(Point {
            quantity: r.quantity.clone(),
            unit: r.unit.clone(),
            device: d.id.clone(),
            sensor: r.name.clone(),
            value,
            sum,
            time_ns: r.time_ns,
        });
    }

    let latest: Vec<(String, String, String, Option<String>, f64, i64)> = points
        .iter()
        .map(|p| (d.id.clone(), p.sensor.clone(), p.quantity.clone(), p.unit.clone(), p.value, (p.time_ns / 1_000_000) as i64))
        .collect();
    app.db
        .run(move |c| {
            let tx = c.unchecked_transaction()?;
            {
                let mut up = tx.prepare(
                    "INSERT INTO sensor_latest (device_id, name, quantity, unit, value, time_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
                     ON CONFLICT(device_id, name) DO UPDATE SET quantity = excluded.quantity, unit = excluded.unit,
                       value = excluded.value, time_ms = excluded.time_ms WHERE excluded.time_ms >= sensor_latest.time_ms",
                )?;
                for (dev, name, q, u, v, t) in &latest {
                    up.execute(params![dev, name, q, u, v, t])?;
                }
            }
            tx.commit()
        })
        .await?;

    let accepted = points.len();
    let (exported, dropped) = match &app.otlp {
        Some(x) => {
            let dropped = x.send(points);
            (accepted - dropped, dropped)
        }
        None => (0, 0),
    };
    Ok(Json(json!({"accepted": accepted, "skipped": skipped, "exported": exported, "dropped": dropped})))
}

pub async fn admin_latest(State(app): State<AppState>, p: Principal) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    let rows = app
        .db
        .run(|c| {
            let mut q = c.prepare(
                "SELECT device_id, name, quantity, unit, value, time_ms FROM sensor_latest ORDER BY device_id, quantity, name",
            )?;
            let rows = q.query_map([], |r| {
                Ok(json!({
                    "device_id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "quantity": r.get::<_, String>(2)?,
                    "unit": r.get::<_, Option<String>>(3)?,
                    "value": r.get::<_, f64>(4)?,
                    "time_ms": r.get::<_, i64>(5)?,
                }))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    Ok(Json(json!({"sensors": rows})))
}
