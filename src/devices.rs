//! The device API, as the Python server had it (same routes, JSON and
//! SQLite schema), with one change: a device is who its verified client
//! certificate says, not what an `X-Device-Id` header claims. The admin
//! routes, open before, need the `admin` role.

use crate::app::{client_ip, ApiError, AppState, ConnInfo};
use crate::identity::{Device, Principal};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

pub struct Db(Arc<Mutex<Connection>>);

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS devices (
    device_id TEXT PRIMARY KEY,
    public_key TEXT,
    first_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    status TEXT DEFAULT 'unknown',
    ip_address TEXT,
    device_info TEXT
);
CREATE TABLE IF NOT EXISTS telemetry (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT,
    timestamp TIMESTAMP,
    data TEXT,
    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices (device_id)
);
CREATE TABLE IF NOT EXISTS device_status (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id TEXT,
    status TEXT,
    timestamp TIMESTAMP,
    details TEXT,
    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices (device_id)
);
CREATE TABLE IF NOT EXISTS device_config (
    device_id TEXT PRIMARY KEY,
    config TEXT,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (device_id) REFERENCES devices (device_id)
);
CREATE INDEX IF NOT EXISTS telemetry_by_device ON telemetry (device_id, received_at);
CREATE TABLE IF NOT EXISTS sensor_latest (
    device_id TEXT NOT NULL,
    name TEXT NOT NULL,
    quantity TEXT NOT NULL,
    unit TEXT,
    value REAL NOT NULL,
    time_ms INTEGER NOT NULL,
    PRIMARY KEY (device_id, name)
);
";

impl Db {
    pub fn open(path: &std::path::Path) -> Result<Db, String> {
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let c = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        Self::init(c)
    }

    #[cfg(test)]
    pub fn memory() -> Db {
        Self::init(Connection::open_in_memory().unwrap()).unwrap()
    }

    fn init(c: Connection) -> Result<Db, String> {
        // WAL with synchronous=NORMAL: a commit does not wait for fsync (the
        // checkpoint does), so a slow disk cannot stall a request; a crash
        // keeps the database consistent and may lose the last few rows.
        c.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=OFF;")
            .map_err(|e| e.to_string())?;
        c.busy_timeout(std::time::Duration::from_secs(5)).map_err(|e| e.to_string())?;
        c.execute_batch(SCHEMA).map_err(|e| e.to_string())?;
        Ok(Db(Arc::new(Mutex::new(c))))
    }

    pub async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection) -> rusqlite::Result<T> + Send + 'static,
    ) -> Result<T, ApiError> {
        let c = self.0.clone();
        tokio::task::spawn_blocking(move || f(&c.lock().unwrap_or_else(|p| p.into_inner())))
            .await
            .map_err(|e| ApiError::Internal(format!("db worker: {e}")))?
            .map_err(|e| ApiError::Internal(format!("db: {e}")))
    }
}

fn default_config() -> Value {
    json!({
        "telemetry_interval": 60,
        "log_level": "INFO",
        "features": {"telemetry_enabled": true, "remote_control": false, "auto_update": true}
    })
}

/// The calling device, with the `device` role.
pub(crate) fn device(app: &AppState, p: &Principal) -> Result<Device, ApiError> {
    match p {
        Principal::Device(d) => {
            app.role(p, "device")?;
            Ok(d.clone())
        }
        Principal::Anonymous => Err(ApiError::Unauthenticated),
        Principal::User(_) | Principal::Service(_) => Err(ApiError::Forbidden("this is the device API: present a device certificate".into())),
    }
}

fn same_device(claimed: Option<&str>, d: &Device) -> Result<(), ApiError> {
    match claimed {
        Some(c) if c != d.id => Err(ApiError::Forbidden(format!(
            "device_id {c:?} does not match the certificate's {:?}",
            d.id
        ))),
        _ => Ok(()),
    }
}

fn spki_pem(der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut s = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap());
        s.push('\n');
    }
    s.push_str("-----END PUBLIC KEY-----\n");
    s
}

#[derive(Deserialize)]
pub struct Registration {
    device_id: Option<String>,
    /// Accepted for the old client; the certificate's key is what is kept.
    #[allow(dead_code)]
    public_key: Option<String>,
}

pub async fn register(
    State(app): State<AppState>,
    Extension(conn): Extension<ConnInfo>,
    headers: axum::http::HeaderMap,
    p: Principal,
    Json(r): Json<Registration>,
) -> Result<Json<Value>, ApiError> {
    let d = device(&app, &p)?;
    same_device(r.device_id.as_deref(), &d)?;
    let (id, key, ip) = (d.id.clone(), spki_pem(&d.spki_der), client_ip(&conn, &headers).to_string());
    let info = json!({"subject": d.subject, "fingerprint": d.fingerprint, "sans": d.sans}).to_string();
    app.db
        .run(move |c| {
            c.execute(
                "INSERT INTO devices (device_id, public_key, ip_address, device_info) VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(device_id) DO UPDATE SET last_seen = CURRENT_TIMESTAMP,
                   public_key = excluded.public_key, ip_address = excluded.ip_address, device_info = excluded.device_info",
                params![id, key, ip, info],
            )
        })
        .await?;
    tracing::info!(device = %d.id, "registered");
    Ok(Json(json!({"status": "success", "message": "Device registered successfully."})))
}

pub async fn info(State(app): State<AppState>, p: Principal) -> Result<Json<Value>, ApiError> {
    let d = device(&app, &p)?;
    let id = d.id.clone();
    let row = app
        .db
        .run(move |c| {
            c.query_row(
                "SELECT device_id, first_seen, last_seen, status, ip_address FROM devices WHERE device_id = ?1",
                params![id],
                |r| {
                    Ok(json!({
                        "device_id": r.get::<_, String>(0)?,
                        "first_seen": r.get::<_, Option<String>>(1)?,
                        "last_seen": r.get::<_, Option<String>>(2)?,
                        "status": r.get::<_, Option<String>>(3)?,
                        "ip_address": r.get::<_, Option<String>>(4)?,
                    }))
                },
            )
            .optional()
        })
        .await?;
    match row {
        Some(mut v) => {
            v["certificate_valid"] = json!(true);
            v["certificate_fingerprint"] = json!(d.fingerprint);
            Ok(Json(v))
        }
        None => Err(ApiError::NotFound("Device not found (register first)".into())),
    }
}

#[derive(Deserialize)]
pub struct Telemetry {
    device_id: Option<String>,
    timestamp: Value,
    data: Value,
}

pub async fn telemetry(
    State(app): State<AppState>,
    p: Principal,
    Json(t): Json<Telemetry>,
) -> Result<Json<Value>, ApiError> {
    let d = device(&app, &p)?;
    same_device(t.device_id.as_deref(), &d)?;
    let (id, ts, data) = (d.id.clone(), ts_text(&t.timestamp), t.data.to_string());
    app.db
        .run(move |c| {
            c.execute("INSERT INTO telemetry (device_id, timestamp, data) VALUES (?1, ?2, ?3)", params![id, ts, data])?;
            c.execute(
                "UPDATE devices SET last_seen = CURRENT_TIMESTAMP, status = 'online' WHERE device_id = ?1",
                params![id],
            )
        })
        .await?;
    Ok(Json(json!({"status": "success", "message": "Telemetry received"})))
}

fn ts_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[derive(Deserialize)]
pub struct Status {
    device_id: Option<String>,
    status: String,
    timestamp: Value,
    details: Option<Value>,
}

pub async fn status(State(app): State<AppState>, p: Principal, Json(s): Json<Status>) -> Result<Json<Value>, ApiError> {
    let d = device(&app, &p)?;
    same_device(s.device_id.as_deref(), &d)?;
    if s.status.len() > 64 {
        return Err(ApiError::BadRequest("status is longer than 64 characters".into()));
    }
    let (id, st, ts, details) = (d.id.clone(), s.status.clone(), ts_text(&s.timestamp), s.details.map(|v| v.to_string()));
    app.db
        .run(move |c| {
            c.execute(
                "INSERT INTO device_status (device_id, status, timestamp, details) VALUES (?1, ?2, ?3, ?4)",
                params![id, st, ts, details],
            )?;
            c.execute(
                "UPDATE devices SET status = ?1, last_seen = CURRENT_TIMESTAMP WHERE device_id = ?2",
                params![st, id],
            )
        })
        .await?;
    Ok(Json(json!({"status": "success", "message": "Status updated"})))
}

pub async fn config(State(app): State<AppState>, p: Principal, Path(id): Path<String>) -> Result<Json<Value>, ApiError> {
    let d = device(&app, &p)?;
    if id != d.id {
        return Err(ApiError::Forbidden("Access denied: Device ID mismatch.".into()));
    }
    let row: Option<String> = app
        .db
        .run(move |c| {
            c.query_row("SELECT config FROM device_config WHERE device_id = ?1", params![id], |r| r.get(0)).optional()
        })
        .await?;
    let config = match row {
        Some(text) => serde_json::from_str(&text).map_err(|e| ApiError::Internal(format!("stored config: {e}")))?,
        None => default_config(),
    };
    Ok(Json(json!({"device_id": d.id, "config": config})))
}

pub async fn admin_devices(State(app): State<AppState>, p: Principal) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    let devices = app
        .db
        .run(|c| {
            let mut q = c.prepare(
                "SELECT device_id, first_seen, last_seen, status, ip_address, device_info FROM devices ORDER BY last_seen DESC",
            )?;
            let rows = q.query_map([], |r| {
                let info: Option<String> = r.get(5)?;
                Ok(json!({
                    "device_id": r.get::<_, String>(0)?,
                    "first_seen": r.get::<_, Option<String>>(1)?,
                    "last_seen": r.get::<_, Option<String>>(2)?,
                    "status": r.get::<_, Option<String>>(3)?,
                    "ip_address": r.get::<_, Option<String>>(4)?,
                    "certificate": info.and_then(|i| serde_json::from_str::<Value>(&i).ok()),
                }))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    Ok(Json(json!({"devices": devices})))
}

#[derive(Deserialize)]
pub struct Limit {
    limit: Option<u32>,
}

pub async fn admin_telemetry(
    State(app): State<AppState>,
    p: Principal,
    Path(id): Path<String>,
    Query(q): Query<Limit>,
) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    let limit = q.limit.unwrap_or(100).clamp(1, 10_000);
    let id2 = id.clone();
    let rows = app
        .db
        .run(move |c| {
            let mut q = c.prepare(
                "SELECT timestamp, data, received_at FROM telemetry WHERE device_id = ?1 ORDER BY received_at DESC, id DESC LIMIT ?2",
            )?;
            let rows = q.query_map(params![id2, limit], |r| {
                let data: String = r.get(1)?;
                Ok(json!({
                    "timestamp": r.get::<_, Option<String>>(0)?,
                    "data": serde_json::from_str::<Value>(&data).unwrap_or(Value::String(data)),
                    "received_at": r.get::<_, Option<String>>(2)?,
                }))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()
        })
        .await?;
    Ok(Json(json!({"device_id": id, "telemetry": rows})))
}
