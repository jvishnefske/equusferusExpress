//! The shared state, the error answer, and who a request is from.

use crate::config::Config;
use crate::devices::Db;
use crate::identity::{Device, Principal};
use crate::keys::KeyStore;
use crate::oidc::{Oidc, SESSION_COOKIE};
use crate::policy::{Action, Audit, Policy};
use axum::extract::FromRequestParts;
use axum::http::{header, request::Parts, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde_json::json;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

pub struct App {
    pub cfg: Config,
    pub policy: Policy,
    pub audit: Audit,
    pub oidc: Option<Oidc>,
    pub keys: Arc<KeyStore>,
    pub db: Db,
    /// Set once the background connect to zenohd succeeds.
    pub zenoh: std::sync::OnceLock<zenoh::Session>,
    pub stats: Stats,
    /// The device CA and, if configured, the trusted proxy (tls.rs).
    pub trust: crate::tls::Trust,
    /// Where SenML readings are exported (otlp.rs), if configured.
    pub otlp: Option<crate::otlp::Exporter>,
}

pub type AppState = Arc<App>;

#[derive(Default)]
pub struct Stats {
    pub zenoh_open: AtomicU64,
    pub ros_open: AtomicU64,
    pub zenoh_dropped: AtomicU64,
}

impl Stats {
    pub fn up(c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
    pub fn down(c: &AtomicU64) {
        c.fetch_sub(1, Ordering::Relaxed);
    }
    pub fn get(c: &AtomicU64) -> u64 {
        c.load(Ordering::Relaxed)
    }
}

/// What the TLS layer learned about a connection, put on each request.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    pub peer: SocketAddr,
    /// A device certificate on this connection.
    pub device: Option<Device>,
    /// This connection is the trusted proxy (its certificate's CN): its
    /// forwarded device certificates are read.
    pub proxy: Option<String>,
}

/// The client's address: the peer, or for the trusted proxy the address it
/// saw (the last X-Forwarded-For entry, the one the proxy itself added).
pub fn client_ip(conn: &ConnInfo, headers: &axum::http::HeaderMap) -> std::net::IpAddr {
    if conn.proxy.is_some() {
        let last = headers
            .get_all("x-forwarded-for")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .last()
            .and_then(|ip| ip.trim().parse().ok());
        if let Some(ip) = last {
            return ip;
        }
    }
    conn.peer.ip()
}

#[derive(Debug)]
pub enum ApiError {
    Unauthenticated,
    Forbidden(String),
    BadRequest(String),
    NotFound(String),
    Unavailable(String),
    Internal(String),
    /// A SubtleCrypto-style failure: DOMException name and message.
    Dom(StatusCode, &'static str, String),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, name, msg) = match self {
            ApiError::Unauthenticated => (StatusCode::UNAUTHORIZED, "unauthenticated", "sign in, or present a device certificate".into()),
            ApiError::Forbidden(m) => (StatusCode::FORBIDDEN, "forbidden", m),
            ApiError::BadRequest(m) => (StatusCode::BAD_REQUEST, "bad_request", m),
            ApiError::NotFound(m) => (StatusCode::NOT_FOUND, "not_found", m),
            ApiError::Unavailable(m) => (StatusCode::SERVICE_UNAVAILABLE, "unavailable", m),
            ApiError::Internal(m) => {
                tracing::error!("{m}");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal", "internal error (see the server log)".into())
            }
            ApiError::Dom(s, name, m) => (s, name, m),
        };
        let mut r = (status, Json(json!({"error": name, "message": msg}))).into_response();
        if status == StatusCode::UNAUTHORIZED {
            r.headers_mut().insert(header::WWW_AUTHENTICATE, header::HeaderValue::from_static("Bearer"));
        }
        r
    }
}

impl App {
    /// The policy's decision, recorded; an error when it is no.
    pub fn check(&self, p: &Principal, a: Action, resource: &str) -> Result<(), ApiError> {
        if matches!(p, Principal::Anonymous) && !self.policy.allows(p, a, resource) {
            self.audit.record(p, a, resource, false);
            return Err(ApiError::Unauthenticated);
        }
        let ok = self.policy.allows(p, a, resource);
        self.audit.record(p, a, resource, ok);
        if ok {
            Ok(())
        } else {
            Err(ApiError::Forbidden(format!("{} may not {a:?} {resource}", p.label())))
        }
    }

    pub fn role(&self, p: &Principal, role: &str) -> Result<(), ApiError> {
        self.check(p, Action::Role, role)
    }

    /// The scheme://host[:port] browsers send as Origin.
    fn origin(&self) -> Option<String> {
        self.cfg.public_url.as_ref().map(|u| u.origin().ascii_serialization())
    }
}

pub fn cookie(parts: &Parts, name: &str) -> Option<String> {
    parts.headers.get_all(header::COOKIE).iter().filter_map(|v| v.to_str().ok()).find_map(|c| {
        c.split(';').find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == name && !v.is_empty()).then(|| v.to_string())
        })
    })
}

pub fn session_cookie(parts: &Parts) -> Option<String> {
    cookie(parts, SESSION_COOKIE)
}

fn is_ws_upgrade(parts: &Parts) -> bool {
    parts
        .headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"))
}

/// A request a browser sent from a page that is not ours: it carries an
/// Origin, and that Origin is not this server's.
fn foreign_origin(parts: &Parts, app: &App) -> bool {
    let origin = parts.headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    origin.is_some() && origin.map(str::to_string) != app.origin()
}

/// Whether a request changes something or opens a socket: what a foreign
/// page must not do with credentials the browser adds by itself (a session
/// cookie, or a client certificate installed in the browser).
fn changes_state(parts: &Parts) -> bool {
    !matches!(parts.method, Method::GET | Method::HEAD) || is_ws_upgrade(parts)
}

impl FromRequestParts<AppState> for Principal {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, app: &AppState) -> Result<Self, ApiError> {
        // 1. A verified client certificate on this connection, or one the
        //    trusted proxy forwards (and only the trusted proxy).
        //    A browser sends an installed client certificate on its own, as it
        //    does a cookie, so a foreign page gets the same refusal.
        if let Some(conn) = parts.extensions.get::<ConnInfo>() {
            let has_device = conn.device.is_some()
                || (conn.proxy.is_some() && parts.headers.contains_key(crate::tls::FORWARDED_CERT));
            if has_device && changes_state(parts) && foreign_origin(parts, app) {
                return Err(ApiError::Forbidden("cross-origin request with a client certificate".into()));
            }
            if let Some(d) = &conn.device {
                return Ok(Principal::Device(d.clone()));
            }
            if let Some(proxy) = &conn.proxy {
                let mut values = parts.headers.get_all(crate::tls::FORWARDED_CERT).iter();
                if let Some(v) = values.next() {
                    if values.next().is_some() {
                        return Err(ApiError::BadRequest("more than one forwarded client certificate".into()));
                    }
                    let v = v.to_str().map_err(|_| ApiError::Unauthenticated)?;
                    return match crate::tls::forwarded_device(&app.trust, v) {
                        Ok(d) => Ok(Principal::Device(d)),
                        Err(e) => {
                            tracing::info!(%proxy, "forwarded certificate refused: {e}");
                            Err(ApiError::Unauthenticated)
                        }
                    };
                }
            }
        }
        let Some(oidc) = &app.oidc else { return Ok(Principal::Anonymous) };
        // 2. A bearer token.
        if let Some(auth) = parts.headers.get(header::AUTHORIZATION) {
            let auth = auth.to_str().map_err(|_| ApiError::Unauthenticated)?;
            let token = auth
                .strip_prefix("Bearer ")
                .or_else(|| auth.strip_prefix("bearer "))
                .ok_or(ApiError::Unauthenticated)?;
            return match oidc.bearer(token.trim()).await {
                Ok(u) => Ok(Principal::User(u)),
                Err(e) => {
                    tracing::info!("bearer token refused: {e}");
                    Err(ApiError::Unauthenticated)
                }
            };
        }
        // 3. A browser session, which must come from our own pages for
        //    anything that changes state and for WebSocket upgrades.
        if let Some(id) = session_cookie(parts) {
            if let Some(u) = oidc.session(&id) {
                let has_origin = parts.headers.contains_key(header::ORIGIN);
                // Changing state needs our Origin; any foreign one is refused.
                if (changes_state(parts) && !has_origin) || foreign_origin(parts, app) {
                    return Err(ApiError::Forbidden("cross-origin request with a session cookie".into()));
                }
                return Ok(Principal::User(u));
            }
        }
        Ok(Principal::Anonymous)
    }
}
