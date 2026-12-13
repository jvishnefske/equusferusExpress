//! The admin interface (a page and its JSON), the sign-in routes, health,
//! and the headers every answer carries.

use crate::app::{cookie, session_cookie, ApiError, AppState, Caller, Stats};
use crate::identity::Principal;
use crate::oidc::{LOGIN_COOKIE, SESSION_COOKIE};
use axum::extract::{Path, Query, Request, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::Json;
use serde::Deserialize;
use serde_json::{json, Value};
use std::time::{SystemTime, UNIX_EPOCH};

const ADMIN_HTML: &str = include_str!("../static/admin.html");
const ADMIN_JS: &str = include_str!("../static/admin.js");
const ADMIN_CSS: &str = include_str!("../static/admin.css");
const SUBTLE_JS: &str = include_str!("../static/subtle-remote.js");

pub async fn page(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, ApiError> {
    if matches!(p, Principal::Anonymous) && app.oidc.is_some() {
        return Ok(Redirect::to("/login?next=/admin").into_response());
    }
    app.role(&p, "admin")?;
    let mut r = Html(ADMIN_HTML).into_response();
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(r)
}

pub async fn asset(Path(name): Path<String>) -> Response {
    let (body, ty) = match name.as_str() {
        "admin.js" => (ADMIN_JS, "text/javascript; charset=utf-8"),
        "subtle-remote.js" => (SUBTLE_JS, "text/javascript; charset=utf-8"),
        "admin.css" => (ADMIN_CSS, "text/css; charset=utf-8"),
        _ => return StatusCode::NOT_FOUND.into_response(),
    };
    ([(header::CONTENT_TYPE, ty), (header::CACHE_CONTROL, "no-cache")], body).into_response()
}

pub async fn status(State(app): State<AppState>, Caller(p): Caller) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    let (grants, denies) = app.policy.summary();
    let s = &app.stats;
    Ok(Json(json!({
        "principal": p.label(),
        "status": {
            "zenohd": if app.zenoh.get().is_some() { "connected" } else if app.cfg.zenoh_connect.is_empty() { "not configured" } else { "connecting" },
            "zenoh websockets": Stats::get(&s.zenoh_open),
            "zenoh samples dropped (slow clients)": Stats::get(&s.zenoh_dropped),
            "rosbridge": app.cfg.rosbridge.as_ref().map(|u| u.to_string()).unwrap_or_else(|| "not configured".into()),
            "ros websockets": Stats::get(&s.ros_open),
            "key token": app.keys.token,
            "sensor export (OTLP)": match &app.otlp {
                Some(x) => format!(
                    "{}: {} sent, {} dropped, {} failed",
                    x.url,
                    x.stats.sent.load(std::sync::atomic::Ordering::Relaxed),
                    x.stats.dropped.load(std::sync::atomic::Ordering::Relaxed),
                    x.stats.failed.load(std::sync::atomic::Ordering::Relaxed)
                ),
                None => "off".into(),
            },
            "device certificates": if app.cfg.client_ca.is_some() { "accepted (mTLS)" } else { "not asked for" },
            "sign-in": app.oidc.as_ref().map(|o| o.discovery.issuer.clone()).unwrap_or_else(|| "off".into()),
            "policy": format!("{grants} grants, {denies} denies"),
        }
    })))
}

#[derive(Deserialize)]
pub struct Limit {
    limit: Option<usize>,
}

pub async fn audit(State(app): State<AppState>, Caller(p): Caller, Query(q): Query<Limit>) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    let (entries, allowed, denied) = app.audit.snapshot(q.limit.unwrap_or(200).min(1000));
    Ok(Json(json!({"entries": entries, "allowed": allowed, "denied": denied})))
}

/// The newest lines of the event journal (audit.log), newest first.
pub async fn journal(State(app): State<AppState>, Caller(p): Caller, Query(q): Query<Limit>) -> Result<Json<Value>, ApiError> {
    app.role(&p, "admin")?;
    Ok(Json(json!({"entries": app.journal.recent(q.limit.unwrap_or(200).min(500))})))
}

// --- sign-in ---------------------------------------------------------------

#[derive(Deserialize)]
pub struct Next {
    next: Option<String>,
}

pub async fn login(State(app): State<AppState>, Query(q): Query<Next>) -> Result<Response, ApiError> {
    let oidc = app.oidc.as_ref().ok_or_else(|| ApiError::NotFound("sign-in is not configured".into()))?;
    let (url, binding) = oidc.login_url(q.next.as_deref().unwrap_or("/admin")).map_err(ApiError::Unavailable)?;
    let mut r = Redirect::to(&url).into_response();
    let c = format!("{LOGIN_COOKIE}={binding}; Path=/auth; Max-Age=600; HttpOnly; Secure; SameSite=Lax");
    r.headers_mut().insert(header::SET_COOKIE, HeaderValue::from_str(&c).unwrap());
    Ok(r)
}

#[derive(Deserialize)]
pub struct Callback {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// A plain-text answer to a callback. Every callback outcome clears the
/// one-time login cookie.
fn login_page(status: u16, text: &str) -> Response {
    let mut r = (
        StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_REQUEST),
        [(header::CONTENT_TYPE, "text/plain; charset=utf-8"), (header::CACHE_CONTROL, "no-store")],
        format!("{text}\n"),
    )
        .into_response();
    clear_login_cookie(&mut r);
    r
}

fn clear_login_cookie(r: &mut Response) {
    r.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!("{LOGIN_COOKIE}=; Path=/auth; Max-Age=0; HttpOnly; Secure; SameSite=Lax")).unwrap(),
    );
}

pub async fn callback(State(app): State<AppState>, Query(q): Query<Callback>, req: Request) -> Result<Response, ApiError> {
    let binding = cookie(&req.into_parts().0, LOGIN_COOKIE);
    let oidc = app.oidc.as_ref().ok_or_else(|| ApiError::NotFound("sign-in is not configured".into()))?;
    if let Some(e) = &q.error {
        // The provider would not issue a code at all. With no code there is
        // nothing to exchange, so the state is not a gate here: a forged
        // error redirect shows this page and nothing else. Anyone can send
        // one, so it goes to the server log only, never the journal.
        let (status, text, code) = crate::oidc::provider_refusal(e);
        let matched = match oidc.login_matches(q.state.as_deref(), binding.as_deref()) {
            None => "missing",
            Some(true) => "matched",
            Some(false) => "did not match",
        };
        tracing::warn!("login refused by the identity provider: {code} (state {matched})");
        return Ok(login_page(status, &text));
    }
    let (Some(code), Some(state)) = (q.code, q.state) else {
        return Ok(login_page(400, "Invalid login state. Start again at /login."));
    };
    let (id, next, life, user) = match oidc.callback(&code, &state, binding.as_deref()).await {
        Ok(x) => x,
        Err(crate::oidc::LoginError::State(why)) => {
            tracing::info!("sign-in refused: {why}");
            return Ok(login_page(400, "Invalid login state. Start again at /login."));
        }
        Err(crate::oidc::LoginError::Exchange(why)) => {
            tracing::error!("sign-in failed: {why}");
            return Ok(login_page(502, "Could not complete login with the identity provider."));
        }
        Err(crate::oidc::LoginError::Token(why)) => {
            tracing::info!("sign-in refused: {why}");
            app.journal.record("unknown", "login_rejected", json!({"reason": why}));
            return Ok(login_page(403, "The sign-in provider returned an ID token that does not match this login."));
        }
    };
    let p = Principal::User(user);
    app.journal.record(&crate::certs::who(&p), "login", json!({}));
    let cookie = format!("{SESSION_COOKIE}={id}; Path=/; Max-Age={}; HttpOnly; Secure; SameSite=Lax", life.as_secs());
    let mut r = Redirect::to(&next).into_response();
    r.headers_mut().append(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap());
    clear_login_cookie(&mut r);
    Ok(r)
}

/// Signing out is a POST from this server's own page: a link, or a form on
/// another site, must not sign anyone out.
pub async fn logout(State(app): State<AppState>, req: Request) -> Response {
    let (parts, _) = req.into_parts();
    let origin = parts.headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()).map(str::to_string);
    if origin.is_none() || origin != app.origin() {
        return (StatusCode::FORBIDDEN, [(header::CONTENT_TYPE, "text/plain")], "bad origin\n").into_response();
    }
    if let Some(o) = &app.oidc {
        o.logout(session_cookie(&parts).as_deref());
    }
    let mut r = Redirect::to("/auth/signed-out").into_response();
    r.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&format!("{SESSION_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax")).unwrap(),
    );
    r
}

pub async fn logout_needs_post() -> Response {
    (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST"), (header::CONTENT_TYPE, "text/plain")], "use POST\n").into_response()
}

/// Where a browser lands after signing out here. The session at the
/// identity provider is a separate one; the page links to its sign-out
/// when the provider offers it.
pub async fn signed_out(State(app): State<AppState>) -> Html<String> {
    let provider = app
        .oidc
        .as_ref()
        .and_then(|o| o.provider_logout_url())
        .map(|u| format!("<p><a href=\"{}\">Sign out of the identity provider too</a></p>", u.replace('&', "&amp;").replace('"', "&quot;")))
        .unwrap_or_default();
    Html(format!(
        "<!doctype html><html lang=\"en\"><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <title>Signed out</title><link rel=\"stylesheet\" href=\"/static/admin.css\"><main><h1>Signed out</h1>\
         <p><a href=\"/login\">Sign in again</a></p>{provider}</main></html>"
    ))
}

pub async fn me(Caller(p): Caller) -> Json<Value> {
    Json(json!({"principal": p, "label": p.label()}))
}

// --- health and headers ----------------------------------------------------

/// UTC as RFC 3339 (seconds), from the Unix time.
pub fn rfc3339(secs: u64) -> String {
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Howard Hinnant's civil_from_days.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

pub async fn health() -> Json<Value> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    Json(json!({"status": "healthy", "timestamp": rfc3339(now)}))
}

pub async fn healthz() -> &'static str {
    "ok\n"
}

pub async fn root() -> Redirect {
    Redirect::to("/admin")
}

/// The content security policy: scripts and styles only from this server,
/// no framing of it, and frames in it only from the Grafana the page
/// embeds panels of (EQUUS_GRAFANA_URL), if any.
pub fn content_security_policy(grafana: Option<&url::Url>) -> String {
    let frames = grafana.map(|u| u.origin().ascii_serialization()).unwrap_or_else(|| "'none'".into());
    format!(
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-src {frames}; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    )
}

/// Headers on every answer: no framing, no sniffing, no referrer, scripts
/// only from this server, and HTTPS remembered.
pub fn security_headers(mut r: Response, csp: &HeaderValue) -> Response {
    let h = r.headers_mut();
    for (k, v) in [
        (header::STRICT_TRANSPORT_SECURITY, "max-age=31536000"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_FRAME_OPTIONS, "DENY"),
    ] {
        h.entry(k).or_insert(HeaderValue::from_static(v));
    }
    h.entry(header::CONTENT_SECURITY_POLICY).or_insert(csp.clone());
    r
}

#[cfg(test)]
mod tests {
    use super::rfc3339;

    #[test]
    fn rfc3339_from_unix_time() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_795_907_579), "2026-11-28T23:12:59Z");
    }
}
