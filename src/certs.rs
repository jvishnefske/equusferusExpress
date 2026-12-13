//! Certificate requests from the page, and the signer's side of them.
//!
//! The owner makes a key and a request on their own machine and queues the
//! request here (`pending`). A signer that holds the CA key somewhere else
//! claims it (`signing`; only the claim hands out the request), signs it,
//! and posts the result (`issued` or `failed`). This server never sees a CA
//! key or a private key.
//!
//! Each request is signed at most once: it leaves `pending` before the
//! signer signs, and a request in `signing` is never put back by itself
//! (that could issue twice). The owner can cancel it after checking the
//! signer; a late result is then refused. A repeat of a result this server
//! already took is acknowledged, so a lost answer is harmless.
//!
//! The page's routes need the `admin` role and, to change anything, a
//! same-origin JSON request. The signer's routes need the `signer` role,
//! which the policy gives `service:signer` (the bearer of
//! EQUUS_SIGNER_TOKEN).

use crate::app::{no_store, AppState, Caller, Refusal};
use crate::enroll::{certificate_ok, csr_ok, json_object, MAX_BODY, MAX_CERT};
use crate::identity::Principal;
use crate::store::{now_rfc3339, uuid, CertRequest};
use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::{json, Value};

/// A device or identity name: 1 to 63 of `[a-z0-9-]`, starting with `[a-z0-9]`.
pub fn identity_ok(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_digit() || b[0].is_ascii_lowercase())
        && b.iter().all(|&c| c.is_ascii_digit() || c.is_ascii_lowercase() || c == b'-')
}

fn rid_ok(s: &str) -> bool {
    s.len() == 36 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b) || b == b'-')
}

/// The name a person's requests are recorded under: the verified email,
/// else the subject.
pub fn who(p: &Principal) -> String {
    match p {
        Principal::User(u) => u.email.clone().map(|e| e.to_lowercase()).unwrap_or_else(|| format!("user:{}", u.sub)),
        other => other.label(),
    }
}

/// A cross-site form cannot set this content type, and the session check
/// has already required this server's Origin.
pub fn json_request(headers: &HeaderMap) -> Result<(), Refusal> {
    let ct = headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
    if ct.starts_with("application/json") {
        Ok(())
    } else {
        Err(Refusal::new(StatusCode::FORBIDDEN, "bad origin or content type"))
    }
}

fn find<'a>(list: &'a mut [CertRequest], rid: Option<&str>) -> Result<&'a mut CertRequest, Refusal> {
    rid.filter(|r| rid_ok(r))
        .and_then(|rid| list.iter_mut().find(|r| r.rid == rid))
        .ok_or_else(|| Refusal::new(StatusCode::NOT_FOUND, "no request with that rid"))
}

// --- the page -----------------------------------------------------------------

pub async fn list(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    let list = app.requests.load()?;
    Ok(no_store(Value::Array(list.iter().rev().map(CertRequest::public).collect())))
}

pub async fn request(State(app): State<AppState>, Caller(p): Caller, headers: HeaderMap, body: Bytes) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    json_request(&headers)?;
    if body.len() > MAX_BODY {
        return Err(Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "bad body"));
    }
    let body = json_object(&body)?;
    let identity = body
        .get("identity")
        .and_then(Value::as_str)
        .filter(|i| identity_ok(i))
        .ok_or_else(|| Refusal::new(StatusCode::BAD_REQUEST, "identity must be lowercase letters, digits and dashes"))?;
    let csr = body
        .get("csr")
        .and_then(Value::as_str)
        .filter(|c| csr_ok(c))
        .ok_or_else(|| Refusal::new(StatusCode::BAD_REQUEST, "csr must be a PEM certificate request"))?;
    let who = who(&p);
    let rec = CertRequest {
        rid: uuid(),
        request_id: None,
        identity: identity.into(),
        profile: None,
        csr: Some(format!("{}\n", csr.trim())),
        requested_by: who.clone(),
        requested_at: now_rfc3339(),
        status: "pending".into(),
        claimed_at: None,
        serial: None,
        certificate: None,
        csr_sha256: None,
        error: None,
        note: None,
        completed_at: None,
        via: None,
    };
    let saved = rec.clone();
    app.requests.update(move |l| {
        if l.iter().any(|r| r.identity == rec.identity && r.open()) {
            return Err(Refusal::new(StatusCode::CONFLICT, "a request for this identity is already open (pending or signing)"));
        }
        l.push(rec);
        Ok(((), true))
    })?;
    app.journal.record(&who, "cert_requested", json!({"rid": saved.rid, "identity": saved.identity}));
    Ok((StatusCode::CREATED, [(header::CACHE_CONTROL, "no-store")], axum::Json(saved.public())).into_response())
}

/// The owner gives up on an open request. For `signing` the signer may
/// already have issued the certificate; the page asks the owner to check
/// there first.
pub async fn cancel(
    State(app): State<AppState>,
    Caller(p): Caller,
    Path(rid): Path<String>,
    headers: HeaderMap,
) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    json_request(&headers)?;
    let (r, was) = app.requests.update(|l| {
        let r = find(l, Some(&rid))?;
        if !r.open() {
            return Err(Refusal::new(StatusCode::CONFLICT, format!("the request is already {}", r.status)));
        }
        let was = std::mem::replace(&mut r.status, "failed".into());
        r.error = Some(if was == "signing" { "cancelled by the owner while signing" } else { "cancelled by the owner" }.into());
        r.completed_at = Some(now_rfc3339());
        Ok(((r.clone(), was), true))
    })?;
    app.journal.record(&who(&p), "cert_cancelled", json!({"rid": r.rid, "identity": r.identity, "was": was}));
    Ok(no_store(r.public()))
}

pub async fn download(State(app): State<AppState>, Caller(p): Caller, Path(rid): Path<String>) -> Result<Response, Refusal> {
    app.role(&p, "admin")?;
    let found = app.requests.load()?.into_iter().find(|r| rid_ok(&rid) && r.rid == rid && r.status == "issued");
    let (Some(r), true) = (&found, found.as_ref().is_some_and(|r| r.certificate.is_some())) else {
        return Err(Refusal::new(StatusCode::NOT_FOUND, "no issued certificate"));
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/x-pem-file".to_string()),
            (header::CONTENT_DISPOSITION, format!("attachment; filename=\"{}.crt\"", r.identity)),
            (header::CACHE_CONTROL, "no-store".to_string()),
        ],
        r.certificate.clone().unwrap_or_default(),
    )
        .into_response())
}

// --- the signer ---------------------------------------------------------------

/// What is waiting, without the requests themselves: the signer gets a
/// request from the claim, so it cannot sign without claiming.
pub async fn signer_pending(State(app): State<AppState>, Caller(p): Caller) -> Result<Response, Refusal> {
    app.role(&p, "signer")?;
    let list = app.requests.load()?;
    Ok(no_store(Value::Array(
        list.iter().filter(|r| r.status == "pending").map(|r| json!({"rid": r.rid, "identity": r.identity})).collect(),
    )))
}

pub async fn signer_claim(State(app): State<AppState>, Caller(p): Caller, body: Bytes) -> Result<Response, Refusal> {
    app.role(&p, "signer")?;
    let body = json_object(&body)?;
    let r = app.requests.update(|l| {
        let r = find(l, body.get("rid").and_then(Value::as_str))?;
        if r.status != "pending" {
            return Err(Refusal::new(StatusCode::CONFLICT, format!("the request is {}, not pending", r.status)));
        }
        r.status = "signing".into();
        r.claimed_at = Some(now_rfc3339());
        Ok((r.clone(), true))
    })?;
    app.journal.record("signer", "cert_claimed", json!({"rid": r.rid, "identity": r.identity}));
    Ok(no_store(json!({"rid": r.rid, "identity": r.identity, "csr": r.csr})))
}

pub async fn signer_result(State(app): State<AppState>, Caller(p): Caller, body: Bytes) -> Result<Response, Refusal> {
    app.role(&p, "signer")?;
    if body.len() > MAX_CERT + 4096 {
        return Err(Refusal::new(StatusCode::PAYLOAD_TOO_LARGE, "bad body"));
    }
    let body = json_object(&body)?;
    let status = body.get("status").and_then(Value::as_str).unwrap_or("");
    let serial = body.get("serial").and_then(Value::as_str);
    let (r, fresh) = app.requests.update(|l| {
        let r = find(l, body.get("rid").and_then(Value::as_str))?;
        if r.status != "signing" {
            // A repeat of a result already taken (the first answer was lost).
            let same = r.status == status && (status == "failed" || (status == "issued" && r.serial.as_deref() == serial));
            return if same {
                Ok(((r.clone(), false), false))
            } else {
                Err(Refusal::new(
                    StatusCode::CONFLICT,
                    format!("the request is {}; results are taken only for claimed (signing) requests", r.status),
                ))
            };
        }
        match status {
            "issued" => {
                let cert = body.get("certificate").and_then(Value::as_str).filter(|c| certificate_ok(c));
                let (Some(cert), Some(serial)) = (cert, serial.filter(|s| s.len() <= 128)) else {
                    return Err(Refusal::new(StatusCode::BAD_REQUEST, "issued results need certificate and serial"));
                };
                r.status = "issued".into();
                r.serial = Some(serial.into());
                r.certificate = Some(format!("{}\n", cert.trim()));
                // The signer issued and then something of its own failed:
                // the owner should look.
                if let Some(note) = body.get("note") {
                    let note = note.as_str().map(str::to_string).unwrap_or_else(|| note.to_string());
                    r.note = Some(note.chars().take(300).collect());
                }
            }
            "failed" => {
                r.status = "failed".into();
                let e = body.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()).unwrap_or("signing failed");
                r.error = Some(e.chars().take(300).collect());
            }
            _ => return Err(Refusal::new(StatusCode::BAD_REQUEST, "status must be issued or failed")),
        }
        r.completed_at = Some(now_rfc3339());
        Ok(((r.clone(), true), true))
    })?;
    if fresh {
        app.journal.record(
            "signer",
            &format!("cert_{}", r.status),
            json!({"rid": r.rid, "identity": r.identity, "serial": r.serial, "error": r.error, "note": r.note}),
        );
    }
    Ok(no_store(r.public()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identities_are_lowercase_names() {
        for ok in ["sensor-7", "a", "0x", &"a".repeat(63)] {
            assert!(identity_ok(ok), "{ok}");
        }
        for bad in ["", "-a", "Sensor", "a_b", "a.b", "a b", &"a".repeat(64)] {
            assert!(!identity_ok(bad), "{bad}");
        }
        assert!(rid_ok("0123abcd-0123-4abc-8abc-0123456789ab"));
        assert!(!rid_ok("../../etc/passwd-0123-4abc-8abc-01234567"));
    }
}
