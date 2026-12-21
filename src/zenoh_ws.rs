//! Zenoh for browsers, terminated here: the WebSocket carries JSON
//! operations, each one checked against the policy and recorded, and this
//! server's own Zenoh session (a client of zenohd) carries them out. Nothing
//! a browser sends reaches zenohd unread.
//!
//! Client to server (one JSON object per text frame):
//!
//! ```json
//! {"op":"put","key":"demo/a","value":"21.5"}                      // "encoding":"base64" for bytes
//! {"op":"delete","key":"demo/a"}
//! {"op":"subscribe","id":1,"key":"demo/**"}
//! {"op":"unsubscribe","id":1}
//! {"op":"get","id":2,"key":"demo/**","timeout_ms":2000}
//! ```
//!
//! Server to client:
//!
//! ```json
//! {"op":"ok","id":1}
//! {"op":"sample","id":1,"key":"demo/a","kind":"put","value":"21.5","encoding":"text"}
//! {"op":"reply","id":2,"key":"demo/a","value":"21.5","encoding":"text"}
//! {"op":"done","id":2}
//! {"op":"error","id":2,"error":"forbidden","message":"..."}
//! ```
//!
//! `put` and `delete` may carry an `id` to be answered `ok`. Values are text
//! when they are UTF-8, else base64 (`"encoding":"base64"`). A reply from a
//! queryable is passed on only if the caller may read its key too.

use crate::app::{ApiError, AppState, Caller, Stats};
use crate::identity::Principal;
use crate::policy::Action;
use crate::ws::{self, Ws};
use axum::extract::{Request, State};
use axum::response::Response;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use zenoh::key_expr::KeyExpr;
use zenoh::sample::SampleKind;

const MAX_SUBSCRIPTIONS: usize = 64;
const OUT_QUEUE: usize = 256;
const MAX_GET_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase")]
enum Req {
    Put { id: Option<u64>, key: String, value: String, encoding: Option<String> },
    Delete { id: Option<u64>, key: String },
    Subscribe { id: u64, key: String },
    Unsubscribe { id: u64 },
    Get { id: u64, key: String, timeout_ms: Option<u64> },
}

pub async fn handler(State(app): State<AppState>, Caller(p): Caller, req: Request) -> Result<Response, ApiError> {
    if matches!(p, Principal::Anonymous) {
        return Err(ApiError::Unauthenticated);
    }
    let session = app.zenoh.get().cloned().ok_or_else(|| ApiError::Unavailable("not connected to zenohd".into()))?;
    tracing::info!(who = %p.label(), "zenoh websocket");
    ws::upgrade(req, move |ws| run(app, p, session, ws))
}

fn value_json(bytes: &[u8]) -> (Value, &'static str) {
    match std::str::from_utf8(bytes) {
        Ok(s) => (json!(s), "text"),
        Err(_) => (json!(STANDARD.encode(bytes)), "base64"),
    }
}

fn err(id: Option<u64>, error: &str, message: impl std::fmt::Display) -> Message {
    Message::Text(json!({"op": "error", "id": id, "error": error, "message": message.to_string()}).to_string())
}

fn key(s: &str) -> Result<KeyExpr<'static>, String> {
    KeyExpr::try_from(s.to_string()).map_err(|e| format!("{s:?} is not a key expression: {e}"))
}

async fn run(app: AppState, p: Principal, session: zenoh::Session, ws: Ws) {
    Stats::up(&app.stats.zenoh_open);
    let (mut sink, mut stream) = ws.split();
    let (out, mut out_rx) = mpsc::channel::<Message>(OUT_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(m) = out_rx.recv().await {
            if sink.send(m).await.is_err() {
                break;
            }
        }
        let _ = sink.close().await;
    });
    let mut subs: HashMap<u64, zenoh::pubsub::Subscriber<()>> = HashMap::new();

    while let Some(msg) = stream.next().await {
        let text = match msg {
            Ok(Message::Text(t)) => t,
            Ok(Message::Ping(d)) => {
                let _ = out.send(Message::Pong(d)).await;
                continue;
            }
            Ok(Message::Close(_)) | Err(_) => break,
            Ok(Message::Binary(_)) => {
                let _ = out.send(err(None, "bad_request", "send JSON text frames")).await;
                continue;
            }
            Ok(_) => continue,
        };
        let req: Req = match serde_json::from_str(&text) {
            Ok(r) => r,
            Err(e) => {
                let _ = out.send(err(None, "bad_request", e)).await;
                continue;
            }
        };
        let reply = handle(&app, &p, &session, &out, &mut subs, req).await;
        if let Some(m) = reply {
            if out.send(m).await.is_err() {
                break;
            }
        }
    }
    drop(subs); // undeclares every subscriber
    drop(out);
    let _ = writer.await;
    Stats::down(&app.stats.zenoh_open);
}

fn ok(id: u64) -> Message {
    Message::Text(json!({"op": "ok", "id": id}).to_string())
}

/// A key without wildcards, for a write; the error is the reply to send.
fn plain_key(id: Option<u64>, k: &str, verb: &str) -> Result<KeyExpr<'static>, Message> {
    match key(k) {
        Ok(ke) if !ke.as_str().contains('*') => Ok(ke),
        Ok(_) => Err(err(id, "bad_request", format!("{verb} needs a key without wildcards"))),
        Err(e) => Err(err(id, "bad_request", e)),
    }
}

/// Maps a policy refusal to the reply to send.
fn denied(id: Option<u64>, e: ApiError) -> Message {
    match e {
        ApiError::Forbidden(m) => err(id, "forbidden", m),
        other => err(id, "error", format!("{other:?}")),
    }
}

/// The bytes of a put, decoded as its encoding says.
fn put_bytes(id: Option<u64>, value: String, encoding: Option<&str>) -> Result<Vec<u8>, Message> {
    match encoding {
        None | Some("text") => Ok(value.into_bytes()),
        Some("base64") => STANDARD.decode(value).map_err(|_| err(id, "bad_request", "value is not base64")),
        Some(o) => Err(err(id, "bad_request", format!("encoding {o:?}: text or base64"))),
    }
}

async fn handle_put(
    app: &AppState,
    p: &Principal,
    session: &zenoh::Session,
    (id, k, value, encoding): (Option<u64>, String, String, Option<String>),
) -> Option<Message> {
    let ke = match plain_key(id, &k, "put") {
        Ok(ke) => ke,
        Err(m) => return Some(m),
    };
    if let Err(e) = app.check(p, Action::ZenohPut, ke.as_str()) {
        return Some(denied(id, e));
    }
    let bytes = match put_bytes(id, value, encoding.as_deref()) {
        Ok(b) => b,
        Err(m) => return Some(m),
    };
    match session.put(&ke, bytes).await {
        Ok(()) => id.map(ok),
        Err(e) => Some(err(id, "zenoh", e)),
    }
}

async fn handle_delete(app: &AppState, p: &Principal, session: &zenoh::Session, id: Option<u64>, k: &str) -> Option<Message> {
    let ke = match plain_key(id, k, "delete") {
        Ok(ke) => ke,
        Err(m) => return Some(m),
    };
    if let Err(e) = app.check(p, Action::ZenohPut, ke.as_str()) {
        return Some(denied(id, e));
    }
    match session.delete(&ke).await {
        Ok(()) => id.map(ok),
        Err(e) => Some(err(id, "zenoh", e)),
    }
}

/// What a subscriber's callback does with one sample: re-check its own key
/// against the policy, then queue it for the socket.
fn forward_sample(app: &AppState, p: &Principal, tx: &mpsc::Sender<Message>, id: u64, sample: &zenoh::sample::Sample) {
    // The subscription was allowed; each sample's own key is
    // checked too, so no policy change or overlap leaks one.
    let k = sample.key_expr().as_str();
    if !app.policy.allows(p, Action::ZenohSub, k) {
        app.audit.record(p, Action::ZenohSub, k, false);
        return;
    }
    let (value, encoding) = value_json(&sample.payload().to_bytes());
    let kind = if sample.kind() == SampleKind::Delete { "delete" } else { "put" };
    let m = json!({"op": "sample", "id": id, "key": k, "kind": kind, "value": value, "encoding": encoding});
    if tx.try_send(Message::Text(m.to_string())).is_err() {
        app.stats.zenoh_dropped.fetch_add(1, Ordering::Relaxed);
    }
}

async fn handle_subscribe(
    app: &AppState,
    p: &Principal,
    session: &zenoh::Session,
    out: &mpsc::Sender<Message>,
    subs: &mut HashMap<u64, zenoh::pubsub::Subscriber<()>>,
    (id, k): (u64, &str),
) -> Message {
    if subs.contains_key(&id) {
        return err(Some(id), "bad_request", "that id is already subscribed");
    }
    if subs.len() >= MAX_SUBSCRIPTIONS {
        return err(Some(id), "bad_request", format!("at most {MAX_SUBSCRIPTIONS} subscriptions"));
    }
    let ke = match key(k) {
        Ok(ke) => ke,
        Err(e) => return err(Some(id), "bad_request", e),
    };
    if let Err(e) = app.check(p, Action::ZenohSub, ke.as_str()) {
        return denied(Some(id), e);
    }
    let (tx, app2, p2) = (out.clone(), app.clone(), p.clone());
    let sub = session.declare_subscriber(&ke).callback(move |sample| forward_sample(&app2, &p2, &tx, id, &sample)).await;
    match sub {
        Ok(s) => {
            subs.insert(id, s);
            ok(id)
        }
        Err(e) => err(Some(id), "zenoh", e),
    }
}

/// One reply (or error reply) from a get, as the JSON to send; `None` when
/// the policy hides it.
fn reply_json(app: &AppState, p: &Principal, id: u64, reply: &zenoh::query::Reply) -> Option<Value> {
    match reply.result() {
        Ok(sample) => {
            let k = sample.key_expr().as_str();
            if !app.policy.allows(p, Action::ZenohGet, k) {
                app.audit.record(p, Action::ZenohGet, k, false);
                return None;
            }
            let (value, encoding) = value_json(&sample.payload().to_bytes());
            Some(json!({"op": "reply", "id": id, "key": k, "value": value, "encoding": encoding}))
        }
        Err(e) => {
            let (value, encoding) = value_json(&e.payload().to_bytes());
            Some(json!({"op": "reply_error", "id": id, "value": value, "encoding": encoding}))
        }
    }
}

fn handle_get(
    app: &AppState,
    p: &Principal,
    session: &zenoh::Session,
    out: &mpsc::Sender<Message>,
    (id, k, timeout_ms): (u64, &str, Option<u64>),
) -> Option<Message> {
    let ke = match key(k) {
        Ok(ke) => ke,
        Err(e) => return Some(err(Some(id), "bad_request", e)),
    };
    if let Err(e) = app.check(p, Action::ZenohGet, ke.as_str()) {
        return Some(denied(Some(id), e));
    }
    let timeout = timeout_ms.map(Duration::from_millis).unwrap_or(Duration::from_secs(5)).min(MAX_GET_TIMEOUT);
    let (tx, app2, p2, session) = (out.clone(), app.clone(), p.clone(), session.clone());
    tokio::spawn(async move {
        let replies = match session.get(&ke).timeout(timeout).await {
            Ok(r) => r,
            Err(e) => {
                let _ = tx.send(err(Some(id), "zenoh", e)).await;
                return;
            }
        };
        while let Ok(reply) = replies.recv_async().await {
            let Some(m) = reply_json(&app2, &p2, id, &reply) else { continue };
            if tx.send(Message::Text(m.to_string())).await.is_err() {
                return;
            }
        }
        let _ = tx.send(Message::Text(json!({"op": "done", "id": id}).to_string())).await;
    });
    None
}

async fn handle(
    app: &AppState,
    p: &Principal,
    session: &zenoh::Session,
    out: &mpsc::Sender<Message>,
    subs: &mut HashMap<u64, zenoh::pubsub::Subscriber<()>>,
    req: Req,
) -> Option<Message> {
    match req {
        Req::Put { id, key: k, value, encoding } => handle_put(app, p, session, (id, k, value, encoding)).await,
        Req::Delete { id, key: k } => handle_delete(app, p, session, id, &k).await,
        Req::Subscribe { id, key: k } => Some(handle_subscribe(app, p, session, out, subs, (id, &k)).await),
        Req::Unsubscribe { id } => match subs.remove(&id) {
            Some(_) => Some(ok(id)),
            None => Some(err(Some(id), "bad_request", "no such subscription")),
        },
        Req::Get { id, key: k, timeout_ms } => handle_get(app, p, session, out, (id, &k, timeout_ms)),
    }
}
