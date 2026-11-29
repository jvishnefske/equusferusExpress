//! rosbridge v2 for browsers, terminated here: each JSON operation a client
//! sends is read, checked against the policy and recorded before it goes on
//! to rosbridge_server (one upstream connection per client, so rosbridge's
//! own per-connection bookkeeping still holds). A refused operation is
//! answered with a rosbridge `status` error and goes no further.
//!
//! | op                                  | policy                          |
//! |-------------------------------------|---------------------------------|
//! | advertise, publish                  | `ros_publish` on `topic`        |
//! | subscribe                           | `ros_subscribe` on `topic`      |
//! | call_service                        | `ros_call` on `service`         |
//! | send_action_goal, cancel_action_goal| `ros_call` on `action`          |
//! | advertise_service                   | `ros_serve` on `service`        |
//! | service_response                    | a service this client advertised |
//! | unadvertise, unsubscribe, unadvertise_service, set_level | allowed |
//!
//! Anything this server cannot read whole is refused: binary frames (CBOR
//! or BSON from the client), `fragment`, `png`, and rosauth's `auth` (the
//! caller is already authenticated here). Messages from rosbridge to the
//! client pass through: they answer what was allowed.

use crate::app::{ApiError, AppState, Stats};
use crate::identity::Principal;
use crate::policy::{ros_resource, Action};
use crate::ws::{self, Ws};
use axum::extract::{Request, State};
use axum::response::Response;
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::collections::HashSet;
use tokio_tungstenite::tungstenite::Message;

pub async fn handler(State(app): State<AppState>, p: Principal, req: Request) -> Result<Response, ApiError> {
    if matches!(p, Principal::Anonymous) {
        return Err(ApiError::Unauthenticated);
    }
    let url = app
        .cfg
        .rosbridge
        .clone()
        .ok_or_else(|| ApiError::Unavailable("no rosbridge configured".into()))?;
    tracing::info!(who = %p.label(), "ros websocket");
    ws::upgrade(req, move |ws| run(app, p, url, ws))
}

fn status_error(id: Option<&Value>, msg: &str) -> Message {
    let mut v = json!({"op": "status", "level": "error", "msg": msg});
    if let Some(id) = id {
        v["id"] = id.clone();
    }
    Message::Text(v.to_string())
}

/// The policy's word on one client operation; Err is the refusal message.
pub fn decide(app: &AppState, p: &Principal, v: &Value, served: &mut HashSet<String>) -> Result<(), String> {
    let op = v.get("op").and_then(Value::as_str).ok_or("no \"op\"")?;
    let name = |field: &str| {
        v.get(field)
            .and_then(Value::as_str)
            .and_then(ros_resource)
            .ok_or_else(|| format!("{op}: missing or invalid \"{field}\""))
    };
    let check = |a: Action, r: String| app.check(p, a, &r).map_err(|e| match e {
        ApiError::Forbidden(m) => m,
        other => format!("{other:?}"),
    });
    match op {
        "advertise" | "publish" => check(Action::RosPublish, name("topic")?),
        "subscribe" => check(Action::RosSubscribe, name("topic")?),
        "call_service" => check(Action::RosCall, name("service")?),
        "send_action_goal" | "cancel_action_goal" => check(Action::RosCall, name("action")?),
        "advertise_service" => {
            let s = name("service")?;
            check(Action::RosServe, s.clone())?;
            served.insert(s);
            Ok(())
        }
        "service_response" => {
            let s = name("service")?;
            if served.contains(&s) {
                Ok(())
            } else {
                Err(format!("service_response for {s}, which this connection did not advertise"))
            }
        }
        "unadvertise_service" => {
            if let Ok(s) = name("service") {
                served.remove(&s);
            }
            Ok(())
        }
        "unadvertise" | "unsubscribe" | "set_level" => Ok(()),
        "fragment" | "png" => Err(format!("{op} is not offered: operations must arrive whole, as JSON")),
        "auth" => Err("auth is not offered: this connection is already authenticated".into()),
        other => Err(format!("op {other:?} is not offered")),
    }
}

async fn run(app: AppState, p: Principal, url: url::Url, client: Ws) {
    let (mut c_tx, mut c_rx) = client.split();
    let upstream = match tokio_tungstenite::connect_async(url.as_str()).await {
        Ok((u, _)) => u,
        Err(e) => {
            tracing::warn!("rosbridge {url}: {e}");
            let _ = c_tx.send(status_error(None, "rosbridge is not reachable")).await;
            let _ = c_tx.close().await;
            return;
        }
    };
    Stats::up(&app.stats.ros_open);
    let (mut u_tx, mut u_rx) = upstream.split();
    let (to_client, mut to_client_rx) = tokio::sync::mpsc::channel::<Message>(256);

    let writer = tokio::spawn(async move {
        while let Some(m) = to_client_rx.recv().await {
            if c_tx.send(m).await.is_err() {
                break;
            }
        }
        let _ = c_tx.close().await;
    });
    let mut down = {
        let to_client = to_client.clone();
        tokio::spawn(async move {
            while let Some(Ok(m)) = u_rx.next().await {
                match m {
                    Message::Text(_) | Message::Binary(_) => {
                        if to_client.send(m).await.is_err() {
                            break;
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        })
    };

    let mut served = HashSet::new();
    loop {
        tokio::select! {
            msg = c_rx.next() => {
                let Some(Ok(msg)) = msg else { break };
                match msg {
                    Message::Text(t) => {
                        let v: Value = match serde_json::from_str(&t) {
                            Ok(v) => v,
                            Err(_) => {
                                let _ = to_client.send(status_error(None, "not JSON")).await;
                                continue;
                            }
                        };
                        match decide(&app, &p, &v, &mut served) {
                            Ok(()) => {
                                if u_tx.send(Message::Text(t)).await.is_err() {
                                    break;
                                }
                            }
                            Err(why) => {
                                let _ = to_client.send(status_error(v.get("id"), &why)).await;
                            }
                        }
                    }
                    Message::Binary(_) => {
                        let _ = to_client.send(status_error(None, "binary frames are not offered: send JSON")).await;
                    }
                    Message::Ping(d) => {
                        let _ = to_client.send(Message::Pong(d)).await;
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
            _ = to_client.closed() => break,
            _ = &mut down => break, // rosbridge hung up
        }
    }
    let _ = u_tx.close().await;
    down.abort();
    drop(to_client);
    let _ = writer.await;
    Stats::down(&app.stats.ros_open);
}
