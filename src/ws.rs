//! The server half of a WebSocket handshake (RFC 6455), by hand: axum's own
//! needs a newer tokio-tungstenite than this build has.

use crate::app::ApiError;
use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::Response;
use hyper_util::rt::TokioIo;
use std::future::Future;
use tokio_tungstenite::tungstenite::handshake::derive_accept_key;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::WebSocketStream;

pub type Ws = WebSocketStream<TokioIo<hyper::upgrade::Upgraded>>;

pub const MAX_MESSAGE: usize = 1 << 20;

fn has_token(h: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    h.get_all(name)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

pub fn config() -> WebSocketConfig {
    WebSocketConfig { max_message_size: Some(MAX_MESSAGE), max_frame_size: Some(MAX_MESSAGE), ..Default::default() }
}

/// Answers the handshake (101) and runs `on` with the socket once the
/// connection has switched.
pub fn upgrade<F, Fut>(mut req: Request, on: F) -> Result<Response, ApiError>
where
    F: FnOnce(Ws) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let h = req.headers();
    if !has_token(h, header::CONNECTION, "upgrade") || !has_token(h, header::UPGRADE, "websocket") {
        return Err(ApiError::BadRequest("this is a WebSocket endpoint".into()));
    }
    if h.get(header::SEC_WEBSOCKET_VERSION).and_then(|v| v.to_str().ok()) != Some("13") {
        return Err(ApiError::BadRequest("Sec-WebSocket-Version must be 13".into()));
    }
    let key = h
        .get(header::SEC_WEBSOCKET_KEY)
        .ok_or_else(|| ApiError::BadRequest("no Sec-WebSocket-Key".into()))?;
    let accept = derive_accept_key(key.as_bytes());
    let on_upgrade = req
        .extensions_mut()
        .remove::<hyper::upgrade::OnUpgrade>()
        .ok_or_else(|| ApiError::BadRequest("this connection cannot be upgraded (HTTP/2?)".into()))?;
    tokio::spawn(async move {
        match on_upgrade.await {
            Ok(up) => {
                let ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, Some(config())).await;
                on(ws).await;
            }
            Err(e) => tracing::debug!("WebSocket upgrade: {e}"),
        }
    });
    Ok(Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "upgrade")
        .header(header::UPGRADE, "websocket")
        .header(header::SEC_WEBSOCKET_ACCEPT, accept)
        .body(Body::empty())
        .unwrap())
}
