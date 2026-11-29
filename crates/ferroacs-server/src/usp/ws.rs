//! WebSocket MTP (TR-369 §11.4): agents connect to `/usp` with subprotocol `v1.usp`.

use axum::extract::State;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use futures_util::{SinkExt, StreamExt};
use tokio::sync::mpsc;

use crate::app::AppState;

pub async fn handler(
    State(state): State<AppState>,
    headers: HeaderMap,
    ws: WebSocketUpgrade,
) -> Response {
    let offered = headers
        .get_all("sec-websocket-protocol")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|p| p.trim() == "v1.usp");
    if !offered {
        return (StatusCode::BAD_REQUEST, "subprotocol v1.usp required").into_response();
    }
    ws.protocols(["v1.usp"])
        .on_upgrade(move |socket| connection(state, socket))
}

async fn connection(state: AppState, socket: WebSocket) {
    let number = match ferroacs_storage::usp::next_ws_connection(&state.pool).await {
        Ok(n) => n,
        Err(e) => {
            // Closing the socket makes the agent try again.
            tracing::warn!(error = %e, "USP WebSocket not accepted");
            return;
        }
    };
    let (mut sink, mut stream) = socket.split();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let writer = tokio::spawn(async move {
        while let Some(rec) = rx.recv().await {
            if sink.send(Message::Binary(rec.into())).await.is_err() {
                break;
            }
        }
    });
    let mut device = None;
    while let Some(Ok(msg)) = stream.next().await {
        match msg {
            Message::Binary(b) => {
                let via = super::Via::WebSocket {
                    connection: number,
                    tx: &tx,
                };
                match Box::pin(super::handle_record(&state, &b, via)).await {
                    Ok(Some(d)) => device = Some(d),
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(error = %format!("{e:#}"), "USP record handling failed");
                    }
                }
            }
            Message::Close(_) => break,
            Message::Text(_) | Message::Ping(_) | Message::Pong(_) => {}
        }
    }
    if let Some(d) = device {
        state.usp.ws_unregister(&d, &tx);
        if let Err(e) = ferroacs_storage::usp::release_ws_reply_to(&state.pool, &d, number).await {
            tracing::warn!(device = %d, error = %e, "USP reply route not released");
        }
        tracing::info!(device = %d, "USP WebSocket closed");
    }
    writer.abort();
}
