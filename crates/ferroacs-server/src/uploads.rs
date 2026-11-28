//! HTTP upload sink for CWMP `Upload` RPCs (`PUT`/`POST /uploads/{id}/{token}`).

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use serde_json::json;
use sha2::{Digest as _, Sha256};

use crate::app::AppState;

const MAX_INLINE_BYTES: usize = 64 * 1024;

/// `PUT` or `POST /uploads/{id}/{token}`: receives a file uploaded by a CPE in response to CWMP `Upload`.
pub async fn receive(
    State(state): State<AppState>,
    method: Method,
    Path((id, token)): Path<(i64, String)>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if state.config.cwmp.file_auth {
        match crate::cwmp::authenticate(&state, &headers, method.as_str()).await {
            Ok(Some(challenge)) => return challenge,
            Ok(None) => {}
            Err(e) => {
                tracing::error!(error = %format!("{e:#}"), "upload auth failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    let content_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");
    let sha256 = hex::encode(Sha256::digest(&body));
    let truncated = body.len() > MAX_INLINE_BYTES;
    let slice = if truncated {
        &body[..MAX_INLINE_BYTES]
    } else {
        &body[..]
    };
    let upload_meta = match std::str::from_utf8(slice) {
        Ok(text) => json!({
            "upload": {
                "size": body.len(),
                "sha256": sha256,
                "content_type": content_type,
                "truncated": truncated,
                "content": text,
            }
        }),
        Err(_) => json!({
            "upload": {
                "size": body.len(),
                "sha256": sha256,
                "content_type": content_type,
                "truncated": truncated,
                "content_base64": base64::engine::general_purpose::STANDARD.encode(slice),
            }
        }),
    };
    match ferroacs_storage::commands::record_upload(&state.pool, id, &token, &upload_meta).await {
        Ok(true) => StatusCode::OK.into_response(),
        Ok(false) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, command_id = id, "upload storage failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
