//! `GET /files/{id}/{name}`: files referenced by Download RPCs (P-19).

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use ferroacs_model::ids::FileId;

use crate::app::AppState;

pub async fn download(
    State(state): State<AppState>,
    Path((id, name)): Path<(i64, String)>,
    headers: HeaderMap,
) -> Response {
    if state.config.cwmp.file_auth {
        match crate::cwmp::authenticate(&state, &headers, "GET").await {
            Ok(None) => {}
            Ok(Some(challenge)) => return challenge,
            Err(e) => {
                tracing::error!(error = %e, "file auth failed");
                return StatusCode::INTERNAL_SERVER_ERROR.into_response();
            }
        }
    }
    match ferroacs_storage::files::content(&state.pool, FileId(id), &name).await {
        Ok(Some(bytes)) => {
            let mut r = bytes.into_response();
            r.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            );
            r
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::error!(error = %e, "file read failed");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
