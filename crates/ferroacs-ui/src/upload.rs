//! Browser-side file upload to `/api/v1/unit-types/{id}/files` (the session cookie authenticates).

#[cfg(feature = "hydrate")]
pub async fn upload(
    unit_type: i64,
    file: web_sys::File,
    kind: &str,
    version: &str,
) -> Result<(), String> {
    use wasm_bindgen::JsCast;
    use wasm_bindgen_futures::JsFuture;
    let enc = |s: &str| {
        js_sys::encode_uri_component(s)
            .as_string()
            .unwrap_or_default()
    };
    let mut url = format!(
        "/api/v1/unit-types/{unit_type}/files?name={}&kind={}",
        enc(&file.name()),
        enc(kind)
    );
    if !version.trim().is_empty() {
        url = format!("{url}&version={}", enc(version.trim()));
    }
    let init = web_sys::RequestInit::new();
    init.set_method("POST");
    init.set_body(&file);
    let req = web_sys::Request::new_with_str_and_init(&url, &init).map_err(|e| format!("{e:?}"))?;
    let win = web_sys::window().ok_or("no window")?;
    let resp: web_sys::Response = JsFuture::from(win.fetch_with_request(&req))
        .await
        .map_err(|e| format!("{e:?}"))?
        .dyn_into()
        .map_err(|_| "bad response")?;
    if resp.ok() {
        return Ok(());
    }
    let text = JsFuture::from(resp.text().map_err(|e| format!("{e:?}"))?)
        .await
        .ok()
        .and_then(|t| t.as_string())
        .unwrap_or_default();
    Err(format!("Upload failed ({}): {text}", resp.status()))
}
