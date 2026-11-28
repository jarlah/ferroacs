//! ferroacs web UI. Rendered on the server (`ssr`) and hydrated in the browser (`hydrate`);
//! data comes from server functions that call `ferroacs-storage` with the caller's identity.

pub mod app;
pub mod server;

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(app::App);
}
