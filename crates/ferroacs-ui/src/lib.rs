//! ferroacs web UI. Rendered on the server (`ssr`) and hydrated in the browser (`hydrate`);
//! data comes from server functions that call `ferroacs-storage` with the caller's identity.

// Deeply nested view types exceed the default limit in release (wasm) builds.
#![recursion_limit = "512"]
// Leptos components take props by value and use `Default::default()` navigate options.
#![allow(clippy::needless_pass_by_value, clippy::default_trait_access)]
// The `#[server]` macro generates async client stubs without awaits.
#![allow(clippy::unused_async, clippy::unused_async_trait_impl)]

pub mod app;
pub mod components;
pub mod pages;
pub mod server;
pub mod upload;

#[cfg(feature = "hydrate")]
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn hydrate() {
    console_error_panic_hook::set_once();
    leptos::mount::hydrate_body(app::App);
}
