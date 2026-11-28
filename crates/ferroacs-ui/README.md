# ferroacs-ui

The ferroacs web UI in Leptos 0.8: server-rendered by `ferroacs-server` (`ssr` feature) and hydrated in the browser (`hydrate`, wasm). Data comes from server functions under `/ui-fn/*`, which call `ferroacs-storage` with the logged-in user's scopes, so the UI and the API share types and permissions.

Build with `cargo leptos build --release` (output in `target/site`, served from `ui_site_root`); during development use `just dev` (`cargo leptos watch`).
