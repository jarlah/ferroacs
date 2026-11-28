//! Serves the Leptos UI: SSR routes, server functions (`/ui-fn/*`) and the compiled site
//! (`/pkg/*`, assets) from `ui_site_root` (built by `cargo leptos build`).

use axum::Router;
use ferroacs_ui::app::{App, shell};
use leptos::config::LeptosOptions;
use leptos_axum::{LeptosRoutes, generate_route_list};
use tower_http_lite::serve_site;

use crate::app::AppState;

pub fn mount(r: Router<AppState>, state: &AppState) -> Router<AppState> {
    let opts: LeptosOptions = state.leptos.clone();
    let routes = generate_route_list(App);
    let o2 = opts.clone();
    let pool = state.pool.clone();
    let p2 = pool.clone();
    let secure_cookies = state.config.secure_cookies();
    r.leptos_routes_with_context(
        state,
        routes,
        move || {
            leptos::context::provide_context(ferroacs_ui::server::Ctx {
                pool: p2.clone(),
                secure_cookies,
            });
        },
        move || shell(o2.clone()),
    )
    .route(
        "/ui-fn/{*fn_name}",
        axum::routing::post(move |req: axum::extract::Request| {
            let pool = pool.clone();
            async move {
                leptos_axum::handle_server_fns_with_context(
                    move || {
                        leptos::context::provide_context(ferroacs_ui::server::Ctx {
                            pool: pool.clone(),
                            secure_cookies,
                        });
                    },
                    req,
                )
                .await
            }
        }),
    )
    .fallback(serve_site(opts.site_root.to_string()))
}

mod tower_http_lite {
    //! Static files from the site root, without pulling in tower-http.
    use axum::body::Body;
    use axum::http::{Request, Response, StatusCode, header};

    pub fn serve_site(root: String) -> axum::routing::MethodRouter<crate::app::AppState> {
        axum::routing::get(move |req: Request<Body>| {
            let root = root.clone();
            async move {
                let path = req.uri().path().trim_start_matches('/');
                if path
                    .split('/')
                    .any(|s| s == ".." || s.is_empty() && !path.is_empty())
                    || path.is_empty()
                {
                    return Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap_or_default();
                }
                let full = std::path::Path::new(&root).join(path);
                match tokio::fs::read(&full).await {
                    Ok(bytes) => {
                        let ct = match full.extension().and_then(|e| e.to_str()) {
                            Some("js") => "text/javascript",
                            Some("wasm") => "application/wasm",
                            Some("css") => "text/css",
                            Some("svg") => "image/svg+xml",
                            Some("png") => "image/png",
                            Some("ico") => "image/x-icon",
                            _ => "application/octet-stream",
                        };
                        Response::builder()
                            .header(header::CONTENT_TYPE, ct)
                            .body(Body::from(bytes))
                            .unwrap_or_default()
                    }
                    Err(_) => Response::builder()
                        .status(StatusCode::NOT_FOUND)
                        .body(Body::empty())
                        .unwrap_or_default(),
                }
            }
        })
    }
}
