//! Serves the Leptos UI: SSR routes, server functions (`/ui-fn/*`) and the compiled site
//! (`/pkg/*`, assets) from `ui_site_root` (built by `cargo leptos build`).

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use ferroacs_ui::app::{App, shell};
use ferroacs_ui::server::LoginProvider;
use leptos::config::LeptosOptions;
use leptos_axum::{LeptosRoutes, generate_route_list};
use tower_http_lite::serve_site;

use crate::app::AppState;
use crate::oidc::Providers;

pub fn mount(r: Router<AppState>, state: &AppState) -> Router<AppState> {
    let opts: LeptosOptions = state.leptos.clone();
    let routes = generate_route_list(App);
    let o2 = opts.clone();
    let pool = state.pool.clone();
    let ctx = ferroacs_ui::server::Ctx {
        pool: pool.clone(),
        secure_cookies: state.config.secure_cookies(),
        providers: state
            .config
            .oidc
            .as_ref()
            .map(crate::oidc::OidcConfig::provider_infos)
            .unwrap_or_default()
            .into(),
        oidc: state.oidc.as_ref().map(|providers| {
            let oidc: Arc<dyn ferroacs_ui::server::Oidc> = Arc::new(UiOidc {
                providers: Arc::clone(providers),
                public_url: state.config.oidc_public_url().to_owned(),
            });
            oidc
        }),
    };
    let page_ctx = ctx.clone();
    r.leptos_routes_with_context(
        state,
        routes,
        move || leptos::context::provide_context(page_ctx.clone()),
        move || shell(o2.clone()),
    )
    .route(
        "/ui-fn/{*fn_name}",
        axum::routing::post(move |req: axum::extract::Request| {
            let ctx = ctx.clone();
            async move {
                leptos_axum::handle_server_fns_with_context(
                    move || leptos::context::provide_context(ctx.clone()),
                    req,
                )
                .await
            }
        }),
    )
    .fallback(serve_site(opts.site_root.to_string()))
}

/// What the UI asks of the OIDC providers.
struct UiOidc {
    providers: Arc<Providers>,
    public_url: String,
}

impl ferroacs_ui::server::Oidc for UiOidc {
    fn login_providers(&self) -> Vec<LoginProvider> {
        self.providers
            .iter()
            .filter(|p| p.config.ui.is_some())
            .map(|p| LoginProvider {
                id: p.id.to_string(),
                display_name: p.config.display_name.clone(),
                available: p.cache.status().up,
            })
            .collect()
    }

    fn logout_url(
        &self,
        issuer: String,
        id_token: String,
    ) -> Pin<Box<dyn Future<Output = Option<String>> + Send>> {
        let (providers, public_url) = (Arc::clone(&self.providers), self.public_url.clone());
        Box::pin(async move {
            crate::oidc::login::logout_url(&providers, &issuer, &id_token, &public_url).await
        })
    }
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
