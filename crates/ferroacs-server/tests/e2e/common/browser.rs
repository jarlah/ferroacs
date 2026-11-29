//! Just enough of a browser for the login flows: a cookie jar by host and path, and
//! redirects that the test follows itself.
use leptos::server_fn::ServerFn;
use reqwest::{Method, StatusCode, Url, header};
use serde_json::Value;

struct Cookie {
    host: String,
    path: String,
    name: String,
    value: String,
}

pub struct Browser {
    http: reqwest::Client,
    /// The ferroacs server.
    base: Url,
    jar: Vec<Cookie>,
}

impl Browser {
    pub fn new(base: &str) -> Self {
        Self {
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .unwrap(),
            base: Url::parse(base).unwrap(),
            jar: Vec::new(),
        }
    }

    /// A path on the ferroacs server, or a whole URL.
    pub fn url(&self, path_or_url: &str) -> Url {
        self.base.join(path_or_url).unwrap()
    }

    /// A request to a path on the ferroacs server, or to a whole URL; send it with
    /// [`Browser::send`].
    pub fn request(&self, method: Method, path_or_url: &str) -> reqwest::RequestBuilder {
        self.http.request(method, self.url(path_or_url))
    }

    pub async fn send(&mut self, request: reqwest::RequestBuilder) -> reqwest::Response {
        let mut request = request.build().unwrap();
        let (host, path) = (
            request.url().host_str().unwrap().to_owned(),
            request.url().path().to_owned(),
        );
        let jar: Vec<String> = self
            .jar
            .iter()
            .filter(|c| c.host == host && path.starts_with(&c.path))
            .map(|c| format!("{}={}", c.name, c.value))
            .collect();
        if !jar.is_empty() {
            request
                .headers_mut()
                .insert(header::COOKIE, jar.join("; ").parse().unwrap());
        }
        let response = self.http.execute(request).await.unwrap();
        for cookie in response.headers().get_all(header::SET_COOKIE) {
            let mut parts = cookie.to_str().unwrap().split(';').map(str::trim);
            let (name, value) = parts.next().unwrap().split_once('=').unwrap();
            let (mut cookie_path, mut expired) = ("/".to_owned(), false);
            for attribute in parts {
                let (key, v) = attribute.split_once('=').unwrap_or((attribute, ""));
                match key.to_ascii_lowercase().as_str() {
                    "path" => v.clone_into(&mut cookie_path),
                    "max-age" => expired = v == "0",
                    _ => {}
                }
            }
            self.jar
                .retain(|c| !(c.host == host && c.path == cookie_path && c.name == name));
            if !expired && !value.is_empty() {
                self.jar.push(Cookie {
                    host: host.clone(),
                    path: cookie_path,
                    name: name.into(),
                    value: value.into(),
                });
            }
        }
        response
    }

    pub async fn get(&mut self, path_or_url: &str) -> reqwest::Response {
        let request = self.request(Method::GET, path_or_url);
        self.send(request).await
    }

    /// The value of a cookie of the ferroacs server.
    pub fn cookie(&self, name: &str) -> Option<String> {
        let host = self.base.host_str().unwrap();
        self.jar
            .iter()
            .find(|c| c.host == host && c.name == name)
            .map(|c| c.value.clone())
    }

    /// Sets a cookie of the ferroacs server, as whoever holds a copy of it could.
    pub fn set_cookie(&mut self, name: &str, value: &str) {
        let host = self.base.host_str().unwrap().to_owned();
        let path = if name == "ferroacs_oidc" {
            "/auth/oidc"
        } else {
            "/"
        };
        self.jar.retain(|c| !(c.host == host && c.name == name));
        self.jar.push(Cookie {
            host,
            path: path.into(),
            name: name.into(),
            value: value.into(),
        });
    }

    /// The signed-in user, if any.
    pub async fn whoami(&mut self) -> Option<Value> {
        let r = self.get("/api/v1/whoami").await;
        match r.status() {
            StatusCode::OK => Some(r.json().await.unwrap()),
            StatusCode::UNAUTHORIZED => None,
            other => panic!("whoami: {other}"),
        }
    }

    /// Calls a UI server function; returns the status and body.
    pub async fn server_fn<F: ServerFn>(&mut self, form: &[(&str, &str)]) -> (StatusCode, String) {
        let body = form_urlencoded::Serializer::new(String::new())
            .extend_pairs(form)
            .finish();
        let request = self
            .request(Method::POST, F::PATH)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(body);
        let r = self.send(request).await;
        (r.status(), r.text().await.unwrap())
    }
}

/// Where a redirect goes.
pub fn location(r: &reqwest::Response) -> String {
    r.headers()[header::LOCATION].to_str().unwrap().to_owned()
}

/// A query parameter.
pub fn param(url: &Url, name: &str) -> String {
    url.query_pairs()
        .find(|(k, _)| k == name)
        .unwrap_or_else(|| panic!("no {name} in {url}"))
        .1
        .into_owned()
}

/// The sign-in page's address after a failed login.
pub fn login_error(code: &str) -> String {
    format!("/login?error={code}")
}
