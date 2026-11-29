//! UI login against Keycloak (design/OIDC.md §10), with the realms in `docker/keycloak/`.
//! Skipped, with a notice, unless `FERROACS_E2E_KEYCLOAK_URL` is set (`just e2e-oidc`).
//!
//! Each test registers UI clients of its own, copied from the realm's `ferroacs-ui`, because
//! the test server listens on a random port.
use crate::common;
use crate::common::browser::{Browser, location, login_error, param};

use std::fmt::Write as _;

use ferroacs_model::ids::Username;
use ferroacs_server::admin::{AdminCommand, UserCommand};
use ferroacs_server::oidc::OidcConfig;
use ferroacs_storage::users::{self, OidcIdentity, Role, User};
use reqwest::{Method, StatusCode, Url, header};
use serde_json::{Value, json};
use sqlx::PgPool;

const CLIENT_SECRET: &str = "e2e-client-secret";

/// `(provider id, realm)`.
const STAFF: (&str, &str) = ("staff", "ferroacs");
const PARTNERS: (&str, &str) = ("partners", "partners");

/// The Keycloak admin API, and the clients a test made.
struct Keycloak {
    base: String,
    token: String,
    client_id: String,
    http: reqwest::Client,
}

impl Keycloak {
    /// `None`, with a notice, when no Keycloak is given.
    async fn connect() -> Option<Self> {
        let Ok(base) = std::env::var("FERROACS_E2E_KEYCLOAK_URL") else {
            eprintln!("skipped: FERROACS_E2E_KEYCLOAK_URL is not set");
            return None;
        };
        let base = base.trim_end_matches('/').to_owned();
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::Client::new();
        let form = "grant_type=password&client_id=admin-cli&username=admin&password=admin";
        let token: Value = http
            .post(format!(
                "{base}/realms/master/protocol/openid-connect/token"
            ))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(form)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        let client_id = format!(
            "ferroacs-e2e-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
        );
        Some(Self {
            token: token["access_token"].as_str().unwrap().into(),
            base,
            client_id,
            http,
        })
    }

    fn admin(&self, method: Method, path: &str) -> reqwest::RequestBuilder {
        self.http
            .request(method, format!("{}/admin/realms/{path}", self.base))
            .bearer_auth(&self.token)
    }

    async fn find(&self, path: &str) -> Value {
        let list: Value = self
            .admin(Method::GET, path)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        list[0].clone()
    }

    fn issuer(&self, realm: &str) -> String {
        format!("{}/realms/{realm}", self.base)
    }

    /// The identity of a realm user, as an operator would look it up to pre-provision them.
    async fn subject(&self, realm: &str, username: &str) -> String {
        let user = self
            .find(&format!("{realm}/users?username={username}&exact=true"))
            .await;
        user["id"].as_str().unwrap().into()
    }

    /// The `[oidc]` configuration for `providers`, each with `extra` lines of TOML, where
    /// `{p}` stands for the provider's table name.
    fn config(&self, providers: &[((&str, &str), &str)]) -> ferroacs_server::Config {
        let mut toml = String::new();
        for ((id, realm), extra) in providers {
            let _ = write!(
                toml,
                "[providers.{id}]\ndisplay_name = \"{id} login\"\nissuer = \"{}\"\n{}\n\
                 [providers.{id}.ui]\nclient_id = \"{}\"\n",
                self.issuer(realm),
                extra.replace("{p}", &format!("providers.{id}")),
                self.client_id,
            );
        }
        let mut oidc: OidcConfig = toml::from_str(&toml).unwrap();
        oidc.validate().unwrap();
        oidc.load_secrets(|_| Some(CLIENT_SECRET.into()));
        let mut config = common::config();
        config.oidc = Some(oidc);
        config
    }

    /// Starts a server and registers its redirect URIs at Keycloak.
    async fn serve(&self, pool: &PgPool, providers: &[((&str, &str), &str)]) -> common::TestServer {
        let server = common::start(pool.clone(), self.config(providers)).await;
        for ((id, realm), _) in providers {
            self.register(realm, id, &server.base).await;
        }
        server
    }

    /// Creates this test's client in `realm`, or points it at another server.
    async fn register(&self, realm: &str, provider: &str, base: &str) {
        let query = format!("{realm}/clients?clientId={}", self.client_id);
        let existing = self.find(&query).await;
        let mut client = if existing.is_null() {
            let mut template = self
                .find(&format!("{realm}/clients?clientId=ferroacs-ui"))
                .await;
            let map = template.as_object_mut().unwrap();
            map.remove("id");
            for mapper in map["protocolMappers"].as_array_mut().unwrap() {
                mapper.as_object_mut().unwrap().remove("id");
            }
            template
        } else {
            existing.clone()
        };
        client["clientId"] = json!(self.client_id);
        client["secret"] = json!(CLIENT_SECRET);
        client["redirectUris"] = json!([format!("{base}/auth/oidc/{provider}/callback")]);
        client["attributes"]["post.logout.redirect.uris"] = json!(format!("{base}/login"));
        let request = match existing["id"].as_str() {
            Some(id) => self.admin(Method::PUT, &format!("{realm}/clients/{id}")),
            None => self.admin(Method::POST, &format!("{realm}/clients")),
        };
        let r = request.json(&client).send().await.unwrap();
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }

    /// Removes this test's clients. A failed test leaves them in the development realm.
    async fn clean_up(&self) {
        for (_, realm) in [STAFF, PARTNERS] {
            let query = format!("{realm}/clients?clientId={}", self.client_id);
            if let Some(id) = self.find(&query).await["id"].as_str() {
                let path = format!("{realm}/clients/{id}");
                let _ = self.admin(Method::DELETE, &path).send().await;
            }
        }
    }
}

const ROLE_MAP: &str = r#"
    [{p}.role_map]
    admin = ["ferroacs-admins"]
    operator = ["ferroacs-operators"]
    read_only = ["ferroacs-readers"]
"#;

/// JIT with roles from the realm's groups.
fn jit() -> String {
    format!("{ROLE_MAP}\n[{{p}}.provisioning]\njit = true")
}

/// Whether Keycloak answered with its login form; returns where the form posts to.
fn login_form(page: &str) -> Option<Url> {
    let form = &page[page.find("id=\"kc-form-login\"")?..];
    let tag = &form[..form.find('>')?];
    let action = &tag[tag.find("action=\"")? + 8..];
    let action = &action[..action.find('"')?];
    Url::parse(&action.replace("&amp;", "&")).ok()
}

/// Starts a login and returns Keycloak's authorization URL.
async fn start_login(browser: &mut Browser, provider: &str) -> String {
    let r = browser
        .get(&format!("/auth/oidc/{provider}/login?return_to=/devices"))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    location(&r)
}

/// Signs in on Keycloak's login page and returns the callback URL it redirects to.
async fn authenticate(browser: &mut Browser, provider: &str, user: &str, password: &str) -> Url {
    let authorize = start_login(browser, provider).await;
    let page = browser.get(&authorize).await.text().await.unwrap();
    let action = login_form(&page).unwrap_or_else(|| panic!("no login form: {page}"));
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("username", user)
        .append_pair("password", password)
        .finish();
    let request = browser
        .request(Method::POST, action.as_str())
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    let r = browser.send(request).await;
    assert_eq!(r.status(), StatusCode::FOUND, "{user} was not accepted");
    Url::parse(&location(&r)).unwrap()
}

/// A whole login; returns where the callback sends the browser.
async fn sign_in(browser: &mut Browser, provider: &str, user: &str, password: &str) -> String {
    let callback = authenticate(browser, provider, user, password).await;
    let r = browser.get(callback.as_str()).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    location(&r)
}

async fn user(pool: &PgPool, name: &str) -> Option<(User, Option<OidcIdentity>)> {
    users::list_with_identities(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|(u, _)| u.username.as_str() == name)
}

async fn add_user(pool: &PgPool, name: &str) {
    users::insert(
        pool,
        users::NewUser {
            username: &Username::try_from(name).unwrap(),
            full_name: "",
            password_hash: None,
            role: Role::Operator,
            identity: None,
        },
    )
    .await
    .unwrap();
}

/// Sends a JSON request as the signed-in user.
async fn api(
    browser: &mut Browser,
    method: Method,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = browser
        .request(method, &format!("/api/v1{path}"))
        .json(&body);
    let r = browser.send(request).await;
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

/// Scenario 1.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn signs_in_to_the_ui(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let server = keycloak.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "alice", "alice").await,
        "/devices"
    );
    assert!(browser.cookie("ferroacs_ui").is_some());
    let who = browser.whoami().await.unwrap();
    assert_eq!(who["username"], "alice");
    assert_eq!(who["role"], "admin");
    assert_eq!(who["full_name"], "Alice Admin");
    for password in ["alice", "anything-else"] {
        let body = json!({"username": "alice", "password": password});
        let (status, _) = api(&mut browser, Method::POST, "/login", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    keycloak.clean_up().await;
}

/// Scenario 2.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maps_groups_to_roles(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let server = keycloak.serve(&pool, &[(STAFF, &jit())]).await;
    let browser = || Browser::new(&server.base);
    let (mut alice, mut oscar, mut rita, mut nora) = (browser(), browser(), browser(), browser());
    for (browser, name) in [
        (&mut alice, "alice"),
        (&mut oscar, "oscar"),
        (&mut rita, "rita"),
    ] {
        assert_eq!(sign_in(browser, "staff", name, name).await, "/devices");
    }
    assert_eq!(oscar.whoami().await.unwrap()["role"], "operator");
    assert_eq!(rita.whoami().await.unwrap()["role"], "read_only");
    assert_eq!(
        sign_in(&mut nora, "staff", "nora", "nora").await,
        login_error("no_role")
    );
    assert_eq!(nora.whoami().await, None);
    assert!(user(&pool, "nora").await.is_none());

    // With the same unit type granted, the operator may write and the reader may not.
    let body = json!({"name": "GW", "vendor": "Acme", "description": "", "protocol": "cwmp"});
    let (status, ut) = api(&mut alice, Method::POST, "/unit-types", body).await;
    assert_eq!(status, StatusCode::OK, "{ut}");
    let ut = ut["id"].as_i64().unwrap();
    let params = json!([{"path": "Device.WiFi.SSID.1.SSID", "ty": "string", "flags": "RW"}]);
    let (status, _) = api(
        &mut alice,
        Method::PUT,
        &format!("/unit-types/{ut}/params"),
        params,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (_, profiles) = api(
        &mut alice,
        Method::GET,
        &format!("/unit-types/{ut}/profiles"),
        Value::Null,
    )
    .await;
    let path = format!(
        "/profiles/{}/params/Device.WiFi.SSID.1.SSID",
        profiles[0]["id"]
    );
    for (browser, name, expected) in [
        (&mut oscar, "oscar", StatusCode::OK),
        (&mut rita, "rita", StatusCode::FORBIDDEN),
    ] {
        let id = user(&pool, name).await.unwrap().0.id;
        let scope = json!({"unit_type_id": ut, "profile_id": null});
        let permissions = format!("/users/{id}/permissions");
        let (status, v) = api(&mut alice, Method::POST, &permissions, scope).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let value = json!({"t": "string", "v": "x"});
        let (status, v) = api(browser, Method::PUT, &path, value).await;
        assert_eq!(status, expected, "{name}: {v}");
    }
    keycloak.clean_up().await;
}

/// Scenario 3.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn provisions_and_links_users(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    // An `admin` in the realm, as one that wants to take over the local one would be named.
    let admin = json!({
        "username": "admin", "enabled": true, "email": "admin@example.com",
        "emailVerified": true, "firstName": "Realm", "lastName": "Admin",
        "credentials": [{"type": "password", "value": "admin", "temporary": false}],
    });
    let r = keycloak
        .admin(Method::POST, "ferroacs/users")
        .json(&admin)
        .send()
        .await
        .unwrap();
    assert!(
        r.status().is_success() || r.status() == StatusCode::CONFLICT,
        "{}",
        r.status()
    );

    // jit = false.
    let server = keycloak.serve(&pool, &[(STAFF, "")]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "oscar", "oscar").await,
        login_error("not_provisioned")
    );
    // A pre-created user without a subject is not linked without link_by_username.
    add_user(&pool, "alice").await;
    add_user(&pool, "admin").await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "alice", "alice").await,
        login_error("not_provisioned")
    );
    assert_eq!(user(&pool, "alice").await.unwrap().1, None);

    // jit = true without a role map: default_role and no scopes.
    let extra = "[{p}.provisioning]\njit = true\ndefault_role = \"operator\"";
    let server = keycloak.serve(&pool, &[(STAFF, extra)]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "rita", "rita").await,
        "/devices"
    );
    let rita = user(&pool, "rita").await.unwrap().0;
    assert_eq!(rita.role, Role::Operator);
    assert_eq!(users::scopes(&pool, rita.id).await.unwrap().len(), 0);

    // link_by_username = true links alice, and never admin.
    let extra = "[{p}.provisioning]\nlink_by_username = true";
    let server = keycloak.serve(&pool, &[(STAFF, extra)]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "alice", "alice").await,
        "/devices"
    );
    let subject = keycloak.subject(STAFF.1, "alice").await;
    assert_eq!(
        user(&pool, "alice")
            .await
            .unwrap()
            .1
            .unwrap()
            .subject
            .as_str(),
        subject
    );
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "admin", "admin").await,
        login_error("not_provisioned")
    );
    assert_eq!(user(&pool, "admin").await.unwrap().1, None);

    // `user create --oidc-subject` links directly.
    let command = AdminCommand::User(UserCommand::Create {
        username: Username::try_from("oscar").unwrap(),
        role: Role::ReadOnly,
        full_name: String::new(),
        provider: None,
        oidc_subject: Some(keycloak.subject(STAFF.1, "oscar").await.parse().unwrap()),
    });
    ferroacs_server::admin::run(&server.state.config, &pool, command)
        .await
        .unwrap();
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "oscar", "oscar").await,
        "/devices"
    );
    assert_eq!(browser.whoami().await.unwrap()["role"], "read_only");
    keycloak.clean_up().await;
}

/// Scenario 4.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn refuses_login_csrf_and_replay(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let server = keycloak.serve(&pool, &[(STAFF, &jit())]).await;
    let mut victim = Browser::new(&server.base);
    let url = authenticate(&mut victim, "staff", "alice", "alice").await;

    let mut other = Browser::new(&server.base);
    start_login(&mut other, "staff").await;
    let r = other.get(url.as_str()).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    assert_eq!(other.whoami().await, None);

    let binding = victim.cookie("ferroacs_oidc").unwrap();
    let r = victim.get(url.as_str()).await;
    assert_eq!(location(&r), "/devices");
    victim.set_cookie("ferroacs_oidc", &binding);
    let r = victim.get(url.as_str()).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    keycloak.clean_up().await;
}

/// Scenario 5.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn logs_out_at_keycloak_too(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let server = keycloak.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", "alice", "alice").await;
    let session = browser.cookie("ferroacs_ui").unwrap();

    // While the SSO session lasts, Keycloak sends the browser straight back.
    let authorize = start_login(&mut browser, "staff").await;
    let r = browser.get(&authorize).await;
    assert_eq!(r.status(), StatusCode::FOUND);

    let (status, body) = browser.server_fn::<ferroacs_ui::server::Logout>(&[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url: Option<String> = serde_json::from_str(&body).unwrap();
    let url = Url::parse(&url.expect("a logout URL")).unwrap();
    assert_ne!(param(&url, "id_token_hint"), "");
    let r = browser.get(url.as_str()).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), format!("{}/login", server.base));

    // The SSO session is gone, and so is the old cookie.
    let authorize = start_login(&mut browser, "staff").await;
    let page = browser.get(&authorize).await.text().await.unwrap();
    assert!(login_form(&page).is_some(), "{page}");
    browser.set_cookie("ferroacs_ui", &session);
    assert_eq!(browser.whoami().await, None);
    keycloak.clean_up().await;
}

/// Scenario 12.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bounds_api_token_lifetimes(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let server = keycloak.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", "alice", "alice").await;
    for (body, expected) in [
        (json!({"name": "t"}), StatusCode::BAD_REQUEST),
        (json!({"name": "t", "days": 91}), StatusCode::BAD_REQUEST),
        (json!({"name": "t", "days": 90}), StatusCode::OK),
    ] {
        let (status, v) = api(&mut browser, Method::POST, "/tokens", body.clone()).await;
        assert_eq!(status, expected, "{body}: {v}");
    }
    keycloak.clean_up().await;
}

/// Scenario 13, the UI part.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn offers_two_providers(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let partners = format!("username_prefix = \"partner-\"\n{}", jit());
    let jit = jit();
    let providers = [(STAFF, jit.as_str()), (PARTNERS, partners.as_str())];
    let page = common::render(&pool, keycloak.config(&providers), "/login", "-").await;
    for provider in ["staff", "partners"] {
        assert!(
            page.contains(&format!("href=\"/auth/oidc/{provider}/login\"")),
            "{page}"
        );
        assert!(
            page.contains(&format!("Sign in with {provider} login")),
            "{page}"
        );
    }

    let server = keycloak.serve(&pool, &providers).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "partners", "paula", "paula").await,
        "/devices"
    );
    let who = browser.whoami().await.unwrap();
    assert_eq!(who["username"], "partner-paula");
    assert_eq!(who["role"], "read_only");
    assert_eq!(
        user(&pool, "partner-paula")
            .await
            .unwrap()
            .1
            .unwrap()
            .issuer,
        keycloak.issuer(PARTNERS.1)
    );
    keycloak.clean_up().await;
}

/// Scenario 14.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn refuses_mixed_up_providers(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let jit = jit();
    let server = keycloak
        .serve(&pool, &[(STAFF, &jit), (PARTNERS, &jit)])
        .await;
    let mut browser = Browser::new(&server.base);
    let url = authenticate(&mut browser, "staff", "alice", "alice").await;
    assert_eq!(param(&url, "iss"), keycloak.issuer(STAFF.1));
    let wrong = url
        .as_str()
        .replace("/staff/callback", "/partners/callback");
    let r = browser.get(&wrong).await;
    assert_eq!(location(&r), login_error("provider_mismatch"));

    let mut browser = Browser::new(&server.base);
    let mut url = authenticate(&mut browser, "staff", "alice", "alice").await;
    let other = keycloak.issuer(PARTNERS.1);
    let query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| {
            let v = if k == "iss" {
                other.clone()
            } else {
                v.into_owned()
            };
            (k.into_owned(), v)
        })
        .collect();
    url.query_pairs_mut().clear().extend_pairs(query);
    let r = browser.get(url.as_str()).await;
    assert_eq!(location(&r), login_error("provider_mismatch"));
    assert!(user(&pool, "alice").await.is_none());
    keycloak.clean_up().await;
}

/// Scenario 15.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn keeps_colliding_usernames_apart(pool: PgPool) {
    let Some(keycloak) = Keycloak::connect().await else {
        return;
    };
    let jit = jit();
    let server = keycloak
        .serve(&pool, &[(STAFF, &jit), (PARTNERS, &jit)])
        .await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", "alice", "alice").await,
        "/devices"
    );
    let before = user(&pool, "alice").await.unwrap();
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "partners", "alice", "alice2").await,
        login_error("username_taken")
    );
    assert_eq!(users::count(&pool).await.unwrap(), 1);
    assert_eq!(user(&pool, "alice").await.unwrap(), before);

    let prefixed = format!("username_prefix = \"partner-\"\n{jit}");
    let server = keycloak
        .serve(&pool, &[(STAFF, &jit), (PARTNERS, &prefixed)])
        .await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "partners", "alice", "alice2").await,
        "/devices"
    );
    assert_eq!(browser.whoami().await.unwrap()["username"], "partner-alice");
    assert_eq!(user(&pool, "alice").await.unwrap(), before);
    keycloak.clean_up().await;
}
