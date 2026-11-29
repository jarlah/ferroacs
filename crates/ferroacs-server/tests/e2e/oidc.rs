//! UI login and API access tokens against an external identity provider, navikt's
//! mock-oauth2-server (design/OIDC.md §10). Skipped, with a notice, unless
//! `FERROACS_E2E_OIDC_URL` is set (`just e2e-oidc`). `ferroacs login` is not tested here,
//! only against the in-process IdP (`oidc_api`).
//!
//! The mock signs in whoever its login page is told, with the claims given there. Its issuers
//! are made by their first request, so the tests use their own, which the development
//! configuration (`docker/mock-oauth2/`) says nothing about.
use crate::common;
use crate::common::browser::{Browser, location, login_error, param};

use std::fmt::Write as _;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ferroacs_model::ids::Username;
use ferroacs_server::admin::{AdminCommand, UserCommand};
use ferroacs_server::oidc::OidcConfig;
use ferroacs_storage::users::{self, Authority, OidcIdentity, Role, User};
use reqwest::{Method, StatusCode, Url, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

const AUDIENCE: &str = "ferroacs-api";

/// `(provider id, issuer at the mock)`.
const STAFF: (&str, &str) = ("staff", "e2e-staff");
const PARTNERS: (&str, &str) = ("partners", "e2e-partners");

/// Someone the mock can sign in: the name typed on its login page, which becomes `sub`, and
/// the claims their tokens get.
struct Person {
    name: &'static str,
    claims: Value,
}

fn person(name: &'static str, groups: &[&str]) -> Person {
    Person {
        name,
        claims: json!({"preferred_username": name, "name": name, "groups": groups}),
    }
}

fn alice() -> Person {
    let mut alice = person("alice", &["ferroacs-admins"]);
    alice.claims["name"] = json!("Alice Admin");
    alice
}

fn oscar() -> Person {
    person("oscar", &["ferroacs-operators"])
}

fn rita() -> Person {
    person("rita", &["ferroacs-readers"])
}

/// Signs in on the mock's login page, which posts back to the authorization URL; returns the
/// callback URL it redirects to.
async fn submit_login(browser: &mut Browser, authorize: &str, person: &Person) -> Url {
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("username", person.name)
        .append_pair("claims", &person.claims.to_string())
        .finish();
    let request = browser
        .request(Method::POST, authorize)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body);
    let r = browser.send(request).await;
    assert_eq!(
        r.status(),
        StatusCode::FOUND,
        "{} was not accepted",
        person.name
    );
    Url::parse(&location(&r)).unwrap()
}

struct Mock {
    base: String,
}

impl Mock {
    /// `None`, with a notice, when no mock is given.
    fn connect() -> Option<Self> {
        let Ok(base) = std::env::var("FERROACS_E2E_OIDC_URL") else {
            eprintln!("skipped: FERROACS_E2E_OIDC_URL is not set");
            return None;
        };
        let _ = rustls::crypto::ring::default_provider().install_default();
        Some(Self {
            base: base.trim_end_matches('/').to_owned(),
        })
    }

    fn issuer(&self, name: &str) -> String {
        format!("{}/{name}", self.base)
    }

    /// The `[oidc]` configuration for `providers`, each with `extra` lines of TOML, where
    /// `{p}` stands for the provider's table name.
    fn config(&self, providers: &[((&str, &str), &str)]) -> ferroacs_server::Config {
        let mut toml = String::new();
        for ((id, issuer), extra) in providers {
            let _ = write!(
                toml,
                "[providers.{id}]\ndisplay_name = \"{id} login\"\nissuer = \"{}\"\n{}\n\
                 [providers.{id}.ui]\nclient_id = \"ferroacs-ui\"\n\
                 [providers.{id}.api]\naudience = \"{AUDIENCE}\"\n",
                self.issuer(issuer),
                extra.replace("{p}", &format!("providers.{id}")),
            );
        }
        let mut oidc: OidcConfig = toml::from_str(&toml).unwrap();
        oidc.validate().unwrap();
        oidc.load_secrets(|_| Some("mock-secret".into()));
        let mut config = common::config();
        config.oidc = Some(oidc);
        config
    }

    async fn serve(&self, pool: &PgPool, providers: &[((&str, &str), &str)]) -> common::TestServer {
        common::start(pool.clone(), self.config(providers)).await
    }

    /// An access token from `issuer`, as a command-line client would get one: the
    /// authorization code flow with PKCE, with `extra` claims over the person's. A `null`
    /// removes a claim.
    async fn access_token(&self, issuer: &str, person: &Person, extra: Value) -> String {
        let mut claims = json!({"aud": [AUDIENCE], "scope": "openid"});
        for source in [&person.claims, &extra] {
            for (k, v) in source.as_object().unwrap() {
                if v.is_null() {
                    claims.as_object_mut().unwrap().remove(k);
                } else {
                    claims[k] = v.clone();
                }
            }
        }
        let who = Person {
            name: person.name,
            claims,
        };
        let verifier = "e2e-verifier-e2e-verifier-e2e-verifier-e2e-verifier";
        let redirect = "http://127.0.0.1:1/callback";
        let mut authorize = Url::parse(&format!("{}/authorize", self.issuer(issuer))).unwrap();
        authorize
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", "ferroacs-cli")
            .append_pair("redirect_uri", redirect)
            .append_pair("scope", "openid")
            .append_pair("state", "s")
            .append_pair(
                "code_challenge",
                &URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)),
            )
            .append_pair("code_challenge_method", "S256");
        let mut browser = Browser::new(&self.base);
        let callback = submit_login(&mut browser, authorize.as_str(), &who).await;
        let body = form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("client_id", "ferroacs-cli")
            .append_pair("code", &param(&callback, "code"))
            .append_pair("redirect_uri", redirect)
            .append_pair("code_verifier", verifier)
            .finish();
        let tokens: Value = reqwest::Client::new()
            .post(format!("{}/token", self.issuer(issuer)))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        tokens["access_token"].as_str().unwrap().into()
    }
}

const ROLE_MAP: &str = r#"
    [{p}.role_map]
    admin = ["ferroacs-admins"]
    operator = ["ferroacs-operators"]
    read_only = ["ferroacs-readers"]
"#;

/// JIT with roles from the `groups` claim.
fn jit() -> String {
    format!("{ROLE_MAP}\n[{{p}}.provisioning]\njit = true")
}

/// Starts a login and returns the mock's authorization URL.
async fn start_login(browser: &mut Browser, provider: &str) -> String {
    let r = browser
        .get(&format!("/auth/oidc/{provider}/login?return_to=/devices"))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    location(&r)
}

/// Signs in at the mock and returns the callback URL it redirects to.
async fn authenticate(browser: &mut Browser, provider: &str, person: &Person) -> Url {
    let authorize = start_login(browser, provider).await;
    submit_login(browser, &authorize, person).await
}

/// A whole login; returns where the callback sends the browser.
async fn sign_in(browser: &mut Browser, provider: &str, person: &Person) -> String {
    let callback = authenticate(browser, provider, person).await;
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

/// An API token of a day's lifetime, as `ferroacs-server token create` makes one.
async fn operator_token(pool: &PgPool, name: &str) -> String {
    let id = user(pool, name).await.unwrap().0.id;
    let token = ferroacs_server::api::new_token_secret();
    let expires = time::OffsetDateTime::now_utc() + time::Duration::days(1);
    let authority = Authority::Standing;
    users::create_token(pool, id, "e2e", &token, Some(expires), &authority)
        .await
        .unwrap();
    token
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
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &alice()).await, "/devices");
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
}

/// Scenario 2.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maps_groups_to_roles(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let browser = || Browser::new(&server.base);
    let (mut alice, mut oscar, mut rita, mut nora) = (browser(), browser(), browser(), browser());
    for (browser, who) in [
        (&mut alice, self::alice()),
        (&mut oscar, self::oscar()),
        (&mut rita, self::rita()),
    ] {
        assert_eq!(sign_in(browser, "staff", &who).await, "/devices");
    }
    assert_eq!(oscar.whoami().await.unwrap()["role"], "operator");
    assert_eq!(rita.whoami().await.unwrap()["role"], "read_only");
    assert_eq!(
        sign_in(&mut nora, "staff", &person("nora", &[])).await,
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
}

/// Scenario 3.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn provisions_and_links_users(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    // jit = false.
    let server = mock.serve(&pool, &[(STAFF, "")]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", &oscar()).await,
        login_error("not_provisioned")
    );
    // A pre-created user without a subject is not linked without link_by_username.
    add_user(&pool, "alice").await;
    add_user(&pool, "admin").await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, "staff", &alice()).await,
        login_error("not_provisioned")
    );
    assert_eq!(user(&pool, "alice").await.unwrap().1, None);

    // jit = true without a role map: default_role and no scopes.
    let extra = "[{p}.provisioning]\njit = true\ndefault_role = \"operator\"";
    let server = mock.serve(&pool, &[(STAFF, extra)]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &rita()).await, "/devices");
    let rita = user(&pool, "rita").await.unwrap().0;
    assert_eq!(rita.role, Role::Operator);
    assert_eq!(users::scopes(&pool, rita.id).await.unwrap().len(), 0);

    // link_by_username = true links alice, and never admin.
    let extra = "[{p}.provisioning]\nlink_by_username = true";
    let server = mock.serve(&pool, &[(STAFF, extra)]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &alice()).await, "/devices");
    assert_eq!(
        user(&pool, "alice")
            .await
            .unwrap()
            .1
            .unwrap()
            .subject
            .as_str(),
        "alice"
    );
    let mut browser = Browser::new(&server.base);
    // As someone at the provider who wants to take over the local `admin` would be named.
    let admin = person("admin", &[]);
    assert_eq!(
        sign_in(&mut browser, "staff", &admin).await,
        login_error("not_provisioned")
    );
    assert_eq!(user(&pool, "admin").await.unwrap().1, None);

    // `user create --oidc-subject` links directly.
    let command = AdminCommand::User(UserCommand::Create {
        username: Username::try_from("oscar").unwrap(),
        role: Role::ReadOnly,
        full_name: String::new(),
        provider: None,
        oidc_subject: Some("oscar".parse().unwrap()),
    });
    ferroacs_server::admin::run(&server.state.config, &pool, command)
        .await
        .unwrap();
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &oscar()).await, "/devices");
    assert_eq!(browser.whoami().await.unwrap()["role"], "read_only");
}

/// Scenario 4.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn refuses_login_csrf_and_replay(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let mut victim = Browser::new(&server.base);
    let url = authenticate(&mut victim, "staff", &alice()).await;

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
}

/// Scenario 5.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn logs_out_at_the_provider_too(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", &alice()).await;
    let session = browser.cookie("ferroacs_ui").unwrap();

    let (status, body) = browser.server_fn::<ferroacs_ui::server::Logout>(&[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url: Option<String> = serde_json::from_str(&body).unwrap();
    let url = Url::parse(&url.expect("a logout URL")).unwrap();
    assert_ne!(param(&url, "id_token_hint"), "");
    let r = browser.get(url.as_str()).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), format!("{}/login", server.base));

    // The old cookie is gone too.
    browser.set_cookie("ferroacs_ui", &session);
    assert_eq!(browser.whoami().await, None);
}

/// Scenario 11.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn lists_and_ends_sessions(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let mut admin = Browser::new(&server.base);
    let mut other = Browser::new(&server.base);
    let mut third = Browser::new(&server.base);
    for browser in [&mut admin, &mut other, &mut third] {
        sign_in(browser, "staff", &alice()).await;
    }
    let id = user(&pool, "alice").await.unwrap().0.id;

    let path = format!("/users/{id}/sessions");
    let (status, sessions) = api(&mut admin, Method::GET, &path, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{sessions}");
    assert_eq!(sessions.as_array().unwrap().len(), 3);
    let hash = users::sha256_hex(&other.cookie("ferroacs_ui").unwrap());
    let one = format!("{path}/{hash}");
    let (status, body) = api(&mut admin, Method::DELETE, &one, Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(other.whoami().await, None);
    assert!(third.whoami().await.is_some());

    let command = AdminCommand::User(UserCommand::Sessions {
        username: Username::try_from("alice").unwrap(),
        revoke_all: true,
    });
    let output = ferroacs_server::admin::run(&server.state.config, &pool, command)
        .await
        .unwrap();
    assert_eq!(output, "revoked 2 sessions of alice");
    assert_eq!(admin.whoami().await, None);
    assert_eq!(third.whoami().await, None);
}

/// Scenario 10.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maps_groups_to_scopes(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let extra = format!(
        "{}\n[[{{p}}.scope_map]]\ngroups = [\"vendor-x\"]\nunit_type = \"GW\"\n",
        jit()
    );
    let server = mock.serve(&pool, &[(STAFF, &extra)]).await;
    let mut admin = Browser::new(&server.base);
    sign_in(&mut admin, "staff", &alice()).await;
    let body = json!({"name": "GW", "vendor": "", "description": "", "protocol": "cwmp"});
    let (status, ut) = api(&mut admin, Method::POST, "/unit-types", body).await;
    assert_eq!(status, StatusCode::OK, "{ut}");
    let ut = ut["id"].as_i64().unwrap();

    let vendor = person("oscar", &["ferroacs-operators", "vendor-x"]);
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", &vendor).await;
    let id = user(&pool, "oscar").await.unwrap().0.id;
    let scopes = async || {
        let scopes = users::scopes(&pool, id).await.unwrap();
        scopes
            .into_iter()
            .map(|(_, s)| (s.unit_type_id.get(), s.profile_id))
            .collect::<Vec<_>>()
    };
    assert_eq!(scopes().await, [(ut, None)]);

    let path = format!("/users/{id}/permissions");
    let scope = json!({"unit_type_id": ut, "profile_id": null});
    let (status, v) = api(&mut admin, Method::POST, &path, scope).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");

    // Out of the group at the provider: the next request drops the scope.
    let token = mock.access_token(STAFF.1, &oscar(), json!({})).await;
    assert_eq!(whoami(&server.base, &token).await.0, StatusCode::OK);
    assert_eq!(scopes().await, []);
    // And the next login gives what the groups give then.
    sign_in(&mut Browser::new(&server.base), "staff", &vendor).await;
    assert_eq!(scopes().await, [(ut, None)]);
    sign_in(&mut Browser::new(&server.base), "staff", &oscar()).await;
    assert_eq!(scopes().await, []);
}

/// Scenario 12.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bounds_api_token_lifetimes(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", &alice()).await;
    let body = json!({"name": "t", "days": 1});
    let (status, v) = api(&mut browser, Method::POST, "/tokens", body).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "a session: {v}");

    let token = operator_token(&pool, "alice").await;
    for (body, expected) in [
        (json!({"name": "t"}), StatusCode::BAD_REQUEST),
        (json!({"name": "t", "days": 91}), StatusCode::BAD_REQUEST),
        (json!({"name": "t", "days": 90}), StatusCode::OK),
    ] {
        let r = reqwest::Client::new()
            .post(format!("{}/api/v1/tokens", server.base))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), expected, "{body}");
    }
}

/// Scenario 13, the UI part.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn offers_two_providers(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let partners = format!("username_prefix = \"partner-\"\n{}", jit());
    let jit = jit();
    let providers = [(STAFF, jit.as_str()), (PARTNERS, partners.as_str())];
    let page = common::render(&pool, mock.config(&providers), "/login", "-").await;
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

    let server = mock.serve(&pool, &providers).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(
            &mut browser,
            "partners",
            &person("paula", &["ferroacs-readers"])
        )
        .await,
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
        mock.issuer(PARTNERS.1)
    );
}

/// Scenario 14.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn refuses_mixed_up_providers(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let jit = jit();
    let server = mock.serve(&pool, &[(STAFF, &jit), (PARTNERS, &jit)]).await;
    let mut browser = Browser::new(&server.base);
    let url = authenticate(&mut browser, "staff", &alice()).await;
    let wrong = url
        .as_str()
        .replace("/staff/callback", "/partners/callback");
    let r = browser.get(&wrong).await;
    assert_eq!(location(&r), login_error("provider_mismatch"));

    let mut browser = Browser::new(&server.base);
    let mut url = authenticate(&mut browser, "staff", &alice()).await;
    url.query_pairs_mut()
        .append_pair("iss", &mock.issuer(PARTNERS.1));
    let r = browser.get(url.as_str()).await;
    assert_eq!(location(&r), login_error("provider_mismatch"));
    assert!(user(&pool, "alice").await.is_none());
}

/// Scenario 15.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn keeps_colliding_usernames_apart(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let jit = jit();
    let server = mock.serve(&pool, &[(STAFF, &jit), (PARTNERS, &jit)]).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &alice()).await, "/devices");
    let before = user(&pool, "alice").await.unwrap();
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(
            &mut browser,
            "partners",
            &person("alice", &["ferroacs-readers"])
        )
        .await,
        login_error("username_taken")
    );
    assert_eq!(users::count(&pool).await.unwrap(), 1);
    assert_eq!(user(&pool, "alice").await.unwrap(), before);

    let prefixed = format!("username_prefix = \"partner-\"\n{jit}");
    let server = mock
        .serve(&pool, &[(STAFF, &jit), (PARTNERS, &prefixed)])
        .await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(
            &mut browser,
            "partners",
            &person("alice", &["ferroacs-readers"])
        )
        .await,
        "/devices"
    );
    assert_eq!(browser.whoami().await.unwrap()["username"], "partner-alice");
    assert_eq!(user(&pool, "alice").await.unwrap(), before);
}

// ---- access tokens ---------------------------------------------------------------------------

async fn whoami(base: &str, token: &str) -> (StatusCode, Value) {
    let r = reqwest::Client::new()
        .get(format!("{base}/api/v1/whoami"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    (r.status(), r.json().await.unwrap_or(Value::Null))
}

/// Scenario 9.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn accepts_only_access_tokens_for_this_api(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &jit())]).await;
    let token = async |who: &Person, extra: Value| mock.access_token(STAFF.1, who, extra).await;

    // A valid token for someone who has never signed in, although `jit` is on.
    let (status, v) = whoami(&server.base, &token(&rita(), json!({})).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert!(v["error"].as_str().unwrap().starts_with("not_provisioned"));
    assert!(user(&pool, "rita").await.is_none());

    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, "staff", &alice()).await;
    let (status, v) = whoami(&server.base, &token(&alice(), json!({})).await).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["username"], "alice");

    // The role follows the token.
    let demoted = person("alice", &["ferroacs-readers"]);
    let (_, v) = whoami(&server.base, &token(&demoted, json!({})).await).await;
    assert_eq!(v["role"], "read_only");
    let nobody = person("alice", &[]);
    let (status, v) = whoami(&server.base, &token(&nobody, json!({})).await).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(v["error"].as_str().unwrap().starts_with("no_role"), "{v}");

    // Meant for another API.
    let other = token(&alice(), json!({"aud": ["another-api"]})).await;
    assert_eq!(
        whoami(&server.base, &other).await.0,
        StatusCode::UNAUTHORIZED
    );
    let id_token: String = sqlx::query_scalar("SELECT id_token FROM ui_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        whoami(&server.base, &id_token).await.0,
        StatusCode::UNAUTHORIZED
    );

    let r = reqwest::Client::new()
        .get(format!("{}/api/v1/whoami", server.base))
        .basic_auth("alice", Some("alice"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert!(
        r.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Bearer")
    );

    // An API token still works.
    let api_token = operator_token(&pool, "alice").await;
    assert_eq!(whoami(&server.base, &api_token).await.0, StatusCode::OK);
}

/// Scenario 13, the bearer part.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn routes_access_tokens_by_issuer(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let prefixed = format!("username_prefix = \"partner-\"\n{}", jit());
    let jit = jit();
    let server = mock
        .serve(&pool, &[(STAFF, &jit), (PARTNERS, &prefixed)])
        .await;
    // Two people called alice, one at each provider.
    let contractor = person("alice", &["ferroacs-readers"]);
    for (provider, issuer, who, name, role) in [
        ("staff", STAFF.1, &alice(), "alice", "admin"),
        (
            "partners",
            PARTNERS.1,
            &contractor,
            "partner-alice",
            "read_only",
        ),
    ] {
        let mut browser = Browser::new(&server.base);
        sign_in(&mut browser, provider, who).await;
        let token = mock.access_token(issuer, who, json!({})).await;
        let (status, v) = whoami(&server.base, &token).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(
            (v["username"].as_str(), v["role"].as_str()),
            (Some(name), Some(role))
        );
    }
    let unknown = mock.access_token("e2e-other", &alice(), json!({})).await;
    assert_eq!(
        whoami(&server.base, &unknown).await.0,
        StatusCode::UNAUTHORIZED
    );
}

// ---- tokens shaped like other providers' -----------------------------------------------------
//
// The mock is told which claims to send. These tests show that ferroacs copes with the shapes
// design/OIDC.md §8 describes, not that the providers send them.

/// Entra's app registrations, with `{subject}` as the subject claim.
fn entra(subject: &str) -> String {
    format!(
        r#"
        [{{p}}.claims]
        subject = "{subject}"
        roles = "roles"
        [{{p}}.role_map]
        admin = ["Admin"]
        read_only = ["Reader"]
        [{{p}}.provisioning]
        jit = true
        "#
    )
}

/// Alice as one Entra application sees her: `sub` is its own, `oid` is hers.
fn entra_alice(application: &str, role: &str) -> Person {
    Person {
        name: "alice",
        claims: json!({
            "sub": format!("pairwise-for-{application}"), "oid": "object-alice",
            "preferred_username": "alice@contoso.example", "name": "Alice", "roles": [role],
        }),
    }
}

/// An Entra access token has `scp` where others have `scope`.
async fn entra_access_token(mock: &Mock, person: &Person) -> String {
    let shape = json!({"scope": null, "scp": "access", "ver": "2.0"});
    mock.access_token(STAFF.1, person, shape).await
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn copes_with_tokens_shaped_like_entra(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &entra("oid"))]).await;
    let mut browser = Browser::new(&server.base);
    let ui = entra_alice("the-ui", "Admin");
    assert_eq!(sign_in(&mut browser, "staff", &ui).await, "/devices");
    let (linked, identity) = user(&pool, "alice@contoso.example").await.unwrap();
    assert_eq!(linked.role, Role::Admin);
    assert_eq!(identity.unwrap().subject.as_str(), "object-alice");

    let token = entra_access_token(&mock, &entra_alice("the-cli", "Reader")).await;
    let (status, v) = whoami(&server.base, &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["username"], "alice@contoso.example");
    assert_eq!(v["role"], "read_only");
    assert_eq!(users::count(&pool).await.unwrap(), 1);
}

/// With `sub` as the subject, an access token names someone the UI never saw.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn entra_needs_oid_as_the_subject(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let server = mock.serve(&pool, &[(STAFF, &entra("sub"))]).await;
    let mut browser = Browser::new(&server.base);
    let ui = entra_alice("the-ui", "Admin");
    assert_eq!(sign_in(&mut browser, "staff", &ui).await, "/devices");
    let token = entra_access_token(&mock, &entra_alice("the-cli", "Admin")).await;
    let (status, v) = whoami(&server.base, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert!(v["error"].as_str().unwrap().starts_with("not_provisioned"));
}

/// Auth0: subjects such as `auth0|…`, roles in a namespaced claim that an Action adds, no
/// profile claims in access tokens, and its `userinfo` as a second audience.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn copes_with_tokens_shaped_like_auth0(pool: PgPool) {
    let Some(mock) = Mock::connect() else {
        return;
    };
    let auth0 = r#"
        [{p}.claims]
        username = "nickname"
        roles = "https://ferroacs/roles"
        [{p}.role_map]
        operator = ["ferroacs-operators"]
        [{p}.provisioning]
        jit = true
    "#;
    let server = mock.serve(&pool, &[(STAFF, auth0)]).await;
    let ui = Person {
        name: "alice",
        claims: json!({
            "sub": "auth0|alice", "nickname": "alice", "name": "Alice",
            "https://ferroacs/roles": ["ferroacs-operators"],
        }),
    };
    let mut browser = Browser::new(&server.base);
    assert_eq!(sign_in(&mut browser, "staff", &ui).await, "/devices");

    let audiences = json!({"aud": [AUDIENCE, "https://tenant.eu.auth0.com/userinfo"]});
    let access = Person {
        name: "alice",
        claims: json!({
            "sub": "auth0|alice", "https://ferroacs/roles": ["ferroacs-operators"],
        }),
    };
    let token = mock.access_token(STAFF.1, &access, audiences.clone()).await;
    let (status, v) = whoami(&server.base, &token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["username"], "alice");
    assert_eq!(v["role"], "operator");
    assert_eq!(v["full_name"], "Alice");

    // An Action that sets the claim on the ID token only.
    let forgotten = Person {
        name: "alice",
        claims: json!({"sub": "auth0|alice"}),
    };
    let token = mock.access_token(STAFF.1, &forgotten, audiences).await;
    let (status, v) = whoami(&server.base, &token).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
    assert!(v["error"].as_str().unwrap().starts_with("no_role"), "{v}");
}
