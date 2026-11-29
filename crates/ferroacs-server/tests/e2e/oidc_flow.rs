//! UI login through OIDC against an in-process IdP (design/OIDC.md §2–§4): the authorization
//! code flow and its protections, how identities become users, logout, and what is switched
//! off while OIDC is on. `oidc` runs the same flows against Keycloak.
use crate::common;
use crate::common::browser::{Browser, location, login_error, param};

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode as AxumStatus};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ferroacs_model::ids::{ProviderId, Username};
use ferroacs_server::Config;
use ferroacs_storage::users::{self, Authority, OidcIdentity, Role, User};
use reqwest::{Method, StatusCode, Url, header};
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;

/// With characters that `client_secret_basic` has to form-encode.
const SECRET: &str = "s3cret +&:%/=";

// ---- a small IdP --------------------------------------------------------------------------

struct Signer(EcdsaKeyPair);

impl Signer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap())
    }

    fn jwk(&self) -> Value {
        let point = &self.0.public_key().as_ref()[1..];
        json!({"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
               "x": URL_SAFE_NO_PAD.encode(&point[..32]),
               "y": URL_SAFE_NO_PAD.encode(&point[32..])})
    }

    fn sign(&self, claims: &Value) -> String {
        let b64 = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let signed = format!("{}.{}", b64(&header), b64(claims));
        let signature = self
            .0
            .sign(&SystemRandom::new(), signed.as_bytes())
            .unwrap();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

/// An authorization code waiting to be exchanged.
struct Grant {
    challenge: String,
    redirect_uri: String,
    id_token: String,
}

#[derive(Default)]
struct IdpState {
    codes: HashMap<String, Grant>,
    issued: u32,
}

#[derive(Clone)]
struct Idp {
    base: String,
    key: Arc<Signer>,
    state: Arc<Mutex<IdpState>>,
}

impl Idp {
    async fn start() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            key: Arc::new(Signer::new()),
            state: Arc::default(),
        };
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/token", post(token))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        idp
    }

    /// What the IdP does once the person has signed in: takes the authorization request and
    /// returns a code. The ID token holds `claims` over the defaults; `null` removes one.
    fn authorize(&self, request: &Url, claims: &Value) -> String {
        let query: HashMap<_, _> = request.query_pairs().into_owned().collect();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut id = json!({
            "iss": self.base, "aud": query["client_id"], "nonce": query["nonce"],
            "iat": now, "exp": now + 300, "sub": "sub-1", "sid": "sid-1",
        });
        let map = id.as_object_mut().unwrap();
        for (k, v) in claims.as_object().unwrap() {
            if v.is_null() {
                map.remove(k);
            } else {
                map.insert(k.clone(), v.clone());
            }
        }
        let mut s = self.state.lock().unwrap();
        s.issued += 1;
        let code = format!("code-{}", s.issued);
        s.codes.insert(
            code.clone(),
            Grant {
                challenge: query["code_challenge"].clone(),
                redirect_uri: query["redirect_uri"].clone(),
                id_token: self.key.sign(&id),
            },
        );
        code
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    let base = &idp.base;
    Json(json!({
        "issuer": base,
        "jwks_uri": format!("{base}/jwks"),
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "end_session_endpoint": format!("{base}/logout"),
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    Json(json!({ "keys": [idp.key.jwk()] }))
}

/// Checks the client like a strict IdP: Basic authentication, a code used once, its redirect
/// URI and PKCE.
async fn token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, (AxumStatus, Json<Value>)> {
    let refuse = |error: &str| (AxumStatus::BAD_REQUEST, Json(json!({ "error": error })));
    let encode = |v: &str| -> String { form_urlencoded::byte_serialize(v.as_bytes()).collect() };
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{}:{}", encode("ferroacs-ui"), encode(SECRET)))
    );
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(expected.as_str()) {
        return Err(refuse("invalid_client"));
    }
    let grant = form
        .get("code")
        .and_then(|c| idp.state.lock().unwrap().codes.remove(c))
        .ok_or_else(|| refuse("invalid_grant"))?;
    let verifier = form.get("code_verifier").map_or("", String::as_str);
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)) != grant.challenge
        || form.get("redirect_uri") != Some(&grant.redirect_uri)
        || form.get("grant_type").map(String::as_str) != Some("authorization_code")
    {
        return Err(refuse("invalid_grant"));
    }
    Ok(Json(json!({
        "access_token": "unused", "token_type": "Bearer", "id_token": grant.id_token,
    })))
}

// ---- the login flow ------------------------------------------------------------------------

/// Starts a login and returns the authorization request the IdP receives.
async fn start_login(browser: &mut Browser, provider: &str) -> Url {
    let r = browser
        .get(&format!("/auth/oidc/{provider}/login?return_to=/devices"))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    Url::parse(&location(&r)).unwrap_or_else(|e| panic!("{}: {e}", location(&r)))
}

/// A whole login at `idp`; returns where the callback sends the browser.
async fn sign_in(browser: &mut Browser, idp: &Idp, provider: &str, claims: Value) -> String {
    let request = start_login(browser, provider).await;
    let code = idp.authorize(&request, &claims);
    let r = browser.get(&callback(&request, &code, &idp.base)).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    location(&r)
}

/// The callback URL the IdP redirects to after `request`.
fn callback(request: &Url, code: &str, iss: &str) -> String {
    let mut url = Url::parse(&param(request, "redirect_uri")).unwrap();
    url.query_pairs_mut()
        .append_pair("code", code)
        .append_pair("state", &param(request, "state"))
        .append_pair("iss", iss);
    url.into()
}

// ---- setup --------------------------------------------------------------------------------

fn provider_toml(id: &str, issuer: &str, extra: &str) -> String {
    format!(
        "[providers.{id}]\ndisplay_name = \"{id} login\"\nissuer = \"{issuer}\"\n{extra}\n\
         [providers.{id}.ui]\nclient_id = \"ferroacs-ui\"\nalgorithms = [\"ES256\"]\n"
    )
}

fn config_from(toml: &str) -> Config {
    let mut c = common::config();
    let mut oidc: ferroacs_server::oidc::OidcConfig = toml::from_str(toml).unwrap();
    oidc.validate().unwrap();
    oidc.load_secrets(|_| Some(SECRET.into()));
    c.oidc = Some(oidc);
    c
}

const ROLE_MAP: &str = r#"
    [providers.staff.role_map]
    admin = ["admins"]
    operator = ["operators"]
    read_only = ["readers"]
"#;

fn staff(idp: &Idp, extra: &str) -> Config {
    config_from(&provider_toml("staff", &idp.base, extra))
}

fn identity(idp: &Idp, subject: &str) -> OidcIdentity {
    OidcIdentity {
        issuer: idp.base.clone(),
        subject: subject.parse().unwrap(),
    }
}

async fn add_user(pool: &PgPool, name: &str, role: Role, identity: Option<&OidcIdentity>) {
    users::insert(
        pool,
        users::NewUser {
            username: &Username::try_from(name).unwrap(),
            full_name: "",
            password_hash: None,
            role,
            identity,
        },
    )
    .await
    .unwrap();
}

async fn user(pool: &PgPool, name: &str) -> Option<(User, Option<OidcIdentity>)> {
    users::list_with_identities(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|(u, _)| u.username.as_str() == name)
}

async fn count(pool: &PgPool, table: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
        .fetch_one(pool)
        .await
        .unwrap()
}

// ---- the flow -----------------------------------------------------------------------------

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn signing_in_creates_a_session(pool: PgPool) {
    let idp = Idp::start().await;
    let mut config = staff(&idp, "");
    config.oidc.as_mut().unwrap().session_hours = 3;
    let server = common::start(pool.clone(), config).await;
    add_user(
        &pool,
        "alice",
        Role::Operator,
        Some(&identity(&idp, "sub-1")),
    )
    .await;
    let mut browser = Browser::new(&server.base);

    let r = browser
        .get("/auth/oidc/staff/login?return_to=/devices")
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    let binding = r.headers()[header::SET_COOKIE].to_str().unwrap().to_owned();
    for attribute in [
        "ferroacs_oidc=",
        "Path=/auth/oidc",
        "HttpOnly",
        "SameSite=Lax",
        "Max-Age=600",
    ] {
        assert!(binding.contains(attribute), "{binding}");
    }
    assert!(!binding.contains("Secure"), "plain HTTP: {binding}");
    let request = Url::parse(&location(&r)).unwrap();
    assert!(
        request
            .as_str()
            .starts_with(&format!("{}/authorize?", idp.base))
    );
    assert_eq!(param(&request, "response_type"), "code");
    assert_eq!(param(&request, "client_id"), "ferroacs-ui");
    assert_eq!(param(&request, "scope"), "openid profile email");
    assert_eq!(param(&request, "code_challenge_method"), "S256");
    assert_eq!(
        param(&request, "redirect_uri"),
        format!("{}/auth/oidc/staff/callback", server.base)
    );
    // `state`, `nonce` and the browser binding are only stored hashed.
    let stored: String = sqlx::query_scalar(
        "SELECT concat_ws(' ', state_hash, browser_hash, nonce) FROM oidc_login_states",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    for secret in [
        param(&request, "state"),
        param(&request, "nonce"),
        browser.cookie("ferroacs_oidc").unwrap(),
    ] {
        assert!(!stored.contains(&secret));
    }

    let code = idp.authorize(&request, &json!({}));
    let r = browser.get(&callback(&request, &code, &idp.base)).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), "/devices");
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    let session = r
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap())
        .find(|c| c.starts_with("ferroacs_ui="))
        .unwrap()
        .to_owned();
    for attribute in ["Path=/;", "HttpOnly", "SameSite=Lax", "Max-Age=10800"] {
        assert!(session.contains(attribute), "{session}");
    }
    assert_eq!(browser.cookie("ferroacs_oidc"), None);
    assert_eq!(browser.whoami().await.unwrap()["username"], "alice");
    assert_eq!(count(&pool, "oidc_login_states").await, 0);

    let (issuer, sid, sub, id_token, hours): (String, String, String, String, f64) =
        sqlx::query_as(
            "SELECT oidc_issuer, oidc_sid, oidc_subject, id_token,
                    (extract(epoch FROM expires_at - now()) / 3600)::float8
             FROM ui_sessions",
        )
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        (issuer, sid, sub),
        (idp.base.clone(), "sid-1".into(), "sub-1".into())
    );
    assert_eq!(id_token.split('.').count(), 3);
    assert!((hours - 3.0).abs() < 0.01, "{hours}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn secure_cookies_and_the_public_url_override(pool: PgPool) {
    let idp = Idp::start().await;
    let mut config = staff(&idp, "");
    config.behind_tls_proxy = true;
    config.oidc.as_mut().unwrap().public_url = Some("https://acs.example.com/".into());
    let server = common::start(pool, config).await;
    let r = Browser::new(&server.base)
        .get("/auth/oidc/staff/login")
        .await;
    let cookie = r.headers()[header::SET_COOKIE].to_str().unwrap();
    assert!(cookie.ends_with("; Secure"), "{cookie}");
    let request = Url::parse(&location(&r)).unwrap();
    assert_eq!(
        param(&request, "redirect_uri"),
        "https://acs.example.com/auth/oidc/staff/callback"
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn return_to_cannot_leave_the_server(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(
        pool.clone(),
        staff(&idp, "[providers.staff.provisioning]\njit = true"),
    )
    .await;
    let mut browser = Browser::new(&server.base);
    for evil in [
        "https%3A%2F%2Fevil.example",
        "%2F%2Fevil.example",
        "%2F%5Cevil.example",
    ] {
        let r = browser
            .get(&format!("/auth/oidc/staff/login?return_to={evil}"))
            .await;
        let request = Url::parse(&location(&r)).unwrap();
        let code = idp.authorize(&request, &json!({"preferred_username": "alice"}));
        let r = browser.get(&callback(&request, &code, &idp.base)).await;
        assert_eq!(location(&r), "/", "{evil}");
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_login_only_completes_once_in_the_browser_that_started_it(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(&pool, "alice", Role::Admin, Some(&identity(&idp, "sub-1"))).await;
    let mut victim = Browser::new(&server.base);
    let mut attacker = Browser::new(&server.base);

    // Another browser, with a pending login of its own or none, cannot use the state.
    let request = start_login(&mut victim, "staff").await;
    let code = idp.authorize(&request, &json!({}));
    let url = callback(&request, &code, &idp.base);
    let r = Browser::new(&server.base).get(&url).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    start_login(&mut attacker, "staff").await;
    let r = attacker.get(&url).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    assert_eq!(attacker.whoami().await, None);

    // Neither attempt used up the login, and it works once.
    let binding = victim.cookie("ferroacs_oidc").unwrap();
    let r = victim.get(&url).await;
    assert_eq!(location(&r), "/devices");
    victim.set_cookie("ferroacs_oidc", &binding);
    let r = victim.get(&url).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    assert_eq!(count(&pool, "ui_sessions").await, 1);

    // An expired login is gone, and so is one without a state.
    let request = start_login(&mut victim, "staff").await;
    sqlx::query("UPDATE oidc_login_states SET expires_at = now() - interval '1 second'")
        .execute(&pool)
        .await
        .unwrap();
    let code = idp.authorize(&request, &json!({}));
    let r = victim.get(&callback(&request, &code, &idp.base)).await;
    assert_eq!(location(&r), login_error("invalid_state"));
    let r = victim.get("/auth/oidc/staff/callback?code=x").await;
    assert_eq!(location(&r), login_error("invalid_state"));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn answers_from_the_wrong_provider_are_refused(pool: PgPool) {
    let (staff, partners) = (Idp::start().await, Idp::start().await);
    let config = config_from(&format!(
        "{}{}",
        provider_toml(
            "staff",
            &staff.base,
            "[providers.staff.provisioning]\njit = true"
        ),
        provider_toml(
            "partners",
            &partners.base,
            "[providers.partners.provisioning]\njit = true"
        ),
    ));
    let server = common::start(pool.clone(), config).await;
    let mut browser = Browser::new(&server.base);
    let claims = json!({"preferred_username": "alice"});

    // Started at staff, delivered to the callback of partners.
    let request = start_login(&mut browser, "staff").await;
    let code = staff.authorize(&request, &claims);
    let url = callback(&request, &code, &staff.base);
    let r = browser
        .get(&url.replace("/staff/callback", "/partners/callback"))
        .await;
    assert_eq!(location(&r), login_error("provider_mismatch"));
    // The state is spent.
    let r = browser.get(&url).await;
    assert_eq!(location(&r), login_error("invalid_state"));

    // An `iss` naming the other provider, and none although the provider says it sends one.
    for iss in [Some(partners.base.as_str()), None] {
        let request = start_login(&mut browser, "staff").await;
        let code = staff.authorize(&request, &claims);
        let mut url = callback(&request, &code, iss.unwrap_or("-"));
        if iss.is_none() {
            url = url.split("&iss=").next().unwrap().to_owned();
        }
        let r = browser.get(&url).await;
        assert_eq!(location(&r), login_error("provider_mismatch"), "{iss:?}");
    }

    // The IdP says no.
    for (idp_error, ours) in [
        ("access_denied", "access_denied"),
        ("server_error", "idp_error"),
    ] {
        let request = start_login(&mut browser, "staff").await;
        let r = browser
            .get(&format!(
                "/auth/oidc/staff/callback?error={idp_error}&state={}&iss={}",
                param(&request, "state"),
                staff.base
            ))
            .await;
        assert_eq!(location(&r), login_error(ours));
    }
    for path in [
        "/auth/oidc/ghost/login",
        "/auth/oidc/NOT%20AN%20ID/login",
        "/auth/oidc/ghost/callback?state=s&code=c",
    ] {
        let r = browser.get(path).await;
        assert_eq!(location(&r), login_error("provider_unavailable"), "{path}");
    }
    assert_eq!(count(&pool, "ui_sessions").await, 0);
    assert_eq!(count(&pool, "users").await, 0);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bad_id_tokens_and_refused_codes_sign_nobody_in(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(
        pool.clone(),
        staff(&idp, "[providers.staff.provisioning]\njit = true"),
    )
    .await;
    let mut browser = Browser::new(&server.base);
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    for bad in [
        json!({"nonce": "another"}),
        json!({"aud": "another-client"}),
        json!({"iss": "https://another.example"}),
        json!({"exp": now - 600}),
        json!({"sub": null}),
    ] {
        let mut claims = bad.clone();
        claims["preferred_username"] = json!("alice");
        let to = sign_in(&mut browser, &idp, "staff", claims).await;
        assert_eq!(to, login_error("login_failed"), "{bad}");
    }
    // Signed with a key the provider does not publish.
    let forger = Idp {
        key: Arc::new(Signer::new()),
        ..idp.clone()
    };
    let to = sign_in(
        &mut browser,
        &forger,
        "staff",
        json!({"preferred_username": "alice"}),
    )
    .await;
    assert_eq!(to, login_error("login_failed"));
    // The token endpoint refuses the code.
    let request = start_login(&mut browser, "staff").await;
    let r = browser.get(&callback(&request, "made-up", &idp.base)).await;
    assert_eq!(location(&r), login_error("login_failed"));
    assert_eq!(count(&pool, "ui_sessions").await, 0);
    assert_eq!(count(&pool, "users").await, 0);
}

// ---- who they are in ferroacs -------------------------------------------------------------

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_role_map_decides_who_gets_in(pool: PgPool) {
    let idp = Idp::start().await;
    let extra = format!("{ROLE_MAP}\n[providers.staff.provisioning]\njit = true");
    let server = common::start(pool.clone(), staff(&idp, &extra)).await;
    add_user(
        &pool,
        "known",
        Role::Admin,
        Some(&identity(&idp, "sub-known")),
    )
    .await;
    let mut browser = Browser::new(&server.base);

    // No matching group: nobody gets in, known or not, and nothing is created or changed.
    for (sub, name) in [("sub-known", "known"), ("sub-new", "new")] {
        for groups in [json!(["others"]), json!(null)] {
            let claims = json!({"sub": sub, "preferred_username": name, "groups": groups});
            assert_eq!(
                sign_in(&mut browser, &idp, "staff", claims).await,
                login_error("no_role")
            );
        }
    }
    assert_eq!(user(&pool, "known").await.unwrap().0.role, Role::Admin);
    assert!(user(&pool, "new").await.is_none());

    // The role follows the claim at every login.
    for (groups, role) in [
        (json!(["readers"]), "read_only"),
        (json!(["readers", "operators"]), "operator"),
        (json!("admins"), "admin"),
    ] {
        let claims = json!({"sub": "sub-new", "preferred_username": "new",
                            "name": "New Person", "groups": groups});
        assert_eq!(
            sign_in(&mut browser, &idp, "staff", claims).await,
            "/devices"
        );
        let who = browser.whoami().await.unwrap();
        assert_eq!(who["role"], role);
        assert_eq!(who["full_name"], "New Person");
    }
    // A created user has no password and no scopes.
    let (new, linked) = user(&pool, "new").await.unwrap();
    assert_eq!(linked, Some(identity(&idp, "sub-new")));
    assert_eq!(
        users::by_username(&pool, "new").await.unwrap().unwrap().1,
        None
    );
    assert_eq!(users::scopes(&pool, new.id).await.unwrap().len(), 0);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn unknown_users_are_rejected_unless_provisioning_allows_them(pool: PgPool) {
    let idp = Idp::start().await;
    let alice = json!({"preferred_username": "alice"});

    // Neither JIT nor linking: a pre-created user without a subject stays unlinked.
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    let mut browser = Browser::new(&server.base);
    let to = sign_in(&mut browser, &idp, "staff", alice.clone()).await;
    assert_eq!(to, login_error("not_provisioned"));
    add_user(&pool, "alice", Role::Operator, None).await;
    add_user(&pool, "admin", Role::Admin, None).await;
    let to = sign_in(&mut browser, &idp, "staff", alice.clone()).await;
    assert_eq!(to, login_error("not_provisioned"));
    assert_eq!(user(&pool, "alice").await.unwrap().1, None);

    // Linking by username binds the unlinked user, but never `admin`.
    let extra = "[providers.staff.provisioning]\nlink_by_username = true";
    let server = common::start(pool.clone(), staff(&idp, extra)).await;
    let mut browser = Browser::new(&server.base);
    let admin = json!({"sub": "sub-admin", "preferred_username": "admin"});
    let to = sign_in(&mut browser, &idp, "staff", admin.clone()).await;
    assert_eq!(to, login_error("not_provisioned"));
    assert_eq!(user(&pool, "admin").await.unwrap().1, None);
    assert_eq!(
        sign_in(&mut browser, &idp, "staff", alice.clone()).await,
        "/devices"
    );
    assert_eq!(browser.whoami().await.unwrap()["role"], "operator");
    assert_eq!(
        user(&pool, "alice").await.unwrap().1,
        Some(identity(&idp, "sub-1"))
    );
    // Someone else with the same username does not take the user over.
    let other = json!({"sub": "sub-2", "preferred_username": "alice"});
    assert_eq!(
        sign_in(&mut browser, &idp, "staff", other.clone()).await,
        login_error("not_provisioned")
    );

    // With JIT that name is taken, and so is the unlinked `admin`.
    let extra = "[providers.staff.provisioning]\njit = true\nlink_by_username = true\ndefault_role = \"operator\"";
    let server = common::start(pool.clone(), staff(&idp, extra)).await;
    let mut browser = Browser::new(&server.base);
    for claims in [other, admin] {
        let to = sign_in(&mut browser, &idp, "staff", claims.clone()).await;
        assert_eq!(to, login_error("username_taken"), "{claims}");
    }
    for claims in [
        json!({"sub": "guest", "preferred_username": "g_x.com#EXT#@t.example"}),
        json!({"sub": "nameless"}),
    ] {
        let to = sign_in(&mut browser, &idp, "staff", claims.clone()).await;
        assert_eq!(to, login_error("invalid_username"), "{claims}");
    }
    let bob = json!({"sub": "sub-bob", "preferred_username": "bob"});
    assert_eq!(sign_in(&mut browser, &idp, "staff", bob).await, "/devices");
    assert_eq!(browser.whoami().await.unwrap()["role"], "operator");
    assert_eq!(count(&pool, "users").await, 3);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn an_email_username_links_only_when_verified(pool: PgPool) {
    let idp = Idp::start().await;
    let extra = "[providers.staff.claims]\nusername = \"email\"\n[providers.staff.provisioning]\nlink_by_username = true";
    let server = common::start(pool.clone(), staff(&idp, extra)).await;
    add_user(&pool, "ann@example.com", Role::ReadOnly, None).await;
    let mut browser = Browser::new(&server.base);
    let unverified = json!({"email": "ann@example.com", "email_verified": false});
    let to = sign_in(&mut browser, &idp, "staff", unverified).await;
    assert_eq!(to, login_error("not_provisioned"));
    let verified = json!({"email": "ann@example.com", "email_verified": true});
    assert_eq!(
        sign_in(&mut browser, &idp, "staff", verified).await,
        "/devices"
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn username_prefixes_keep_providers_apart(pool: PgPool) {
    let (staff, partners) = (Idp::start().await, Idp::start().await);
    let config = |prefix: &str| {
        config_from(&format!(
            "{}{}",
            provider_toml(
                "staff",
                &staff.base,
                "[providers.staff.provisioning]\njit = true"
            ),
            provider_toml(
                "partners",
                &partners.base,
                &format!(
                    "username_prefix = \"{prefix}\"\n[providers.partners.provisioning]\njit = true"
                ),
            ),
        ))
    };
    let alice = json!({"preferred_username": "alice"});
    let server = common::start(pool.clone(), config("")).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, &staff, "staff", alice.clone()).await,
        "/devices"
    );
    let before = user(&pool, "alice").await.unwrap();
    // The same `sub` from another issuer is another person.
    let to = sign_in(&mut browser, &partners, "partners", alice.clone()).await;
    assert_eq!(to, login_error("username_taken"));
    assert_eq!(count(&pool, "users").await, 1);
    assert_eq!(user(&pool, "alice").await.unwrap(), before);

    let server = common::start(pool.clone(), config("partner-")).await;
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, &partners, "partners", alice).await,
        "/devices"
    );
    assert_eq!(browser.whoami().await.unwrap()["username"], "partner-alice");
    assert_eq!(count(&pool, "users").await, 2);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn names_are_refreshed_unless_taken(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(
        &pool,
        "old-name",
        Role::Operator,
        Some(&identity(&idp, "sub-1")),
    )
    .await;
    add_user(&pool, "taken", Role::Operator, None).await;
    let mut browser = Browser::new(&server.base);
    for (claim, expected) in [
        (json!("new-name"), "new-name"),
        (json!("taken"), "new-name"),
        (json!("not valid"), "new-name"),
        (json!(null), "new-name"),
    ] {
        let claims = json!({"preferred_username": claim, "name": format!("{claim}")});
        assert_eq!(
            sign_in(&mut browser, &idp, "staff", claims).await,
            "/devices"
        );
        let who = browser.whoami().await.unwrap();
        assert_eq!(who["username"], expected, "{claim}");
        assert_eq!(who["full_name"], format!("{claim}"));
        // Without a role map the stored role stays.
        assert_eq!(who["role"], "operator");
    }
    // A missing name claim keeps the full name.
    let to = sign_in(&mut browser, &idp, "staff", json!({})).await;
    assert_eq!(to, "/devices");
    assert_eq!(browser.whoami().await.unwrap()["full_name"], "null");
}

/// Several first logins of one person at once end up with one user.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn concurrent_first_logins_resolve_to_one_user(pool: PgPool) {
    let idp = Idp::start().await;
    let extra = "[providers.staff.provisioning]\njit = true\nlink_by_username = true";
    let server = common::start(pool.clone(), staff(&idp, extra)).await;
    add_user(&pool, "linked", Role::Operator, None).await;
    let id: ProviderId = "staff".parse().unwrap();
    for name in ["created", "linked"] {
        let identity = identity(&idp, name);
        let logins: Vec<_> = (0..16)
            .map(|_| {
                let (pool, state, identity, id) = (
                    pool.clone(),
                    server.state.clone(),
                    identity.clone(),
                    id.clone(),
                );
                tokio::spawn(async move {
                    let claims = json!({"preferred_username": identity.subject.as_str()});
                    let provider = state.oidc.as_ref().unwrap().get(&id).unwrap();
                    ferroacs_server::oidc::resolve::resolve_login(
                        &pool,
                        provider,
                        &identity,
                        claims.as_object().unwrap(),
                    )
                    .await
                    .map(|u| u.id)
                })
            })
            .collect();
        let mut ids = Vec::new();
        for login in logins {
            ids.push(login.await.unwrap().unwrap());
        }
        ids.dedup();
        assert_eq!(ids.len(), 1, "{name}");
    }
    assert_eq!(count(&pool, "users").await, 2);
}

// ---- logout -------------------------------------------------------------------------------

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn logging_out_ends_both_sessions(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(&pool, "alice", Role::Admin, Some(&identity(&idp, "sub-1"))).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, &idp, "staff", json!({})).await;
    let session = browser.cookie("ferroacs_ui").unwrap();

    let (status, body) = browser.server_fn::<ferroacs_ui::server::Logout>(&[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let url: Option<String> = serde_json::from_str(&body).unwrap();
    let url = Url::parse(&url.expect("a logout URL")).unwrap();
    assert!(url.as_str().starts_with(&format!("{}/logout?", idp.base)));
    assert_eq!(
        param(&url, "post_logout_redirect_uri"),
        format!("{}/login", server.base)
    );
    assert_eq!(param(&url, "id_token_hint").split('.').count(), 3);
    assert_eq!(browser.cookie("ferroacs_ui"), None);
    browser.set_cookie("ferroacs_ui", &session);
    assert_eq!(browser.whoami().await, None);

    // The REST logout keeps working.
    sign_in(&mut browser, &idp, "staff", json!({})).await;
    let session = browser.cookie("ferroacs_ui").unwrap();
    let request = browser.request(Method::POST, "/api/v1/logout");
    assert_eq!(browser.send(request).await.status(), StatusCode::OK);
    browser.set_cookie("ferroacs_ui", &session);
    assert_eq!(browser.whoami().await, None);
}

// ---- cut-over -----------------------------------------------------------------------------

/// What a password login made before OIDC was switched on, session or token, ends with the
/// switch.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn password_logins_do_not_survive_the_switch(pool: PgPool) {
    let idp = Idp::start().await;
    add_user(&pool, "alice", Role::Admin, Some(&identity(&idp, "sub-1"))).await;
    let alice = user(&pool, "alice").await.unwrap().0;
    let ttl = time::Duration::hours(1);
    users::create_session(&pool, alice.id, "local", ttl, &Authority::Standing)
        .await
        .unwrap();

    // Without OIDC it is a session like any other.
    let before = common::start(pool.clone(), common::config()).await;
    let mut browser = Browser::new(&before.base);
    browser.set_cookie("ferroacs_ui", "local");
    assert_eq!(browser.whoami().await.unwrap()["username"], "alice");
    users::create_login_token(
        &pool,
        alice.id,
        "login",
        time::OffsetDateTime::now_utc() + ttl,
    )
    .await
    .unwrap();
    let with_token = async |browser: &mut Browser| {
        let request = browser
            .request(Method::GET, "/api/v1/whoami")
            .bearer_auth("login");
        browser.send(request).await.status()
    };
    assert_eq!(
        with_token(&mut Browser::new(&before.base)).await,
        StatusCode::OK
    );

    let server = common::start(pool.clone(), staff(&idp, "")).await;
    let mut browser = Browser::new(&server.base);
    browser.set_cookie("ferroacs_ui", "local");
    assert_eq!(browser.whoami().await, None);
    assert_eq!(
        with_token(&mut Browser::new(&server.base)).await,
        StatusCode::UNAUTHORIZED
    );
    // Nor can it make a token that would carry on.
    let request = browser
        .request(Method::POST, "/api/v1/tokens")
        .json(&json!({"name": "t", "days": 1}));
    assert_eq!(
        browser.send(request).await.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(count(&pool, "api_tokens").await, 1);
    // The UI's server functions refuse it too.
    let (status, body) = browser.server_fn::<ferroacs_ui::server::Whoami>(&[]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "null"));
    let (status, body) = browser.server_fn::<ferroacs_ui::server::Users>(&[]).await;
    assert!(
        !status.is_success() && body.contains("unauthenticated"),
        "{status} {body}"
    );
    // Logging out still removes it, with nowhere else to log out of.
    let (status, body) = browser.server_fn::<ferroacs_ui::server::Logout>(&[]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "null"));
    assert_eq!(count(&pool, "ui_sessions").await, 0);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn passwords_are_good_for_nothing(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    // An admin from before OIDC was switched on, password and all.
    let hash = ferroacs_server::api::hash_password("admin-pass").unwrap();
    users::create(
        &pool,
        &Username::try_from("admin").unwrap(),
        "Admin",
        &hash,
        Role::Admin,
    )
    .await
    .unwrap();
    let mut browser = Browser::new(&server.base);

    let request = browser
        .request(Method::POST, "/api/v1/login")
        .json(&json!({"username": "admin", "password": "admin-pass"}));
    let r = browser.send(request).await;
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        r.json::<Value>().await.unwrap()["error"],
        "password login is disabled; use OIDC"
    );
    let request = browser
        .request(Method::POST, "/api/v1/login/token")
        .json(&json!({"username": "admin", "password": "admin-pass"}));
    assert_eq!(browser.send(request).await.status(), StatusCode::FORBIDDEN);
    assert_eq!(count(&pool, "api_tokens").await, 0);
    let request = browser
        .request(Method::GET, "/api/v1/whoami")
        .basic_auth("admin", Some("admin-pass"));
    let r = browser.send(request).await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // Neither that answer nor the one to a request without credentials asks for a password.
    assert_eq!(r.headers()["www-authenticate"], "Bearer realm=\"ferroacs\"");
    let r = browser.get("/api/v1/status").await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers()["www-authenticate"], "Bearer realm=\"ferroacs\"");
    let (status, body) = browser
        .server_fn::<ferroacs_ui::server::Login>(&[
            ("username", "admin"),
            ("password", "admin-pass"),
        ])
        .await;
    assert!(!status.is_success(), "{body}");
    assert!(body.contains("Password login is disabled"), "{body}");
    assert_eq!(count(&pool, "ui_sessions").await, 0);

    // The UI makes users without passwords, and refuses to set one.
    users::set_identity(
        &pool,
        user(&pool, "admin").await.unwrap().0.id,
        Some(&identity(&idp, "sub-1")),
    )
    .await
    .unwrap();
    sign_in(
        &mut browser,
        &idp,
        "staff",
        json!({"preferred_username": "admin"}),
    )
    .await;
    let fields = |name: &'static str, password: &'static str| {
        [
            ("username", name),
            ("password", password),
            ("role", "operator"),
            ("provider", "staff"),
            ("subject", ""),
        ]
    };
    let (status, body) = browser
        .server_fn::<ferroacs_ui::server::CreateUser>(&fields("bob", "long-enough"))
        .await;
    assert!(body.contains("Passwords are disabled"), "{status} {body}");
    assert!(user(&pool, "bob").await.is_none());
    let (status, body) = browser
        .server_fn::<ferroacs_ui::server::CreateUser>(&fields("bob", ""))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        users::by_username(&pool, "bob").await.unwrap().unwrap().1,
        None
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn api_tokens_must_expire_while_oidc_is_on(pool: PgPool) {
    let idp = Idp::start().await;
    let mut config = staff(&idp, "");
    config.oidc.as_mut().unwrap().api_token_max_days = 30;
    let server = common::start(pool.clone(), config).await;
    add_user(
        &pool,
        "alice",
        Role::Operator,
        Some(&identity(&idp, "sub-1")),
    )
    .await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, &idp, "staff", json!({})).await;
    let create = async |browser: &mut Browser, body: Value, token: Option<&str>| {
        let mut request = browser.request(Method::POST, "/api/v1/tokens").json(&body);
        if let Some(t) = token {
            request = request.bearer_auth(t);
        }
        let r = browser.send(request).await;
        (r.status(), r.json::<Value>().await.unwrap())
    };
    for body in [
        json!({"name": "t"}),
        json!({"name": "t", "days": 0}),
        json!({"name": "t", "days": 31}),
    ] {
        let (status, v) = create(&mut browser, body.clone(), None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(v["error"], "days must be between 1 and 30");
    }
    let (status, short) = create(&mut browser, json!({"name": "short", "days": 2}), None).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = create(&mut browser, json!({"name": "long", "days": 30}), None).await;
    assert_eq!(status, StatusCode::OK);

    // A token cannot be used to outlive itself.
    let short = short["token"].as_str().unwrap();
    let (status, _) = create(
        &mut browser,
        json!({"name": "child", "days": 30}),
        Some(short),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let days: Vec<(String, f64)> = sqlx::query_as(
        "SELECT name, (extract(epoch FROM expires_at - now()) / 86400)::float8
         FROM api_tokens ORDER BY id",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    for ((name, days), expected) in days.iter().zip([2.0, 30.0, 2.0]) {
        assert!((days - expected).abs() < 0.01, "{name}: {days}");
    }
    // A token from before OIDC keeps working, and what it makes still has to expire.
    let alice = user(&pool, "alice").await.unwrap().0;
    users::create_token(
        &pool,
        alice.id,
        "legacy",
        "legacy",
        None,
        &Authority::Standing,
    )
    .await
    .unwrap();
    let (status, _) = create(&mut browser, json!({"name": "from-legacy"}), Some("legacy")).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = create(
        &mut browser,
        json!({"name": "from-legacy", "days": 30}),
        Some("legacy"),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(users::count_unexpiring_tokens(&pool).await.unwrap(), 1);
}

/// With OIDC, `FERROACS_ADMIN_PASSWORD` makes nobody, and startup points at the tokens that
/// never expire.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn startup_creates_no_admin(pool: PgPool) {
    use tokio::io::AsyncBufReadExt as _;

    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(&pool)
        .await
        .unwrap();
    let mut url = Url::parse(&std::env::var("DATABASE_URL").unwrap()).unwrap();
    url.set_path(&database);
    let config = std::env::temp_dir().join(format!("ferroacs-startup-{database}.toml"));
    std::fs::write(
        &config,
        "listen = \"127.0.0.1:0\"\nworkers = false\n\
         [stun]\nenabled = false\nlisten = \"127.0.0.1:0\"\n\
         [syslog]\nenabled = false\nlisten = \"127.0.0.1:0\"\n\
         [oidc.providers.staff]\ndisplay_name = \"S\"\nissuer = \"https://idp.invalid/\"\n\
         [oidc.providers.staff.ui]\nclient_id = \"ui\"\n",
    )
    .unwrap();
    // Serves until the log says everything wanted, or the process ends.
    let serve = async |wanted: &[&str]| -> String {
        let mut child = tokio::process::Command::new(env!("CARGO_BIN_EXE_ferroacs-server"))
            .arg("--config")
            .arg(&config)
            .env("FERROACS_DATABASE_URL", url.as_str())
            .env("FERROACS_SECRET_KEY", "test-secret-key-0123456789")
            .env("FERROACS_ADMIN_PASSWORD", "admin-password")
            .env("FERROACS_OIDC_STAFF_CLIENT_SECRET", "secret")
            .env_remove("RUST_LOG")
            .stdout(std::process::Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut lines = tokio::io::BufReader::new(child.stdout.take().unwrap()).lines();
        let mut log = String::new();
        let read = async {
            while !wanted.iter().all(|w| log.contains(w)) {
                let Ok(Some(line)) = lines.next_line().await else {
                    break;
                };
                log.push_str(&line);
                log.push('\n');
            }
        };
        let timed_out = tokio::time::timeout(std::time::Duration::from_secs(30), read)
            .await
            .is_err();
        assert!(
            !timed_out && wanted.iter().all(|w| log.contains(w)),
            "{wanted:?} not logged:\n{log}"
        );
        log
    };
    // The background discovery logs the failure without any request asking for it.
    serve(&["create an admin with", "OIDC discovery failed"]).await;
    assert_eq!(count(&pool, "users").await, 0);

    add_user(&pool, "alice", Role::Admin, None).await;
    let alice = user(&pool, "alice").await.unwrap().0;
    users::create_token(&pool, alice.id, "old", "old", None, &Authority::Standing)
        .await
        .unwrap();
    let log = serve(&["API tokens that never expire exist"]).await;
    assert!(!log.contains("create an admin with"), "{log}");
    std::fs::remove_file(&config).unwrap();
}

// ---- what operators and visitors see ------------------------------------------------------

/// Waits until the background discovery has reached the provider.
async fn discovered(server: &common::TestServer, id: &str) {
    let id: ProviderId = id.parse().unwrap();
    for _ in 0..500 {
        let providers = server.state.oidc.as_ref().unwrap();
        if providers.get(&id).unwrap().cache.status().up {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("{id} was never discovered");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn provider_status_is_reported(pool: PgPool) {
    let idp = Idp::start().await;
    let config = config_from(&format!(
        "{}{}",
        provider_toml("staff", &idp.base, ""),
        provider_toml("down", "https://idp.invalid/", ""),
    ));
    let server = common::start(pool.clone(), config).await;
    // Nothing has asked for either provider: discovery runs on its own.
    discovered(&server, "staff").await;
    add_user(&pool, "alice", Role::Admin, Some(&identity(&idp, "sub-1"))).await;
    let mut browser = Browser::new(&server.base);
    let r = browser.get("/auth/oidc/down/login").await;
    assert_eq!(location(&r), login_error("provider_unavailable"));
    // Staff is not affected, and neither is readiness.
    assert_eq!(
        sign_in(&mut browser, &idp, "staff", json!({})).await,
        "/devices"
    );
    assert_eq!(browser.get("/readyz").await.status(), StatusCode::OK);

    let status: Value = browser.get("/api/v1/status").await.json().await.unwrap();
    let providers = status["oidc_providers"].as_array().unwrap();
    assert_eq!(providers[0]["id"], "staff");
    assert_eq!(providers[0]["status"], "up");
    assert_eq!(providers[0]["last_error"], Value::Null);
    assert!(providers[0]["last_jwks_refresh"].is_string(), "{status}");
    assert_eq!(providers[1]["id"], "down");
    assert_eq!(providers[1]["status"], "unavailable");
    assert!(
        providers[1]["last_error"]
            .as_str()
            .unwrap()
            .contains("idp.invalid")
    );
    assert_eq!(providers[1]["last_jwks_refresh"], Value::Null);

    let metrics = browser.get("/metrics").await.text().await.unwrap();
    for line in [
        "ferroacs_oidc_provider_up{provider=\"staff\"} 1",
        "ferroacs_oidc_provider_up{provider=\"down\"} 0",
    ] {
        assert!(metrics.contains(line), "{metrics}");
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn without_oidc_nothing_changes(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut browser = Browser::new(&server.base);
    for path in ["/auth/oidc/staff/login", "/auth/oidc/staff/callback"] {
        assert_eq!(browser.get(path).await.status(), StatusCode::NOT_FOUND);
    }
    let metrics = browser.get("/metrics").await.text().await.unwrap();
    assert!(!metrics.contains("ferroacs_oidc_provider_up"));
    let page = common::render(&pool, common::config(), "/login?error=no_role", "-").await;
    assert!(page.contains("type=\"password\""), "{page}");
    assert!(!page.contains("/auth/oidc/"), "{page}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_sign_in_page_offers_the_providers(pool: PgPool) {
    let idp = Idp::start().await;
    let config = config_from(&format!(
        "{}{}",
        provider_toml("staff", &idp.base, ""),
        provider_toml("down", "https://idp.invalid/", ""),
    ));
    let page = async |path: &str| common::render(&pool, config.clone(), path, "-").await;
    let sign_in = page("/login?return_to=%2Fdevices%3Fq%3Da%26b").await;
    assert!(
        sign_in.contains("href=\"/auth/oidc/staff/login?return_to=%2Fdevices%3Fq%3Da%26b\""),
        "{sign_in}"
    );
    assert!(sign_in.contains("rel=\"external\""), "{sign_in}");
    assert!(sign_in.contains("down login is unavailable"), "{sign_in}");
    assert!(!sign_in.contains("/auth/oidc/down/"), "{sign_in}");
    assert!(!sign_in.contains("type=\"password\""), "{sign_in}");
    assert!(!sign_in.contains("role=\"alert\""), "{sign_in}");

    let failed = page("/login?error=no_role").await;
    assert!(failed.contains("Your account has no role"), "{failed}");
    let made_up = page("/login?error=Call%20this%20number").await;
    assert!(made_up.contains("Sign-in failed"), "{made_up}");
    assert!(
        !made_up.contains("<p class=\"error\" role=\"alert\">Call"),
        "{made_up}"
    );
}
