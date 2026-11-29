//! IdP access tokens on the API, and `ferroacs login` with OIDC, against an in-process IdP
//! (design/OIDC.md §5, §6). This is the only place `ferroacs login` is tested.
use crate::common;
use crate::common::browser::Browser;
use crate::common::cli::{Login, credentials_file, run, start_login, stored_login};
use crate::common::idp::{AUDIENCE, CLI_CLIENT, Idp, SECRET};

use ferroacs_model::ids::Username;
use ferroacs_server::Config;
use ferroacs_storage::users::{self, Authority, OidcIdentity, Role, User};
use reqwest::{Method, StatusCode, Url, header};
use serde_json::{Value, json};
use sqlx::PgPool;

/// A provider with all three clients.
fn provider_toml(id: &str, issuer: &str) -> String {
    format!(
        "[providers.{id}]\ndisplay_name = \"{id} login\"\nissuer = \"{issuer}\"\n\
         [providers.{id}.ui]\nclient_id = \"ferroacs-ui\"\nalgorithms = [\"ES256\"]\n\
         [providers.{id}.cli]\nclient_id = \"{CLI_CLIENT}\"\n\
         [providers.{id}.api]\naudience = \"{AUDIENCE}\"\nalgorithms = [\"ES256\"]\n"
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
    config_from(&(provider_toml("staff", &idp.base) + extra))
}

async fn add_user(pool: &PgPool, name: &str, role: Role, identity: Option<(&Idp, &str)>) {
    let identity = identity.map(|(idp, subject)| OidcIdentity {
        issuer: idp.base.clone(),
        subject: subject.parse().unwrap(),
    });
    users::insert(
        pool,
        users::NewUser {
            username: &Username::try_from(name).unwrap(),
            full_name: "",
            password_hash: None,
            role,
            identity: identity.as_ref(),
        },
    )
    .await
    .unwrap();
}

async fn user(pool: &PgPool, name: &str) -> Option<User> {
    users::list(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.username.as_str() == name)
}

/// A request with `token` as bearer; returns the status and body.
async fn call(
    base: &str,
    token: &str,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("{base}/api/v1{path}"))
        .bearer_auth(token);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let r = request.send().await.unwrap();
    let status = r.status();
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            r.headers()[header::WWW_AUTHENTICATE],
            "Bearer realm=\"ferroacs\""
        );
    }
    (status, r.json().await.unwrap_or(Value::Null))
}

async fn whoami(base: &str, token: &str) -> (StatusCode, Value) {
    call(base, token, Method::GET, "/whoami", None).await
}

// ---- bearer access tokens ------------------------------------------------------------------

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn an_access_token_signs_in_a_linked_user_only(pool: PgPool) {
    let idp = Idp::start().await;
    // Everything that would create or link a user at UI login.
    let provisioning = "[providers.staff.provisioning]\njit = true\nlink_by_username = true";
    let server = common::start(pool.clone(), staff(&idp, provisioning)).await;
    add_user(&pool, "alice", Role::Operator, Some((&idp, "sub-1"))).await;
    add_user(&pool, "bob", Role::Operator, None).await;

    let renaming = json!({"preferred_username": "alicia", "name": "Alicia Else"});
    let (status, who) = whoami(&server.base, &idp.access_token(&renaming)).await;
    assert_eq!(status, StatusCode::OK, "{who}");
    // Without a role map the stored role applies; names come from UI logins only.
    assert_eq!(who["username"], "alice");
    assert_eq!(who["role"], "operator");
    assert_eq!(who["full_name"], "");

    for claims in [
        json!({"sub": "sub-2", "preferred_username": "bob"}),
        json!({"sub": "sub-3", "preferred_username": "carol"}),
    ] {
        let (status, v) = whoami(&server.base, &idp.access_token(&claims)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{v}");
        let error = v["error"].as_str().unwrap();
        assert!(error.starts_with("not_provisioned: "), "{error}");
    }
    assert_eq!(users::count(&pool).await.unwrap(), 2);
    let linked = users::list_with_identities(&pool).await.unwrap();
    assert!(
        linked
            .iter()
            .any(|(u, i)| u.username.as_str() == "bob" && i.is_none())
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_role_map_applies_to_every_access_token(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, ROLE_MAP)).await;
    add_user(&pool, "alice", Role::ReadOnly, Some((&idp, "sub-1"))).await;
    let create = json!({"name": "GW", "vendor": "", "description": "", "protocol": "cwmp"});

    let admin = idp.access_token(&json!({"groups": ["admins", "readers"]}));
    let (status, v) = call(
        &server.base,
        &admin,
        Method::POST,
        "/unit-types",
        Some(create.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(user(&pool, "alice").await.unwrap().role, Role::Admin);

    let reader = idp.access_token(&json!({"groups": ["readers"]}));
    let mut second = create;
    second["name"] = json!("GW2");
    let (status, _) = call(
        &server.base,
        &reader,
        Method::POST,
        "/unit-types",
        Some(second),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(user(&pool, "alice").await.unwrap().role, Role::ReadOnly);

    for claims in [json!({}), json!({"groups": ["others"]})] {
        let (status, v) = whoami(&server.base, &idp.access_token(&claims)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{claims}: {v}");
        assert!(v["error"].as_str().unwrap().starts_with("no_role: "), "{v}");
    }
    // A refused token changes nothing.
    assert_eq!(user(&pool, "alice").await.unwrap().role, Role::ReadOnly);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn other_bearer_tokens_are_refused(pool: PgPool) {
    let idp = Idp::start().await;
    let elsewhere = Idp::start().await;
    // `closed` takes no access tokens; `down` cannot be reached.
    let toml = provider_toml("staff", &idp.base)
        + &format!(
            "[providers.closed]\ndisplay_name = \"Closed\"\nissuer = \"{}/closed\"\n\
             [providers.closed.cli]\nclient_id = \"x\"\n\
             [providers.down]\ndisplay_name = \"Down\"\nissuer = \"http://127.0.0.1:1/down\"\n\
             [providers.down.api]\naudience = \"{AUDIENCE}\"\nalgorithms = [\"ES256\"]\n",
            idp.base
        );
    let server = common::start(pool.clone(), config_from(&toml)).await;
    add_user(&pool, "alice", Role::Admin, Some((&idp, "sub-1"))).await;
    let status = async |token: String| whoami(&server.base, &token).await.0;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();

    assert_eq!(status(idp.access_token(&json!({}))).await, StatusCode::OK);
    for claims in [
        json!({"aud": "another-api"}),
        json!({"exp": now - 600}),
        json!({"scope": null}),
        json!({"nonce": "n"}),
        json!({"aud": [AUDIENCE, "ferroacs-ui"]}),
        json!({"iss": "https://unknown.example.com"}),
        json!({"iss": format!("{}/closed", idp.base)}),
    ] {
        let token = idp.access_token(&claims);
        assert_eq!(status(token).await, StatusCode::UNAUTHORIZED, "{claims}");
    }
    // Signed by someone else, claiming to be the configured IdP.
    let forged = elsewhere.access_token(&json!({"iss": idp.base}));
    assert_eq!(status(forged).await, StatusCode::UNAUTHORIZED);
    assert_eq!(status("a.b.c".into()).await, StatusCode::UNAUTHORIZED);
    let unavailable = idp.access_token(&json!({"iss": "http://127.0.0.1:1/down"}));
    assert_eq!(status(unavailable).await, StatusCode::SERVICE_UNAVAILABLE);
}

/// The ID token is signed by the same keys, and is stored and passed through the browser.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_id_token_of_a_ui_login_is_no_access_token(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(&pool, "alice", Role::Admin, Some((&idp, "sub-1"))).await;
    let mut browser = Browser::new(&server.base);
    let r = browser.get("/auth/oidc/staff/login").await;
    let request = Url::parse(&common::browser::location(&r)).unwrap();
    // Even one that would pass for an access token on its claims.
    let code = idp.authorize(
        &request,
        &json!({"scope": "openid", "aud": ["ferroacs-ui", AUDIENCE], "azp": "ferroacs-ui"}),
    );
    let state = common::browser::param(&request, "state");
    let callback = format!(
        "/auth/oidc/staff/callback?code={code}&state={state}&iss={}",
        idp.base
    );
    browser.get(&callback).await;
    assert!(browser.whoami().await.is_some());
    let id_token: String = sqlx::query_scalar("SELECT id_token FROM ui_sessions")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(
        whoami(&server.base, &id_token).await.0,
        StatusCode::UNAUTHORIZED
    );
}

/// A short-lived access token must not be turned into an API token that lasts for months.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn an_access_token_creates_no_api_token(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(&pool, "alice", Role::Admin, Some((&idp, "sub-1"))).await;
    let access = idp.access_token(&json!({}));
    for body in [
        json!({"name": "t", "days": 90}),
        json!({"name": "t", "days": 1}),
        json!({"name": "t"}),
    ] {
        let (status, v) = call(
            &server.base,
            &access,
            Method::POST,
            "/tokens",
            Some(body.clone()),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{body}: {v}");
        let error = v["error"].as_str().unwrap();
        assert!(error.contains("ferroacs-server token create"), "{error}");
    }
    let tokens: i64 = sqlx::query_scalar("SELECT count(*) FROM api_tokens")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(tokens, 0);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn api_tokens_work_beside_access_tokens(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), staff(&idp, "")).await;
    add_user(&pool, "alice", Role::Admin, Some((&idp, "sub-1"))).await;
    let id = user(&pool, "alice").await.unwrap().id;
    // As `ferroacs-server token create` makes one.
    let api_token = ferroacs_server::api::new_token_secret();
    let expires = time::OffsetDateTime::now_utc() + time::Duration::days(1);
    users::create_token(
        &pool,
        id,
        "t",
        &api_token,
        Some(expires),
        &Authority::Standing,
    )
    .await
    .unwrap();
    let access = idp.access_token(&json!({}));
    assert_eq!(whoami(&server.base, &api_token).await.0, StatusCode::OK);
    assert_eq!(whoami(&server.base, &access).await.0, StatusCode::OK);

    // Unlinking ends both.
    users::set_identity(&pool, id, None).await.unwrap();
    assert_eq!(
        whoami(&server.base, &api_token).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(whoami(&server.base, &access).await.0, StatusCode::FORBIDDEN);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn without_oidc_there_are_no_access_tokens(pool: PgPool) {
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), common::config()).await;
    add_user(&pool, "alice", Role::Admin, Some((&idp, "sub-1"))).await;
    let token = idp.access_token(&json!({}));
    assert_eq!(
        whoami(&server.base, &token).await.0,
        StatusCode::UNAUTHORIZED
    );
    let config: Value = reqwest::get(format!("{}/api/v1/auth/config", server.base))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(config, json!({"oidc": false, "providers": []}));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_auth_config_lists_the_cli_providers(pool: PgPool) {
    let idp = Idp::start().await;
    let toml = provider_toml("staff", &idp.base)
        + "[providers.web]\ndisplay_name = \"Web only\"\nissuer = \"https://web.example.com\"\n\
           [providers.web.ui]\nclient_id = \"w\"\n";
    let server = common::start(pool, config_from(&toml)).await;
    let r = reqwest::get(format!("{}/api/v1/auth/config", server.base))
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let text = r.text().await.unwrap();
    assert!(!text.contains(SECRET), "{text}");
    assert_eq!(
        serde_json::from_str::<Value>(&text).unwrap(),
        json!({"oidc": true, "providers": [{
            "id": "staff", "display_name": "staff login", "issuer": idp.base,
            "cli": {"client_id": CLI_CLIENT, "scopes": ["openid", "offline_access", "profile"]},
            "audience": AUDIENCE,
        }]})
    );
}

// ---- ferroacs login ------------------------------------------------------------------------

/// A server where `alice` signs in through `idp`.
async fn server_with_alice(pool: &PgPool, idp: &Idp) -> common::TestServer {
    let server = common::start(pool.clone(), staff(idp, "")).await;
    add_user(pool, "alice", Role::Admin, Some((idp, "sub-1"))).await;
    server
}

/// Delivers the IdP's answer to the CLI's loopback listener, as the browser does.
async fn redirect_back(idp: &Idp, authorize: &str, claims: Option<Value>) -> reqwest::Response {
    let request = Url::parse(authorize).unwrap();
    let param = |name: &str| common::browser::param(&request, name);
    let mut url = Url::parse(&param("redirect_uri")).unwrap();
    url.query_pairs_mut()
        .append_pair("state", &param("state"))
        .append_pair("iss", &idp.base);
    match claims {
        Some(claims) => {
            let code = idp.authorize(&request, &claims);
            url.query_pairs_mut().append_pair("code", &code);
        }
        None => {
            url.query_pairs_mut().append_pair("error", "access_denied");
        }
    }
    reqwest::get(url).await.unwrap()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_signs_in_over_the_loopback_redirect(pool: PgPool) {
    let idp = Idp::start().await;
    let server = server_with_alice(&pool, &idp).await;
    let file = credentials_file("loopback");
    let mut login = start_login(
        &server.base,
        &file,
        &["login", "--no-browser"],
        Login::default(),
    );
    let url = login.shown_url().await;
    assert!(url.starts_with(&format!("{}/authorize?", idp.base)));
    let request = Url::parse(&url).unwrap();
    let redirect = common::browser::param(&request, "redirect_uri");
    assert!(redirect.starts_with("http://127.0.0.1:"), "{redirect}");
    let r = redirect_back(&idp, &url, Some(json!({}))).await;
    assert_eq!(r.status(), StatusCode::OK);
    let out = login.finish().await.unwrap();
    assert_eq!(
        out,
        format!("logged in to {} as alice through staff login", server.base)
    );
    assert_eq!(
        idp.state().asked,
        Some((
            Some(AUDIENCE.into()),
            Some("openid offline_access profile".into())
        ))
    );
    let saved = stored_login(&file, &server.base);
    assert_eq!(saved["provider_id"], "staff");
    assert_eq!(saved["username"], "alice");
    let whoami = run(&server.base, &file, &["whoami"]).await.unwrap();
    assert!(whoami.contains("alice"), "{whoami}");
    // A fresh token is used as it is.
    assert_eq!(idp.state().refreshes, 0);
    let args = ["token", "create", "ci", "--days", "30", "--raw"];
    let error = run(&server.base, &file, &args).await.unwrap_err();
    assert!(error.to_string().contains("403"), "{error}");

    let refresh = saved["refresh_token"].as_str().unwrap().to_owned();
    let out = run(&server.base, &file, &["logout"]).await.unwrap();
    assert_eq!(out, format!("logged out of {}", server.base));
    assert_eq!(idp.state().revoked, vec![refresh]);
    assert!(stored_login(&file, &server.base).is_null());
    let error = run(&server.base, &file, &["whoami"]).await.unwrap_err();
    assert!(
        error.to_string().contains("run `ferroacs login`"),
        "{error}"
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_opens_the_browser_and_falls_back_to_a_code(pool: PgPool) {
    let idp = Idp::start().await;
    let server = server_with_alice(&pool, &idp).await;
    let file = credentials_file("browser");

    let with_browser = Login {
        browser: true,
        ..Login::default()
    };
    let mut login = start_login(&server.base, &file, &["login"], with_browser);
    let url = login.opened().await;
    redirect_back(&idp, &url, Some(json!({}))).await;
    login.finish().await.unwrap();
    let first = stored_login(&file, &server.base)["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // No browser to open: a code to enter elsewhere.
    let mut login = start_login(&server.base, &file, &["login"], Login::default());
    let code = login.shown_code().await;
    idp.decide(&code, Some(json!({})));
    login.finish().await.unwrap();
    assert_ne!(
        stored_login(&file, &server.base)["refresh_token"],
        json!(first)
    );
    // Keycloak keeps both in one session, so revoking the replaced login would end the new
    // one with it.
    assert_eq!(idp.state().revoked, Vec::<String>::new());
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_refreshes_a_token_that_is_running_out(pool: PgPool) {
    let idp = Idp::start().await;
    let server = server_with_alice(&pool, &idp).await;
    let file = credentials_file("refresh");
    // Shorter than the margin at which the CLI refreshes.
    idp.state().access_lifetime = 30;
    let mut login = start_login(
        &server.base,
        &file,
        &["login", "--device"],
        Login::default(),
    );
    let code = login.shown_code().await;
    idp.decide(&code, Some(json!({})));
    login.finish().await.unwrap();
    let before = stored_login(&file, &server.base);

    run(&server.base, &file, &["whoami"]).await.unwrap();
    let after = stored_login(&file, &server.base);
    assert_eq!(idp.state().refreshes, 1);
    assert_ne!(after["access_token"], before["access_token"]);
    assert_ne!(after["refresh_token"], before["refresh_token"]);

    // Two commands at once take turns, so neither spends a token the other has used.
    let (a, b) = tokio::join!(
        run(&server.base, &file, &["whoami"]),
        run(&server.base, &file, &["whoami"]),
    );
    a.unwrap();
    b.unwrap();
    assert_eq!(idp.state().refreshes, 3);

    // The login ends at the IdP.
    idp.state().refresh_tokens.clear();
    let error = run(&server.base, &file, &["whoami"]).await.unwrap_err();
    let error = format!("{error:#}");
    assert!(error.contains("run `ferroacs login` again"), "{error}");
    assert!(error.contains("invalid_grant"), "{error}");
    // What asks the server nothing still works, and so does an API token.
    run(&server.base, &file, &["param", "validate", "RW"])
        .await
        .unwrap();
    let error = common::cli::run_with_token(&server.base, &file, "fa_nope", &["whoami"])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("401"), "{error}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_reports_why_a_login_failed(pool: PgPool) {
    let idp = Idp::start().await;
    let server = server_with_alice(&pool, &idp).await;
    let file = credentials_file("failures");
    let start = |args: &[&str]| start_login(&server.base, &file, args, Login::default());

    let mut login = start(&["login", "--no-browser"]);
    let url = login.shown_url().await;
    redirect_back(&idp, &url, None).await;
    let error = login.finish().await.unwrap_err().to_string();
    assert!(error.contains("access_denied"), "{error}");

    let mut login = start(&["login", "--device"]);
    let code = login.shown_code().await;
    idp.decide(&code, None);
    let error = format!("{:#}", login.finish().await.unwrap_err());
    assert!(error.contains("access_denied"), "{error}");

    // Signed in at the IdP, unknown to ferroacs: nothing is kept.
    let mut login = start(&["login", "--device"]);
    let code = login.shown_code().await;
    idp.decide(&code, Some(json!({"sub": "stranger"})));
    let error = format!("{:#}", login.finish().await.unwrap_err());
    assert!(error.contains("not_provisioned"), "{error}");
    assert_eq!(idp.state().revoked, Vec::<String>::new());
    assert!(stored_login(&file, &server.base).is_null());

    for args in [
        &["login", "--username", "alice"][..],
        &["login", "--password", "secret-password"],
    ] {
        let error = run(&server.base, &file, args)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("identity provider"), "{error}");
    }
    let plain = common::start(pool.clone(), common::config()).await;
    for flag in ["--device", "--no-browser", "--provider=staff"] {
        let error = run(&plain.base, &file, &["login", flag])
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not use OIDC"), "{error}");
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_chooses_among_providers(pool: PgPool) {
    let idp = Idp::start().await;
    let partners = Idp::start().await;
    let toml = provider_toml("staff", &idp.base) + &provider_toml("partners", &partners.base);
    let server = common::start(pool.clone(), config_from(&toml)).await;
    add_user(&pool, "paula", Role::ReadOnly, Some((&partners, "sub-1"))).await;
    add_user(&pool, "alice", Role::ReadOnly, Some((&idp, "sub-1"))).await;
    let file = credentials_file("providers");

    let mut login = start_login(
        &server.base,
        &file,
        &["login", "--no-browser"],
        Login::default(),
    );
    let error = login.finish().await.unwrap_err().to_string();
    assert!(error.contains("staff, partners"), "{error}");

    // Named, or chosen when asked.
    for (args, answer) in [
        (&["login", "--device", "--provider", "partners"][..], None),
        (&["login", "--device"], Some("partners")),
    ] {
        let terminal = Login {
            answer,
            ..Login::default()
        };
        let mut login = start_login(&server.base, &file, args, terminal);
        let code = login.shown_code().await;
        partners.decide(&code, Some(json!({})));
        let out = login.finish().await.unwrap();
        assert!(out.contains("as paula through partners login"), "{out}");
    }

    // A login at another provider is independent of the one it replaces, which is revoked.
    let replaced = stored_login(&file, &server.base)["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let args = ["login", "--device", "--provider", "staff"];
    let mut login = start_login(&server.base, &file, &args, Login::default());
    let code = login.shown_code().await;
    idp.decide(&code, Some(json!({})));
    login.finish().await.unwrap();
    assert_eq!(partners.state().revoked, vec![replaced]);
    assert_eq!(idp.state().revoked, Vec::<String>::new());
}
