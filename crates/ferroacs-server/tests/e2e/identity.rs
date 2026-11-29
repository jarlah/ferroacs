//! Users and OIDC identities: linking them through the API, the CLI and the server
//! subcommands, revocation, credential limits and the expired-row sweep. Signing in through a
//! provider is in `oidc_flow`.
use crate::common;

use clap::Parser;
use ferroacs_model::ids::{ProviderId, Username};
use ferroacs_server::Config;
use ferroacs_storage::StorageError;
use ferroacs_storage::users::{self, Authority, Role};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

// `.invalid` never resolves, so discovery fails without touching the network.
const STAFF_ISSUER: &str = "https://idp.invalid/realms/ferroacs";
const PARTNERS_ISSUER: &str = "https://partners.invalid/";
/// An API token of the admin made by [`create_admin`].
const ADMIN_TOKEN: &str = "admin-token";

/// Two providers that cannot be reached; nothing here signs in through them.
fn oidc_toml() -> String {
    format!(
        r#"
        [providers.staff]
        display_name = "Contoso"
        issuer = "{STAFF_ISSUER}"
        [providers.staff.ui]
        client_id = "ferroacs-ui"
        [providers.partners]
        display_name = "Partner login"
        issuer = "{PARTNERS_ISSUER}"
        [providers.partners.cli]
        client_id = "ferroacs-cli"
        "#
    )
}

fn config_with_oidc() -> Config {
    let mut c = common::config();
    c.oidc = Some(toml::from_str(&oidc_toml()).unwrap());
    c.oidc.as_ref().unwrap().validate().unwrap();
    c
}

async fn create_admin(pool: &PgPool) {
    let hash = ferroacs_server::api::hash_password("admin-pass").unwrap();
    let admin = users::create(
        pool,
        &Username::try_from("admin").unwrap(),
        "Admin",
        &hash,
        Role::Admin,
    )
    .await
    .unwrap();
    users::create_token(pool, admin, "test", ADMIN_TOKEN, None, &Authority::Standing)
        .await
        .unwrap();
}

async fn send(
    server: &common::TestServer,
    method: Method,
    path: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let mut r = reqwest::Client::new()
        .request(method, format!("{}/api/v1{path}", server.base))
        .bearer_auth(ADMIN_TOKEN);
    if let Some(b) = body {
        r = r.json(&b);
    }
    let resp = r.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    (
        status,
        serde_json::from_str(&text).unwrap_or(Value::String(text)),
    )
}

async fn identity_of(pool: &PgPool, username: &str) -> Option<(String, String)> {
    users::list_with_identities(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|(u, _)| u.username.as_str() == username)
        .unwrap()
        .1
        .map(|i| (i.issuer, i.subject.to_string()))
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn api_links_users_to_identities(pool: PgPool) {
    let server = common::start(pool.clone(), config_with_oidc()).await;
    create_admin(&pool).await;
    let link = |s: &str| Some((STAFF_ISSUER.to_owned(), s.to_owned()));

    // There are no passwords, and a provider must be a configured one.
    for body in [
        json!({"username": "nopw", "role": "operator", "password": "long-enough"}),
        json!({"username": "nopw", "role": "operator", "password": "long-enough",
               "oidc": {"provider": "staff", "subject": "x"}}),
        json!({"username": "nopw", "role": "operator",
               "oidc": {"provider": "ghost", "subject": "x"}}),
    ] {
        let (s, v) = send(&server, Method::POST, "/users", Some(body.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{body}: {v}");
    }
    // A user can be made first and linked later.
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "later", "role": "operator"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    assert_eq!(identity_of(&pool, "later").await, None);
    let (s, _) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "nopw", "role": "operator",
                    "oidc": {"provider": "staff", "subject": ""}})),
    )
    .await;
    assert!(s.is_client_error(), "empty subject: {s}");

    // With two providers, one must be named.
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "nopw", "role": "operator", "oidc": {"subject": "x"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(
        v["error"].as_str().unwrap().contains("staff, partners"),
        "{v}"
    );

    // A linked user.
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "olga", "role": "operator",
                    "oidc": {"provider": "staff", "subject": "sub-olga"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let olga = v["id"].as_i64().unwrap();
    assert_eq!(identity_of(&pool, "olga").await, link("sub-olga"));
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "pat", "role": "read_only",
                    "oidc": {"provider": "partners", "subject": "sub-pat"}})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let pat = v["id"].as_i64().unwrap();

    // The list shows provider ids.
    let (_, list) = send(&server, Method::GET, "/users", None).await;
    let provider = |name: &str| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|u| u["username"] == name)
            .unwrap()["provider"]
            .clone()
    };
    assert_eq!(provider("olga"), json!("staff"));
    assert_eq!(provider("pat"), json!("partners"));
    assert_eq!(provider("admin"), Value::Null);

    // One identity belongs to one user; the same subject at another issuer is another one.
    let path = format!("/users/{pat}/oidc-identity");
    let taken = json!({"provider": "staff", "subject": "sub-olga"});
    let (s, v) = send(&server, Method::PUT, &path, Some(taken)).await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().unwrap().contains("identity"), "{v}");
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "twin", "role": "operator",
                    "oidc": {"provider": "staff", "subject": "sub-olga"}})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().unwrap().contains("identity"), "{v}");
    let (s, v) = send(
        &server,
        Method::PUT,
        &path,
        Some(json!({"provider": "partners", "subject": "sub-olga"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");

    // Updating a user keeps the link and cannot change it.
    let olga_path = format!("/users/{olga}");
    let (s, _) = send(
        &server,
        Method::PUT,
        &olga_path,
        Some(json!({"username": "olga", "role": "read_only",
                    "oidc": {"provider": "staff", "subject": "other"}})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(
        &server,
        Method::PUT,
        &olga_path,
        Some(json!({"username": "olga", "role": "read_only", "password": "new-password"})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    let (s, _) = send(
        &server,
        Method::PUT,
        &olga_path,
        Some(json!({"username": "olga", "role": "read_only", "password": ""})),
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(identity_of(&pool, "olga").await, link("sub-olga"));

    // Unlink; unknown users are reported.
    let (s, _) = send(
        &server,
        Method::DELETE,
        &format!("{olga_path}/oidc-identity"),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(identity_of(&pool, "olga").await, None);
    let (s, _) = send(&server, Method::DELETE, "/users/999999/oidc-identity", None).await;
    assert_eq!(s, StatusCode::NOT_FOUND);

    // Admins only.
    let pat = ferroacs_model::ids::UserId(pat);
    users::create_token(&pool, pat, "t", "pat-token", None, &Authority::Standing)
        .await
        .unwrap();
    let r = reqwest::Client::new()
        .delete(format!("{}/api/v1{path}", server.base))
        .bearer_auth("pat-token")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);
}

/// Gives a user a UI session and an API token.
async fn give_access(pool: &PgPool, username: &str, secret: &str) {
    let user = users::by_username(pool, username).await.unwrap().unwrap().0;
    users::create_session(
        pool,
        user.id,
        secret,
        time::Duration::hours(1),
        &Authority::Standing,
    )
    .await
    .unwrap();
    users::create_token(pool, user.id, "t", secret, None, &Authority::Standing)
        .await
        .unwrap();
}

/// Whether the session and the token made by [`give_access`] still work.
async fn has_access(pool: &PgPool, secret: &str) -> (bool, bool) {
    (
        users::user_for_session(pool, secret, false)
            .await
            .unwrap()
            .is_some(),
        users::user_for_token(pool, secret, false)
            .await
            .unwrap()
            .is_some(),
    )
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn changing_a_link_revokes_sessions_and_tokens(pool: PgPool) {
    let mut config = config_with_oidc();
    config
        .oidc
        .as_mut()
        .unwrap()
        .providers
        .shift_remove(&"partners".parse::<ProviderId>().unwrap());
    let server = common::start(pool.clone(), config).await;
    create_admin(&pool).await;
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "olga", "role": "operator"})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{v}");
    let path = format!("/users/{}/oidc-identity", v["id"]);
    give_access(&pool, "olga", "olga-1").await;
    give_access(&pool, "admin", "bystander").await;
    let put = async |subject: &str| {
        // The only provider is implied.
        let (s, v) = send(
            &server,
            Method::PUT,
            &path,
            Some(json!({ "subject": subject })),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "{v}");
        v["revoked"].clone()
    };
    let nothing = json!({"sessions": 0, "api_tokens": 0});
    let all = json!({"sessions": 1, "api_tokens": 1});

    // Linking a user for the first time, or again to the same identity, takes nothing.
    assert_eq!(put("first").await, nothing);
    assert_eq!(put("first").await, nothing);
    assert_eq!(
        identity_of(&pool, "olga").await,
        Some((STAFF_ISSUER.into(), "first".into()))
    );
    assert_eq!(has_access(&pool, "olga-1").await, (true, true));

    // A failed relink takes nothing either.
    let admin = users::by_username(&pool, "admin").await.unwrap().unwrap().0;
    let taken = users::OidcIdentity {
        issuer: STAFF_ISSUER.into(),
        subject: "taken".parse().unwrap(),
    };
    users::set_identity(&pool, admin.id, Some(&taken))
        .await
        .unwrap();
    let (s, _) = send(
        &server,
        Method::PUT,
        &path,
        Some(json!({"subject": "taken"})),
    )
    .await;
    assert_eq!(s, StatusCode::CONFLICT);
    assert_eq!(has_access(&pool, "olga-1").await, (true, true));

    // Relinking and unlinking do.
    assert_eq!(put("second").await, all);
    assert_eq!(has_access(&pool, "olga-1").await, (false, false));
    give_access(&pool, "olga", "olga-2").await;
    let (s, v) = send(&server, Method::DELETE, &path, None).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(v["revoked"], all);
    assert_eq!(has_access(&pool, "olga-2").await, (false, false));
    // Other users keep their access.
    assert_eq!(has_access(&pool, "bystander").await, (true, true));
}

/// Waits until `n` queries of this database are held back by a lock.
async fn lock_waiters(pool: &PgPool, n: i64) {
    for _ in 0..500 {
        let waiting: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_stat_activity
             WHERE datname = current_database() AND wait_event_type = 'Lock'",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        if waiting >= n {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("expected {n} queries waiting for a lock");
}

/// A caller authenticated just before a relink must not get a token or session just after it.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn credentials_created_during_a_relink_are_refused(pool: PgPool) {
    create_admin(&pool).await;
    let admin = users::by_username(&pool, "admin").await.unwrap().unwrap().0;
    let identity = |subject: &str| users::OidcIdentity {
        issuer: STAFF_ISSUER.into(),
        subject: subject.parse().unwrap(),
    };
    let (old, new) = (identity("old"), identity("new"));
    users::set_identity(&pool, admin.id, Some(&old))
        .await
        .unwrap();
    give_access(&pool, "admin", "held").await;

    // Holding the old token's row stops the relink after it has locked the user.
    let mut holder = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM api_tokens FOR UPDATE")
        .execute(&mut *holder)
        .await
        .unwrap();
    let relink = tokio::spawn({
        let (pool, new) = (pool.clone(), new.clone());
        async move { users::set_identity(&pool, admin.id, Some(&new)).await }
    });
    lock_waiters(&pool, 1).await;
    let token = tokio::spawn({
        let pool = pool.clone();
        async move {
            let held = Authority::api_token("held");
            users::create_token(&pool, admin.id, "late", "late", None, &held).await
        }
    });
    let session = tokio::spawn({
        let (pool, old) = (pool.clone(), old.clone());
        async move {
            let ttl = time::Duration::hours(1);
            users::create_session(&pool, admin.id, "late", ttl, &Authority::Identity(old)).await
        }
    });
    lock_waiters(&pool, 3).await;
    holder.rollback().await.unwrap();

    relink.await.unwrap().unwrap();
    let token = token.await.unwrap();
    assert!(matches!(token, Err(StorageError::Revoked)), "{token:?}");
    let session = session.await.unwrap();
    assert!(matches!(session, Err(StorageError::Revoked)), "{session:?}");
    assert_eq!(has_access(&pool, "late").await, (false, false));

    // What still holds is accepted, and a revoked session is not.
    let ttl = time::Duration::hours(1);
    let current = Authority::Identity(new);
    users::create_session(&pool, admin.id, "fresh", ttl, &current)
        .await
        .unwrap();
    let fresh = Authority::session("fresh");
    users::create_token(&pool, admin.id, "t", "fresh", None, &fresh)
        .await
        .unwrap();
    assert_eq!(has_access(&pool, "fresh").await, (true, true));
    let gone = Authority::session("held");
    let refused = users::create_token(&pool, admin.id, "t", "other", None, &gone).await;
    assert!(matches!(refused, Err(StorageError::Revoked)), "{refused:?}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn passwords_and_token_lifetimes_are_bounded(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    create_admin(&pool).await;
    let admin = users::by_username(&pool, "admin").await.unwrap().unwrap().0;

    let update = |password: &str| {
        json!({"username": "admin", "full_name": "Admin", "role": "admin",
               "password": password})
    };
    let path = format!("/users/{}", admin.id);
    let (s, v) = send(&server, Method::PUT, &path, Some(update("short"))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{v}");
    // An empty password keeps the current one, which `send` goes on using.
    let (s, v) = send(&server, Method::PUT, &path, Some(update(""))).await;
    assert_eq!(s, StatusCode::OK, "{v}");

    for days in [i64::MIN, -1, 0, 36_501, i64::MAX] {
        let body = json!({"name": "t", "days": days});
        let (s, v) = send(&server, Method::POST, "/tokens", Some(body)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{days}: {v}");
    }
    for body in [
        json!({"name": "t"}),
        json!({"name": "t", "days": 1}),
        json!({"name": "t", "days": 36_500}),
    ] {
        let (s, v) = send(&server, Method::POST, "/tokens", Some(body.clone())).await;
        assert_eq!(s, StatusCode::OK, "{body}: {v}");
        // A token can issue another one while it is valid.
        let r = reqwest::Client::new()
            .post(format!("{}/api/v1/tokens", server.base))
            .bearer_auth(v["token"].as_str().unwrap())
            .json(&json!({"name": "child"}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn without_oidc_users_cannot_be_linked(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    create_admin(&pool).await;
    let identity = json!({"provider": "staff", "subject": "s"});
    let (s, v) = send(
        &server,
        Method::POST,
        "/users",
        Some(json!({"username": "olga", "role": "operator", "oidc": identity})),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert!(
        v["error"].as_str().unwrap().contains("not configured"),
        "{v}"
    );
    let (s, _) = send(
        &server,
        Method::PUT,
        "/users/1/oidc-identity",
        Some(identity),
    )
    .await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    // Links left from an earlier configuration can still be cleared.
    let (s, _) = send(&server, Method::DELETE, "/users/1/oidc-identity", None).await;
    assert_eq!(s, StatusCode::OK);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_links_users(pool: PgPool) {
    let server = common::start(pool.clone(), config_with_oidc()).await;
    create_admin(&pool).await;
    let cli = async |args: &[&str]| {
        let mut v = vec![
            "ferroacs",
            "--url",
            &server.base,
            "--token",
            ADMIN_TOKEN,
            "--json",
        ];
        v.extend_from_slice(args);
        ferroacs_cli::run(ferroacs_cli::Cli::try_parse_from(v).unwrap()).await
    };
    let created = cli(&[
        "user",
        "create",
        "olga",
        "--provider",
        "staff",
        "--oidc-subject",
        "sub-olga",
    ])
    .await
    .unwrap();
    let id = serde_json::from_str::<Value>(&created).unwrap()["id"]
        .as_i64()
        .unwrap()
        .to_string();
    let (_, hash) = users::by_username(&pool, "olga").await.unwrap().unwrap();
    assert_eq!(hash, None);
    assert!(cli(&["user", "list"]).await.unwrap().contains("\"staff\""));

    cli(&[
        "user",
        "set-subject",
        &id,
        "--provider",
        "partners",
        "--oidc-subject",
        "p-olga",
    ])
    .await
    .unwrap();
    assert_eq!(
        identity_of(&pool, "olga").await,
        Some((PARTNERS_ISSUER.into(), "p-olga".into()))
    );
    // Without --provider the server decides, and with two providers it cannot.
    let e = cli(&["user", "set-subject", &id, "--oidc-subject", "x"])
        .await
        .unwrap_err();
    assert!(e.to_string().contains("staff, partners"), "{e}");
    cli(&["user", "unset-subject", &id]).await.unwrap();
    assert_eq!(identity_of(&pool, "olga").await, None);
}

/// Runs the real binary against the test database, with no secret key and no client secret.
/// Returns whether it succeeded, its stdout and its stderr.
async fn server_cli(
    pool: &PgPool,
    config: &std::path::Path,
    args: &[&str],
) -> (bool, String, String) {
    let database: String = sqlx::query_scalar("SELECT current_database()::text")
        .fetch_one(pool)
        .await
        .unwrap();
    let mut url = reqwest::Url::parse(&std::env::var("DATABASE_URL").unwrap()).unwrap();
    url.set_path(&database);
    let out = tokio::process::Command::new(env!("CARGO_BIN_EXE_ferroacs-server"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("FERROACS_DATABASE_URL", url.as_str())
        .env_remove("FERROACS_SECRET_KEY")
        .env_remove("FERROACS_OIDC_STAFF_CLIENT_SECRET")
        .env_remove("RUST_LOG")
        .output()
        .await
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (out.status.success(), text(out.stdout), text(out.stderr))
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn server_subcommands_bootstrap_and_recover(pool: PgPool) {
    let dir = std::env::temp_dir().join(format!(
        "ferroacs-admin-{}-{}",
        std::process::id(),
        std::time::UNIX_EPOCH.elapsed().unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let one = dir.join("one.toml");
    std::fs::write(
        &one,
        format!(
            "[oidc]\napi_token_max_days = 7\n[oidc.providers.staff]\ndisplay_name = \"S\"\nissuer = \"{STAFF_ISSUER}\"\n[oidc.providers.staff.ui]\nclient_id = \"ui\"\n"
        ),
    )
    .unwrap();
    let two = dir.join("two.toml");
    std::fs::write(&two, oidc_toml().replace("[providers.", "[oidc.providers.")).unwrap();
    let ok = async |config: &std::path::Path, args: &[&str]| {
        let (success, out, err) = server_cli(&pool, config, args).await;
        assert!(success, "{args:?}: {err}");
        out.trim().to_owned()
    };
    let fails = async |config: &std::path::Path, args: &[&str], expected: &str| {
        let (success, _, err) = server_cli(&pool, config, args).await;
        assert!(!success && err.contains(expected), "{args:?}: {err}");
    };

    // A user without an identity can be made, to be linked later. Nothing warns that they
    // have no password: nobody has one.
    let (success, out, err) = server_cli(
        &pool,
        &one,
        &[
            "user",
            "create",
            "--username",
            "carol",
            "--role",
            "read_only",
        ],
    )
    .await;
    assert!(success, "{err}");
    assert_eq!(out.trim(), "created user carol (read_only)");
    assert!(!err.contains("password"), "{err}");

    // The only provider is implied.
    ok(
        &one,
        &[
            "user",
            "create",
            "--username",
            "alice",
            "--role",
            "admin",
            "--full-name",
            "Alice A",
            "--oidc-subject",
            "sub-alice",
        ],
    )
    .await;
    assert_eq!(
        identity_of(&pool, "alice").await,
        Some((STAFF_ISSUER.into(), "sub-alice".into()))
    );
    ok(
        &one,
        &["user", "create", "--username", "bob", "--role", "operator"],
    )
    .await;
    assert_eq!(identity_of(&pool, "bob").await, None);
    fails(
        &one,
        &["user", "create", "--username", "bob", "--role", "admin"],
        "already exists",
    )
    .await;
    fails(
        &one,
        &[
            "user",
            "set-subject",
            "--username",
            "bob",
            "--oidc-subject",
            "sub-alice",
        ],
        "already linked",
    )
    .await;

    // Several providers must be told apart.
    let relink = [
        "user",
        "set-subject",
        "--username",
        "bob",
        "--oidc-subject",
        "sub-bob",
    ];
    fails(&two, &relink, "staff, partners").await;
    fails(
        &two,
        &[&relink[..], &["--provider", "ghost"]].concat(),
        "unknown provider ghost",
    )
    .await;
    let linked = ok(&two, &[&relink[..], &["--provider", "partners"]].concat()).await;
    assert!(!linked.contains("revoked"), "first link: {linked}");
    give_access(&pool, "bob", "bob-1").await;
    let relinked = ok(
        &one,
        &[
            "user",
            "set-subject",
            "--username",
            "bob",
            "--oidc-subject",
            "sub-bob-staff",
        ],
    )
    .await;
    assert!(
        relinked.ends_with("revoked 1 sessions and 1 API tokens"),
        "{relinked}"
    );
    assert_eq!(has_access(&pool, "bob-1").await, (false, false));
    ok(&two, &[&relink[..], &["--provider", "partners"]].concat()).await;
    assert_eq!(
        identity_of(&pool, "bob").await,
        Some((PARTNERS_ISSUER.into(), "sub-bob".into()))
    );

    ok(
        &one,
        &[
            "user",
            "set-role",
            "--username",
            "bob",
            "--role",
            "read_only",
        ],
    )
    .await;
    let list = ok(&one, &["user", "list"]).await;
    let row = |name: &str| -> Vec<&str> {
        list.lines()
            .find(|l| l.split_whitespace().nth(1) == Some(name))
            .unwrap()
            .split_whitespace()
            .collect()
    };
    assert_eq!(&row("alice")[2..5], ["admin", "staff", "sub-alice"]);
    // `one` has no provider for bob's issuer, so the issuer is shown.
    assert_eq!(&row("bob")[2..5], ["read_only", PARTNERS_ISSUER, "sub-bob"]);

    // Without [oidc] nobody could sign in as a new user, which the command points out.
    let none = dir.join("none.toml");
    std::fs::write(&none, "").unwrap();
    let create = ["user", "create", "--username", "dave", "--role", "operator"];
    let (success, out, err) = server_cli(&pool, &none, &create).await;
    assert!(success, "{err}");
    assert_eq!(out.trim(), "created user dave (operator)");
    assert!(err.contains("dave has no password"), "{err}");
    assert!(err.contains("PUT /api/v1/users/{id}"), "{err}");
    // Only the first user takes the place of the bootstrap admin.
    assert!(!err.contains("FERROACS_ADMIN_PASSWORD"), "{err}");
    sqlx::query("DELETE FROM users WHERE username = 'dave'")
        .execute(&pool)
        .await
        .unwrap();

    // Tokens: capped, and stdout holds only the secret.
    let token = ["token", "create", "--username", "alice", "--expires"];
    fails(&one, &[&token[..], &["8d"]].concat(), "at most 7d").await;
    fails(&one, &token[..4], "--expires").await;
    fails(
        &one,
        &["token", "create", "--username", "ghost", "--expires", "1d"],
        "not found",
    )
    .await;
    let secret = ok(&one, &[&token[..], &["1d"]].concat()).await;
    assert!(
        secret.starts_with("fa_") && secret.lines().count() == 1,
        "{secret}"
    );

    // The break-glass path: the token works against a running server.
    let server = common::start(pool.clone(), config_with_oidc()).await;
    let who: Value = reqwest::Client::new()
        .get(format!("{}/api/v1/whoami", server.base))
        .bearer_auth(&secret)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(who["username"], "alice");
    let days: f64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM expires_at - created_at) / 86400)::float8
         FROM api_tokens WHERE name = 'recovery'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((days - 1.0).abs() < 0.01, "{days}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maintenance_deletes_expired_sessions_and_login_state(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    create_admin(&pool).await;
    let admin = users::by_username(&pool, "admin").await.unwrap().unwrap().0;
    for (secret, ttl) in [("old", -1), ("current", 1)] {
        let ttl = time::Duration::hours(ttl);
        users::create_session(&pool, admin.id, secret, ttl, &Authority::Standing)
            .await
            .unwrap();
    }
    for (key, offset) in [("old", "-1 hour"), ("current", "1 hour")] {
        sqlx::query(
            "INSERT INTO oidc_login_states
             VALUES ($1, 'staff', 'b', 'n', 'v', '/', now() + $2::interval)",
        )
        .bind(key)
        .bind(offset)
        .execute(&pool)
        .await
        .unwrap();
        sqlx::query("INSERT INTO oidc_seen_jti VALUES ('i', $1, now() + $2::interval)")
            .bind(key)
            .bind(offset)
            .execute(&pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO oidc_ended_sessions VALUES ('i', $1, NULL, now(), now() + $2::interval)",
        )
        .bind(key)
        .bind(offset)
        .execute(&pool)
        .await
        .unwrap();
    }
    let report = ferroacs_server::maintenance::run_once(&server.state)
        .await
        .unwrap();
    assert_eq!(report.auth_rows_deleted, 4);
    for table in [
        "ui_sessions",
        "oidc_login_states",
        "oidc_seen_jti",
        "oidc_ended_sessions",
    ] {
        let n: i64 =
            sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT count(*) FROM {table}")))
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(n, 1, "{table}");
    }
    assert!(
        users::user_for_session(&pool, "current", false)
            .await
            .unwrap()
            .is_some()
    );
}

/// The users page is rendered on the server, where server functions run inside the render.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn users_page_renders_linked_providers(pool: PgPool) {
    create_admin(&pool).await;
    let admin = users::by_username(&pool, "admin").await.unwrap().unwrap().0;
    let identity = users::OidcIdentity {
        issuer: STAFF_ISSUER.into(),
        subject: "sub-admin".parse().unwrap(),
    };
    users::set_identity(&pool, admin.id, Some(&identity))
        .await
        .unwrap();
    // A session from an IdP login, which counts with and without OIDC.
    let ttl = time::Duration::hours(1);
    let idp = users::IdpSession {
        issued_at: time::OffsetDateTime::now_utc(),
        issuer: STAFF_ISSUER,
        sid: None,
        subject: "sub-admin",
        id_token: "unused",
    };
    users::create_idp_session(&pool, admin.id, "page-session", ttl, &identity, idp)
        .await
        .unwrap();

    let detail = format!("/users/{}", admin.id);
    for (config, configured) in [(config_with_oidc(), true), (common::config(), false)] {
        let user_page = common::render(&pool, config.clone(), &detail, "page-session").await;
        assert!(user_page.contains("Identity provider"), "{user_page}");
        assert!(user_page.contains("sub-admin"), "{user_page}");
        assert_eq!(user_page.contains("Contoso"), configured, "{user_page}");

        let page = common::render(&pool, config, "/users", "page-session").await;
        assert!(page.contains(&format!("href=\"{detail}\"")), "{page}");
        assert!(page.contains("sub-admin"), "{page}");
        // Without a configured provider the issuer stands in for the name.
        assert_eq!(page.contains("Contoso"), configured, "{page}");
        assert_eq!(page.contains("new-subject"), configured, "{page}");
        // With OIDC nobody gets a password.
        assert_eq!(page.contains("new-password"), !configured, "{page}");
        assert_eq!(page.contains(STAFF_ISSUER), !configured, "{page}");
    }
}
