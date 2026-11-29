//! UI sessions and API tokens: seeing what a user holds, and taking it away
//! (design/OIDC.md §6, phase 6).
use crate::common;
use crate::common::browser::Browser;
use crate::common::idp::Idp;
use crate::oidc_flow::{add_user, config_from, identity, provider_toml, sign_in};

use std::time::Duration;

use ferroacs_model::ids::{UserId, Username};
use ferroacs_server::admin::{AdminCommand, UserCommand};
use ferroacs_storage::users::{self, Authority, Role, sha256_hex};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

const PASSWORD: &str = "long-enough";

async fn password_user(pool: &PgPool, name: &str, role: Role) -> UserId {
    let hash = ferroacs_server::api::hash_password(PASSWORD).unwrap();
    users::create(pool, &Username::try_from(name).unwrap(), "", &hash, role)
        .await
        .unwrap()
}

/// A browser signed in with a password.
async fn signed_in(server: &common::TestServer, name: &str) -> Browser {
    let mut browser = Browser::new(&server.base);
    let login = browser
        .request(Method::POST, "/api/v1/login")
        .json(&json!({"username": name, "password": PASSWORD}));
    assert_eq!(browser.send(login).await.status(), StatusCode::OK);
    browser
}

/// The name of the browser's session.
fn session_of(browser: &Browser) -> String {
    sha256_hex(&browser.cookie("ferroacs_ui").unwrap())
}

async fn api(browser: &mut Browser, method: Method, path: &str) -> (StatusCode, Value) {
    let request = browser.request(method, &format!("/api/v1{path}"));
    let r = browser.send(request).await;
    let status = r.status();
    (status, r.json().await.unwrap_or(Value::Null))
}

/// The sessions listed at `path`, by name.
async fn listed(browser: &mut Browser, path: &str) -> Vec<String> {
    let (status, body) = api(browser, Method::GET, path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let mut names: Vec<String> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["id_hash"].as_str().unwrap().to_owned())
        .collect();
    names.sort();
    names
}

fn sorted(mut names: Vec<String>) -> Vec<String> {
    names.sort();
    names
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn admins_list_and_end_sessions(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let root = password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::Operator).await;
    let mut admin = signed_in(&server, "root").await;
    let mut first = signed_in(&server, "alice").await;
    let mut second = signed_in(&server, "alice").await;
    let path = format!("/users/{alice}/sessions");

    let (status, body) = api(&mut admin, Method::GET, &path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for session in body.as_array().unwrap() {
        assert_eq!(session["last_seen_at"], Value::Null);
        assert_eq!(session["oidc_sid"], Value::Null);
        for time in ["created_at", "expires_at"] {
            assert!(session[time].as_str().unwrap().contains('T'), "{session}");
        }
    }
    // Nothing that would let the reader sign in.
    for browser in [&first, &second] {
        assert!(
            !body
                .to_string()
                .contains(&browser.cookie("ferroacs_ui").unwrap())
        );
    }
    let both = sorted(vec![session_of(&first), session_of(&second)]);
    assert_eq!(listed(&mut admin, &path).await, both);

    // Others' sessions are for admins only.
    let (status, _) = api(&mut first, Method::GET, &path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = api(&mut first, Method::DELETE, &path).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // A session is ended only as the session of its own user.
    let one = format!("{path}/{}", session_of(&first));
    let (status, _) = api(&mut first, Method::DELETE, &one).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let elsewhere = format!("/users/{root}/sessions/{}", session_of(&first));
    let (status, _) = api(&mut admin, Method::DELETE, &elsewhere).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(first.whoami().await.is_some());

    let (status, body) = api(&mut admin, Method::DELETE, &one).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(first.whoami().await, None);
    assert!(second.whoami().await.is_some());
    let (status, _) = api(&mut admin, Method::DELETE, &one).await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let mut third = signed_in(&server, "alice").await;
    let (status, body) = api(&mut admin, Method::DELETE, &path).await;
    assert_eq!((status, &body["revoked"]), (StatusCode::OK, &json!(2)));
    assert_eq!(second.whoami().await, None);
    assert_eq!(third.whoami().await, None);
    assert!(admin.whoami().await.is_some());

    for method in [Method::GET, Method::DELETE] {
        let (status, _) = api(&mut admin, method, "/users/9999/sessions").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn users_list_and_end_their_own_sessions(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::ReadOnly).await;
    let mut admin = signed_in(&server, "root").await;
    let mut first = signed_in(&server, "alice").await;
    let mut second = signed_in(&server, "alice").await;
    // An expired session is as good as gone.
    let past = -time::Duration::hours(1);
    users::create_session(&pool, alice, "expired", past, &Authority::Standing)
        .await
        .unwrap();

    let both = sorted(vec![session_of(&first), session_of(&second)]);
    assert_eq!(listed(&mut first, "/sessions").await, both);
    let expired = format!("/sessions/{}", sha256_hex("expired"));
    let (status, _) = api(&mut first, Method::DELETE, &expired).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let others = format!("/sessions/{}", session_of(&admin));
    let (status, _) = api(&mut first, Method::DELETE, &others).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(admin.whoami().await.is_some());

    let other = format!("/sessions/{}", session_of(&second));
    let (status, body) = api(&mut first, Method::DELETE, &other).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(second.whoami().await, None);

    // An API client may do the same, here with the token of a password login.
    let token = common::login_token(&server.base, "alice", PASSWORD).await;
    let http = reqwest::Client::new();
    let url = format!("{}/api/v1/sessions", server.base);
    let r = http.delete(&url).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap()["revoked"], 1);
    assert_eq!(first.whoami().await, None);
    // The token is not a session, and keeps working.
    let r = http.get(&url).bearer_auth(&token).send().await.unwrap();
    assert_eq!(r.json::<Value>().await.unwrap(), json!([]));

    assert_eq!(
        http.get(&url).send().await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn use_is_recorded_at_most_every_five_minutes(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    password_user(&pool, "alice", Role::Admin).await;
    let mut browser = signed_in(&server, "alice").await;
    // How many minutes ago the session was last seen.
    let age = async || {
        sqlx::query_scalar::<_, Option<i64>>(
            "SELECT floor(extract(epoch FROM now() - last_seen_at) / 60)::bigint FROM ui_sessions",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let seen = async |ago: &'static str| {
        sqlx::query("UPDATE ui_sessions SET last_seen_at = now() - $1::interval")
            .bind(ago)
            .execute(&pool)
            .await
            .unwrap();
    };
    assert_eq!(age().await, None);
    assert!(browser.whoami().await.is_some());
    assert_eq!(age().await, Some(0));
    seen("4 minutes").await;
    assert!(browser.whoami().await.is_some());
    assert_eq!(age().await, Some(4));
    seen("6 minutes").await;
    // A UI server function counts as use, like the API.
    let (status, body) = browser.server_fn::<ferroacs_ui::server::Whoami>(&[]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(age().await, Some(0));
}

/// A request a session or token authorises holds the user's row while it issues a credential;
/// revoking waits for it, so nothing is issued on a credential that is gone.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn revoking_waits_for_what_is_being_authorised(pool: PgPool) {
    let alice = password_user(&pool, "alice", Role::Admin).await;
    let mut issuing = pool.begin().await.unwrap();
    sqlx::query("SELECT id FROM users WHERE id = $1 FOR SHARE")
        .bind(alice.get())
        .execute(&mut *issuing)
        .await
        .unwrap();
    let p = pool.clone();
    let sessions = tokio::spawn(async move { users::revoke_sessions(&p, alice).await });
    let p = pool.clone();
    let session = tokio::spawn(async move { users::revoke_session(&p, alice, "x").await });
    let p = pool.clone();
    let tokens = tokio::spawn(async move { users::revoke_tokens(&p, alice).await });
    let p = pool.clone();
    let token = tokio::spawn(async move { users::delete_token(&p, alice, 1).await });
    let p = pool.clone();
    let access = tokio::spawn(async move { users::revoke_access(&p, alice).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(!sessions.is_finished() && !session.is_finished());
    assert!(!tokens.is_finished() && !token.is_finished() && !access.is_finished());
    issuing.commit().await.unwrap();
    assert_eq!(sessions.await.unwrap().unwrap(), 0);
    assert!(session.await.unwrap().is_err());
    assert_eq!(tokens.await.unwrap().unwrap(), 0);
    assert!(token.await.unwrap().is_err());
    assert_eq!(access.await.unwrap().unwrap(), users::Revoked::default());
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_server_command_lists_and_ends_sessions(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    password_user(&pool, "alice", Role::Admin).await;
    let mut first = signed_in(&server, "alice").await;
    let mut second = signed_in(&server, "alice").await;
    assert!(first.whoami().await.is_some());
    let run = async |name: &str, revoke_all: bool| {
        let command = AdminCommand::User(UserCommand::Sessions {
            username: Username::try_from(name).unwrap(),
            revoke_all,
        });
        ferroacs_server::admin::run(&server.state.config, &pool, command).await
    };

    let listed = run("alice", false).await.unwrap();
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 3, "{listed}");
    assert!(lines[0].starts_with("CREATED"), "{listed}");
    // One was seen, one was not.
    let unseen = lines
        .iter()
        .filter(|l| l.split_whitespace().nth(1) == Some("-"));
    assert_eq!(unseen.count(), 1, "{listed}");

    assert_eq!(
        run("alice", true).await.unwrap(),
        "revoked 2 sessions of alice"
    );
    assert_eq!(first.whoami().await, None);
    assert_eq!(second.whoami().await, None);
    assert_eq!(
        run("alice", false).await.unwrap(),
        "alice has no UI sessions"
    );
    assert!(run("nobody", true).await.is_err());
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_user_page_shows_and_ends_sessions(pool: PgPool) {
    use ferroacs_ui::server::{RevokeSession, RevokeSessions, UserSessions};

    let server = common::start(pool.clone(), common::config()).await;
    let root = password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::Operator).await;
    let mut admin = signed_in(&server, "root").await;
    let mut other = signed_in(&server, "alice").await;
    let (root, alice) = (root.to_string(), alice.to_string());
    let rows = async |browser: &mut Browser, user: &str| {
        let (status, body) = browser.server_fn::<UserSessions>(&[("user", user)]).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        serde_json::from_str::<Value>(&body).unwrap()
    };

    let theirs = rows(&mut admin, &alice).await;
    assert_eq!(theirs[0]["current"], false, "{theirs}");
    assert_eq!(theirs[0]["session"]["id_hash"], session_of(&other));
    assert_eq!(rows(&mut admin, &root).await[0]["current"], true);

    let cookie = admin.cookie("ferroacs_ui").unwrap();
    let path = format!("/users/{alice}");
    let page = common::render(&pool, common::config(), &path, &cookie).await;
    for text in ["Sessions", "IdP session", "Revoke all"] {
        assert!(page.contains(text), "{text}: {page}");
    }

    let theirs = session_of(&other);
    let form = [("user", alice.as_str()), ("id_hash", theirs.as_str())];
    for (status, body) in [
        other.server_fn::<UserSessions>(&[("user", &root)]).await,
        other.server_fn::<RevokeSession>(&form).await,
        other.server_fn::<RevokeSessions>(&[("user", &root)]).await,
    ] {
        assert_ne!(status, StatusCode::OK);
        assert!(body.contains("not permitted"), "{body}");
    }

    // Each says whether the caller signed themselves out.
    let (status, body) = admin.server_fn::<RevokeSession>(&form).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "false"));
    assert_eq!(other.whoami().await, None);
    let (status, body) = admin.server_fn::<RevokeSessions>(&[("user", &alice)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "false"));
    let (status, body) = admin.server_fn::<RevokeSessions>(&[("user", &root)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "true"));
    assert_eq!(admin.whoami().await, None);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_session_from_a_provider_shows_its_id_there(pool: PgPool) {
    let idp = Idp::start().await;
    let config = config_from(&provider_toml("staff", &idp.base, ""));
    let server = common::start(pool.clone(), config).await;
    add_user(&pool, "alice", Role::Admin, Some(&identity(&idp, "sub-1"))).await;
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, &idp, "staff", json!({"sid": "idp-session-7"})).await;

    let (status, body) = api(&mut browser, Method::GET, "/sessions").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body[0]["oidc_sid"], "idp-session-7");
    // Neither the cookie nor the ID token comes with it.
    assert_eq!(body[0].as_object().unwrap().len(), 5, "{body}");
    let one = format!("/sessions/{}", session_of(&browser));
    let (status, body) = api(&mut browser, Method::DELETE, &one).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(browser.whoami().await, None);
}

/// A personal API token, made from a signed-in browser: its id and secret.
async fn new_token(browser: &mut Browser, name: &str) -> (i64, String) {
    let request = browser
        .request(Method::POST, "/api/v1/tokens")
        .json(&json!({"name": name}));
    let r = browser.send(request).await;
    assert_eq!(r.status(), StatusCode::OK);
    let body: Value = r.json().await.unwrap();
    (
        body["id"].as_i64().unwrap(),
        body["token"].as_str().unwrap().to_owned(),
    )
}

/// Whether the API accepts the token.
async fn works(server: &common::TestServer, token: &str) -> bool {
    let url = format!("{}/api/v1/whoami", server.base);
    let r = reqwest::Client::new().get(url).bearer_auth(token);
    match r.send().await.unwrap().status() {
        StatusCode::OK => true,
        StatusCode::UNAUTHORIZED => false,
        other => panic!("whoami: {other}"),
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn admins_list_and_revoke_tokens(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let root = password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::Operator).await;
    let mut admin = signed_in(&server, "root").await;
    let mut browser = signed_in(&server, "alice").await;
    let (ci, ci_secret) = new_token(&mut browser, "ci").await;
    let (_, backup_secret) = new_token(&mut browser, "backup").await;
    let login = common::login_token(&server.base, "alice", PASSWORD).await;
    let path = format!("/users/{alice}/tokens");

    let (status, body) = api(&mut admin, Method::GET, &path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Vec<(&str, bool)> = body
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap(),
                t["password_login"].as_bool().unwrap(),
            )
        })
        .collect();
    assert_eq!(listed.len(), 3, "{body}");
    assert_eq!(&listed[..2], [("ci", false), ("backup", false)]);
    assert!(listed[2].1, "{body}");
    for secret in [&ci_secret, &backup_secret, &login] {
        assert!(!body.to_string().contains(secret.as_str()));
        assert!(!body.to_string().contains(&sha256_hex(secret)));
    }

    // Others' tokens are for admins only.
    let theirs = format!("/users/{root}/tokens");
    for (method, path) in [
        (Method::GET, theirs.clone()),
        (Method::DELETE, theirs.clone()),
        (Method::DELETE, format!("{theirs}/1")),
        (Method::POST, format!("/users/{root}/revoke-access")),
    ] {
        let (status, _) = api(&mut browser, method, &path).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }

    // The own-token route does not reach another user's token, and says so.
    for id in [ci, 9999] {
        let (status, body) = api(&mut admin, Method::DELETE, &format!("/tokens/{id}")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    }
    let elsewhere = format!("/users/{root}/tokens/{ci}");
    let (status, _) = api(&mut admin, Method::DELETE, &elsewhere).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(works(&server, &ci_secret).await);

    let one = format!("{path}/{ci}");
    let (status, body) = api(&mut admin, Method::DELETE, &one).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!works(&server, &ci_secret).await);
    assert!(works(&server, &backup_secret).await);

    let (status, body) = api(&mut admin, Method::DELETE, &path).await;
    assert_eq!((status, &body["revoked"]), (StatusCode::OK, &json!(2)));
    assert!(!works(&server, &backup_secret).await);
    assert!(!works(&server, &login).await);
    // Sessions are another matter.
    assert!(browser.whoami().await.is_some());

    for method in [Method::GET, Method::DELETE] {
        let (status, _) = api(&mut admin, method, "/users/9999/tokens").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn revoking_access_locks_a_user_out_of_everything_they_hold(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::Operator).await;
    let mut admin = signed_in(&server, "root").await;
    let (_, admins_token) = new_token(&mut admin, "admins").await;
    let mut first = signed_in(&server, "alice").await;
    let mut second = signed_in(&server, "alice").await;
    let (_, token) = new_token(&mut first, "ci").await;
    let login = common::login_token(&server.base, "alice", PASSWORD).await;
    let path = format!("/users/{alice}/revoke-access");

    let (status, body) = api(&mut admin, Method::POST, &path).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["revoked"], json!({"sessions": 2, "api_tokens": 2}));
    assert_eq!(first.whoami().await, None);
    assert_eq!(second.whoami().await, None);
    assert!(!works(&server, &token).await);
    assert!(!works(&server, &login).await);
    assert!(admin.whoami().await.is_some());
    assert!(works(&server, &admins_token).await);

    // It takes what they held, not their right to sign in.
    let mut again = signed_in(&server, "alice").await;
    assert!(again.whoami().await.is_some());

    let (status, _) = api(&mut admin, Method::POST, "/users/9999/revoke-access").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_server_command_lists_and_revokes_tokens_and_access(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    password_user(&pool, "alice", Role::Admin).await;
    let mut browser = signed_in(&server, "alice").await;
    let (_, token) = new_token(&mut browser, "ci").await;
    let login = common::login_token(&server.base, "alice", PASSWORD).await;
    let run = async |command: UserCommand| {
        let command = AdminCommand::User(command);
        ferroacs_server::admin::run(&server.state.config, &pool, command).await
    };
    let name = || Username::try_from("alice").unwrap();
    let tokens = |revoke_all| UserCommand::Tokens {
        username: name(),
        revoke_all,
    };

    let listed = run(tokens(false)).await.unwrap();
    let lines: Vec<&str> = listed.lines().collect();
    assert_eq!(lines.len(), 3, "{listed}");
    assert!(lines[0].starts_with("ID"), "{listed}");
    assert!(
        lines[1].contains("ci") && lines[1].ends_with("never"),
        "{listed}"
    );
    assert!(lines[2].contains("password login"), "{listed}");
    assert!(!listed.contains(&token), "{listed}");

    assert_eq!(
        run(tokens(true)).await.unwrap(),
        "revoked 2 API tokens of alice"
    );
    assert!(!works(&server, &token).await);
    assert!(!works(&server, &login).await);
    assert_eq!(run(tokens(false)).await.unwrap(), "alice has no API tokens");
    assert!(browser.whoami().await.is_some());

    let (_, token) = new_token(&mut browser, "again").await;
    let revoke = UserCommand::RevokeAccess { username: name() };
    assert_eq!(
        run(revoke).await.unwrap(),
        "revoked 1 sessions and 1 API tokens of alice"
    );
    assert_eq!(browser.whoami().await, None);
    assert!(!works(&server, &token).await);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_user_page_shows_and_revokes_tokens_and_access(pool: PgPool) {
    use ferroacs_ui::server::{RevokeAccess, RevokeToken, RevokeTokens, UserTokens};

    let server = common::start(pool.clone(), common::config()).await;
    let root = password_user(&pool, "root", Role::Admin).await;
    let alice = password_user(&pool, "alice", Role::Operator).await;
    let mut admin = signed_in(&server, "root").await;
    let mut other = signed_in(&server, "alice").await;
    let (id, token) = new_token(&mut other, "nightly-export").await;
    let (_, second) = new_token(&mut other, "second").await;
    let (root, alice, id) = (root.to_string(), alice.to_string(), id.to_string());

    let cookie = admin.cookie("ferroacs_ui").unwrap();
    let path = format!("/users/{alice}");
    let page = common::render(&pool, common::config(), &path, &cookie).await;
    for text in ["API tokens", "nightly-export", "Revoke all access"] {
        assert!(page.contains(text), "{text}: {page}");
    }

    let one = [("user", alice.as_str()), ("token", id.as_str())];
    for (status, body) in [
        other.server_fn::<UserTokens>(&[("user", &root)]).await,
        other.server_fn::<RevokeToken>(&one).await,
        other.server_fn::<RevokeTokens>(&[("user", &root)]).await,
        other.server_fn::<RevokeAccess>(&[("user", &root)]).await,
    ] {
        assert_ne!(status, StatusCode::OK);
        assert!(body.contains("not permitted"), "{body}");
    }

    let (status, body) = admin.server_fn::<UserTokens>(&[("user", &alice)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains("nightly-export"), "{body}");
    let (status, body) = admin.server_fn::<RevokeToken>(&one).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!works(&server, &token).await);
    assert!(works(&server, &second).await);
    let (status, body) = admin.server_fn::<RevokeTokens>(&[("user", &alice)]).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(!works(&server, &second).await);
    assert!(other.whoami().await.is_some());

    // Each says whether the caller signed themselves out.
    let (status, body) = admin.server_fn::<RevokeAccess>(&[("user", &alice)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "false"));
    assert_eq!(other.whoami().await, None);
    let (status, body) = admin.server_fn::<RevokeAccess>(&[("user", &root)]).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "true"));
    assert_eq!(admin.whoami().await, None);
}
