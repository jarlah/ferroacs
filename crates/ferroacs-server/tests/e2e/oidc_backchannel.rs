//! Back-channel logout (design/OIDC.md §6, scenarios 6 and 16), with the in-process IdP
//! sending the logout tokens a provider would.
use crate::common;
use crate::common::browser::{Browser, location, login_error};
use crate::common::idp::Idp;
use crate::oidc_flow::{
    add_user, callback, config_from, count, identity, provider_toml, sign_in, start_login,
};

use ferroacs_storage::StorageError;
use ferroacs_storage::oidc::{Logout, LogoutTarget, backchannel_logout};
use ferroacs_storage::users::{self, Role};
use reqwest::{Method, StatusCode, header};
use serde_json::{Value, json};
use sqlx::PgPool;

/// Posts a logout token to a provider's endpoint, as the provider does, and returns the
/// status. The answer is never cacheable.
async fn send(base: &str, provider: &str, token: &str) -> StatusCode {
    let body = form_urlencoded::Serializer::new(String::new())
        .append_pair("logout_token", token)
        .finish();
    let r = reqwest::Client::new()
        .post(format!("{base}/auth/oidc/{provider}/backchannel-logout"))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.headers()[header::CACHE_CONTROL], "no-store");
    let status = r.status();
    if status == StatusCode::BAD_REQUEST {
        let body: Value = r.json().await.unwrap();
        assert_eq!(body, json!({"error": "invalid_request"}));
    }
    status
}

/// A browser signed in at `provider` as `sub`, in the IdP session `sid`.
async fn browser(
    server: &common::TestServer,
    idp: &Idp,
    provider: &str,
    sub: &str,
    sid: &str,
) -> Browser {
    let mut browser = Browser::new(&server.base);
    let claims = json!({"sub": sub, "sid": sid});
    assert_eq!(
        sign_in(&mut browser, idp, provider, claims).await,
        "/devices"
    );
    browser
}

async fn signed_in(browser: &mut Browser) -> bool {
    browser.whoami().await.is_some()
}

/// Two providers, with `alice` and `bob` at the first and `paula` at the second.
async fn two_providers(pool: &PgPool) -> (common::TestServer, Idp, Idp) {
    let (staff, partners) = (Idp::start().await, Idp::start().await);
    let config = config_from(&format!(
        "{}{}",
        provider_toml("staff", &staff.base, ""),
        provider_toml("partners", &partners.base, ""),
    ));
    let server = common::start(pool.clone(), config).await;
    for (name, idp, subject) in [
        ("alice", &staff, "sub-1"),
        ("bob", &staff, "sub-2"),
        // The same subject as alice, at the other provider.
        ("paula", &partners, "sub-1"),
    ] {
        add_user(pool, name, Role::Operator, Some(&identity(idp, subject))).await;
    }
    (server, staff, partners)
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_sid_ends_that_session_only(pool: PgPool) {
    let (server, staff, _) = two_providers(&pool).await;
    let mut laptop = browser(&server, &staff, "staff", "sub-1", "laptop").await;
    let mut phone = browser(&server, &staff, "staff", "sub-1", "phone").await;

    // With the `sub` beside it, as most providers send it, the `sid` decides.
    let token = staff.logout_token(&json!({"sid": "laptop", "sub": "sub-1"}));
    assert_eq!(send(&server.base, "staff", &token).await, StatusCode::OK);
    assert!(!signed_in(&mut laptop).await);
    assert!(signed_in(&mut phone).await);

    // A session that is gone already, as after signing out in ferroacs, is no failure.
    let token = staff.logout_token(&json!({"sid": "laptop"}));
    assert_eq!(send(&server.base, "staff", &token).await, StatusCode::OK);
    assert_eq!(count(&pool, "ui_sessions").await, 1);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_sub_alone_ends_all_sessions_of_that_user(pool: PgPool) {
    let (server, staff, _) = two_providers(&pool).await;
    let mut laptop = browser(&server, &staff, "staff", "sub-1", "laptop").await;
    let mut phone = browser(&server, &staff, "staff", "sub-1", "phone").await;
    let mut bob = browser(&server, &staff, "staff", "sub-2", "bobs").await;

    let token = staff.logout_token(&json!({"sub": "sub-1"}));
    assert_eq!(send(&server.base, "staff", &token).await, StatusCode::OK);
    assert!(!signed_in(&mut laptop).await);
    assert!(!signed_in(&mut phone).await);
    assert!(signed_in(&mut bob).await);
}

/// Scenario 16: a provider only ever ends its own sessions.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_provider_ends_its_own_sessions_only(pool: PgPool) {
    let (server, staff, partners) = two_providers(&pool).await;
    // Both providers use the same `sub` and `sid` values.
    let mut alice = browser(&server, &staff, "staff", "sub-1", "sid-1").await;
    let mut paula = browser(&server, &partners, "partners", "sub-1", "sid-1").await;
    let claims = json!({"sid": "sid-1"});

    // A token from one provider means nothing at the other's endpoint.
    let token = staff.logout_token(&claims);
    let status = send(&server.base, "partners", &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Nor does one naming the other provider but signed with the wrong key.
    let forged = partners.logout_token(&json!({"sid": "sid-1", "iss": staff.base}));
    let status = send(&server.base, "staff", &forged).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(count(&pool, "ui_sessions").await, 2);

    for claims in [claims.clone(), json!({"sub": "sub-1"})] {
        let token = partners.logout_token(&claims);
        let status = send(&server.base, "partners", &token).await;
        assert_eq!(status, StatusCode::OK);
    }
    assert!(!signed_in(&mut paula).await);
    assert!(signed_in(&mut alice).await);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_logout_token_works_once(pool: PgPool) {
    let (server, staff, partners) = two_providers(&pool).await;
    let _first = browser(&server, &staff, "staff", "sub-1", "sid-1").await;
    let token = staff.logout_token(&json!({"sid": "sid-1", "jti": "once"}));
    assert_eq!(send(&server.base, "staff", &token).await, StatusCode::OK);

    let mut again = browser(&server, &staff, "staff", "sub-1", "sid-2").await;
    let status = send(&server.base, "staff", &token).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Another token under the same `jti` is a replay too, whatever it names.
    let other = staff.logout_token(&json!({"sub": "sub-1", "jti": "once"}));
    let status = send(&server.base, "staff", &other).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(signed_in(&mut again).await);

    // A `jti` is only unique within its issuer.
    let mut paula = browser(&server, &partners, "partners", "sub-1", "sid-1").await;
    let token = partners.logout_token(&json!({"sid": "sid-1", "jti": "once"}));
    let status = send(&server.base, "partners", &token).await;
    assert_eq!(status, StatusCode::OK);
    assert!(!signed_in(&mut paula).await);
}

/// Starts a login, lets `provider` end sessions with a token of `logout` claims while it is
/// under way, and returns where the callback then sends the browser. `claims` are those of the
/// ID token, which the provider issued before the logout.
async fn login_overtaken_by(
    server: &common::TestServer,
    idp: &Idp,
    provider: &str,
    claims: &Value,
    logout: &Value,
) -> (Browser, String) {
    let mut browser = Browser::new(&server.base);
    let request = start_login(&mut browser, provider).await;
    let code = idp.authorize(&request, claims);
    let token = idp.logout_token(logout);
    assert_eq!(send(&server.base, provider, &token).await, StatusCode::OK);
    let r = browser.get(&callback(&request, &code, &idp.base)).await;
    let to = location(&r);
    (browser, to)
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_login_in_progress_cannot_revive_an_ended_session(pool: PgPool) {
    let (server, staff, partners) = two_providers(&pool).await;
    let alice = json!({"sub": "sub-1", "sid": "sid-1"});
    for logout in [
        json!({"sid": "sid-1"}),
        json!({"sid": "sid-1", "sub": "sub-1"}),
    ] {
        let (mut browser, to) = login_overtaken_by(&server, &staff, "staff", &alice, &logout).await;
        assert_eq!(to, login_error("login_failed"), "{logout}");
        assert!(!signed_in(&mut browser).await);
    }
    // An ended `sid` stays ended, even for an ID token that claims to be newer.
    let later = time::OffsetDateTime::now_utc().unix_timestamp() + 30;
    let mut browser = Browser::new(&server.base);
    let claims = json!({"sub": "sub-1", "sid": "sid-1", "iat": later});
    let to = sign_in(&mut browser, &staff, "staff", claims).await;
    assert_eq!(to, login_error("login_failed"));
    assert_eq!(count(&pool, "ui_sessions").await, 0);

    // Other sessions of hers, and the same `sid` at the other provider, are free.
    let _new = self::browser(&server, &staff, "staff", "sub-1", "sid-2").await;
    let _other = self::browser(&server, &partners, "partners", "sub-1", "sid-1").await;

    // Once forgotten, nothing is held against it.
    sqlx::query("UPDATE oidc_ended_sessions SET expires_at = now()")
        .execute(&pool)
        .await
        .unwrap();
    let _again = self::browser(&server, &staff, "staff", "sub-1", "sid-1").await;
}

/// Without a `sid` the provider ends all of a user's sessions: those it had begun by then,
/// not the ones the user signs in to afterwards.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn ending_all_sessions_covers_a_login_in_progress(pool: PgPool) {
    let (server, staff, _) = two_providers(&pool).await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let all = json!({"sub": "sub-1", "iat": now});
    // Issued before the logout, in the same second included, with or without a `sid`.
    for claims in [
        json!({"sub": "sub-1", "sid": "a", "iat": now - 5}),
        json!({"sub": "sub-1", "sid": null, "iat": now}),
    ] {
        let (mut browser, to) = login_overtaken_by(&server, &staff, "staff", &claims, &all).await;
        assert_eq!(to, login_error("login_failed"), "{claims}");
        assert!(!signed_in(&mut browser).await);
    }
    for claims in [
        // Signed in anew after the logout.
        json!({"sub": "sub-1", "sid": "b", "iat": now + 1}),
        // Somebody else.
        json!({"sub": "sub-2", "sid": "c", "iat": now - 5}),
    ] {
        let mut browser = Browser::new(&server.base);
        let to = sign_in(&mut browser, &staff, "staff", claims.clone()).await;
        assert_eq!(to, "/devices", "{claims}");
    }
}

/// A logout and a login that arrive together: whichever is first, no session is left.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_logout_and_a_login_at_once_leave_no_session(pool: PgPool) {
    let idp = Idp::start().await;
    let identity = identity(&idp, "sub-1");
    add_user(&pool, "alice", Role::Operator, Some(&identity)).await;
    let alice = users::list(&pool).await.unwrap().remove(0).id;
    for round in 0..200 {
        let (sid, jti, secret) = (
            format!("sid-{round}"),
            format!("jti-{round}"),
            format!("secret-{round}"),
        );
        let now = time::OffsetDateTime::now_utc();
        let session = users::IdpSession {
            issuer: &idp.base,
            sid: Some(&sid),
            subject: "sub-1",
            id_token: "id-token",
            issued_at: now,
        };
        let ttl = time::Duration::hours(1);
        let logout = Logout {
            issuer: &idp.base,
            jti: &jti,
            remember_jti_until: now + ttl,
            issued_at: now,
            target: LogoutTarget::Session(&sid),
        };
        let login = users::create_idp_session(&pool, alice, &secret, ttl, &identity, session);
        let (login, logout) = tokio::join!(login, backchannel_logout(&pool, logout));
        logout.unwrap().expect("not a replay");
        assert!(
            matches!(login, Ok(()) | Err(StorageError::Revoked)),
            "{login:?}"
        );
        assert_eq!(count(&pool, "ui_sessions").await, 0, "round {round}");
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bad_logout_tokens_end_nothing(pool: PgPool) {
    let (server, staff, _) = two_providers(&pool).await;
    let mut alice = browser(&server, &staff, "staff", "sub-1", "sid-1").await;
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let good = json!({"sid": "sid-1", "jti": "j"});
    let with = |name: &str, value: Value| {
        let mut claims = good.clone();
        claims[name] = value;
        claims
    };
    for token in [
        staff.logout_token(&with("nonce", json!("n"))),
        staff.logout_token(&with("events", json!(null))),
        staff.logout_token(&with("aud", json!("another-client"))),
        staff.logout_token(&with("iss", json!("https://another.example"))),
        staff.logout_token(&with("exp", json!(now - 600))),
        staff.logout_token(&with("iat", json!(now - 600))),
        staff.logout_token(&with("sid", json!(null))),
        staff.with_another_key().logout_token(&good),
        staff.access_token(&good),
        "not-a-token".into(),
    ] {
        let status = send(&server.base, "staff", &token).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{token}");
    }
    assert!(signed_in(&mut alice).await);
    // A refused token does not use up its `jti`.
    let token = staff.logout_token(&good);
    assert_eq!(send(&server.base, "staff", &token).await, StatusCode::OK);
    assert!(!signed_in(&mut alice).await);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_endpoint_takes_a_form_for_a_ui_provider(pool: PgPool) {
    let staff = Idp::start().await;
    let config = config_from(&format!(
        "{}[providers.api]\ndisplay_name = \"API only\"\nissuer = \"https://api.example.com\"\n\
         [providers.api.api]\naudience = \"a\"\n{}",
        provider_toml("staff", &staff.base, ""),
        provider_toml("down", "https://idp.invalid/", ""),
    ));
    let server = common::start(pool.clone(), config).await;
    let token = staff.logout_token(&json!({"sid": "s"}));
    let url = |provider: &str| format!("{}/auth/oidc/{provider}/backchannel-logout", server.base);
    let http = reqwest::Client::new();
    let post = async |url: String, content_type: &str, body: String| {
        http.post(url)
            .header(header::CONTENT_TYPE, content_type)
            .body(body)
            .send()
            .await
            .unwrap()
            .status()
    };
    let form = "application/x-www-form-urlencoded";
    let body = format!("logout_token={token}");
    for provider in ["unknown", "api"] {
        let status = post(url(provider), form, body.clone()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{provider}");
    }
    // Whose keys cannot be fetched, nothing can be checked.
    let status = post(url("down"), form, body.clone()).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    for (content_type, body) in [
        (form, "token=x".to_owned()),
        (form, String::new()),
        (
            "application/json",
            json!({ "logout_token": token }).to_string(),
        ),
        (form, format!("logout_token={}", "a".repeat(200_000))),
    ] {
        let status = post(url("staff"), content_type, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{content_type}");
    }
    let r = http.get(url("staff")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
    // Parameters ferroacs does not know are ignored.
    let status = post(url("staff"), form, format!("{body}&extra=1")).await;
    assert_eq!(status, StatusCode::OK);

    // Without OIDC there is no such endpoint.
    let plain = common::start(pool, common::config()).await;
    let r = Browser::new(&plain.base)
        .request(Method::POST, "/auth/oidc/staff/backchannel-logout")
        .send()
        .await
        .unwrap();
    // The UI's catch-all for files answers other methods with 405.
    assert!(
        [StatusCode::NOT_FOUND, StatusCode::METHOD_NOT_ALLOWED].contains(&r.status()),
        "{}",
        r.status()
    );
}
