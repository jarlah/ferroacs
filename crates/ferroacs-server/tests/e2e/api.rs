//! REST API end-to-end: auth (basic, token, UI cookie), scoping, CRUD, actions.
use crate::common;

use ferroacs_model::ids::Username;
use ferroacs_storage::users::{self, Authority, Role};
use reqwest::StatusCode;
use serde_json::{Value, json};
use sqlx::PgPool;

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn api_crud_auth_and_scopes(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let api = format!("{}/api/v1", server.base);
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
    let c = reqwest::Client::new();

    // Unauthenticated → 401 asking for a token, although Basic is accepted below.
    let r = c.get(format!("{api}/status")).send().await.unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers()["www-authenticate"], "Bearer realm=\"ferroacs\"");

    // A password login, then a personal token.
    let tok: Value = c
        .post(format!("{api}/tokens"))
        .bearer_auth(common::login_token(&server.base, "admin", "admin-pass").await)
        .json(&json!({"name": "ci"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = tok["token"].as_str().unwrap().to_owned();
    let get = |path: &str| c.get(format!("{api}{path}")).bearer_auth(&token);
    let s: Value = get("/status").send().await.unwrap().json().await.unwrap();
    assert_eq!(s["role"], "admin");

    // Unit type (+ default profile) and a parameter.
    let ut: Value = c
        .post(format!("{api}/unit-types"))
        .bearer_auth(&token)
        .json(&json!({"name": "SimGW", "vendor": "Acme", "description": "", "protocol": "cwmp"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ut = ut["id"].as_i64().unwrap();
    let r = c
        .put(format!("{api}/unit-types/{ut}/params"))
        .bearer_auth(&token)
        .json(&json!([{"path": "Device.WiFi.SSID.1.SSID", "ty": "string", "flags": "RW"}]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let profiles: Value = get(&format!("/unit-types/{ut}/profiles"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let prof = profiles[0]["id"].as_i64().unwrap();

    // Values are validated against the schema.
    let r = c
        .put(format!("{api}/profiles/{prof}/params/Device.Unknown.X"))
        .bearer_auth(&token)
        .json(&json!({"t": "string", "v": "x"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let r = c
        .put(format!(
            "{api}/profiles/{prof}/params/Device.WiFi.SSID.1.SSID"
        ))
        .bearer_auth(&token)
        .json(&json!({"t": "string", "v": "api"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    // Invalid rules are rejected at save time.
    let mut p: Value = get(&format!("/profiles/{prof}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    p["rules"] = json!("rule \"x\" set \"Device.WiFi.SSID.1.SSID\" = 5");
    let r = c
        .put(format!("{api}/profiles/{prof}"))
        .bearer_auth(&token)
        .json(&p)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        StatusCode::BAD_REQUEST,
        "{}",
        r.text().await.unwrap()
    );

    // The CPE registers (known unit type) and gets the profile value; then an override wins.
    let mut cfg = common::config();
    cfg.provisioning.registration = ferroacs_server::config::Registration::KnownUnitTypes;
    let mut cpe = common::cpe(&server, "API1");
    cpe.session(&[]).await.unwrap();
    let dev = "00D09E-SimGW-API1";
    let d: Value = get(&format!("/devices/{dev}"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(d["summary"]["device_id"], dev);
    let r = c
        .put(format!(
            "{api}/devices/{dev}/overrides/Device.WiFi.SSID.1.SSID"
        ))
        .bearer_auth(&token)
        .json(&json!({"t": "string", "v": "mine"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    cpe.session(&[]).await.unwrap();
    assert_eq!(cpe.value("Device.WiFi.SSID.1.SSID"), Some("mine"));
    let list: Value = get(&format!("/devices?unit_type={ut}&search=API"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.as_array().unwrap().len(), 1);
    let r = c
        .post(format!("{api}/devices/{dev}/action"))
        .bearer_auth(&token)
        .json(&json!({"action": "reboot"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let s = cpe.session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"Reboot"), "{s:?}");

    // A read-only user scoped to another unit type sees nothing and cannot write.
    let ro: Value = c
        .post(format!("{api}/users"))
        .bearer_auth(&token)
        .json(&json!({"username": "viewer", "password": "viewer-pass", "role": "read_only"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ro = ro["id"].as_i64().unwrap();
    let uts: Value = c
        .get(format!("{api}/unit-types"))
        .bearer_auth(common::login_token(&server.base, "viewer", "viewer-pass").await)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(uts.as_array().unwrap().len(), 0);
    c.post(format!("{api}/users/{ro}/permissions"))
        .bearer_auth(&token)
        .json(&json!({"unit_type_id": ut, "profile_id": null}))
        .send()
        .await
        .unwrap();
    let r = c
        .get(format!("{api}/devices/{dev}"))
        .bearer_auth(common::login_token(&server.base, "viewer", "viewer-pass").await)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let r = c
        .delete(format!("{api}/devices/{dev}"))
        .bearer_auth(common::login_token(&server.base, "viewer", "viewer-pass").await)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::FORBIDDEN);

    // UI login cookie works like any credential; logout ends it.
    let r = c
        .post(format!("{api}/login"))
        .json(&json!({"username": "admin", "password": "admin-pass"}))
        .send()
        .await
        .unwrap();
    let cookie = r
        .headers()
        .get("set-cookie")
        .unwrap()
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let r = c
        .get(format!("{api}/whoami"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    c.post(format!("{api}/logout"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    let r = c
        .get(format!("{api}/whoami"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let r = c
        .post(format!("{api}/login"))
        .json(&json!({"username": "admin", "password": "nope"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    let _ = cfg;
}

/// A password is only good for logging in: `Authorization: Basic` is refused, and the token
/// that logging in returns expires, ends at logout and is swept afterwards.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn password_login_returns_an_expiring_token(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let api = format!("{}/api/v1", server.base);
    let hash = ferroacs_server::api::hash_password("admin-pass").unwrap();
    let admin = users::create(
        &pool,
        &Username::try_from("admin").unwrap(),
        "Admin",
        &hash,
        Role::Admin,
    )
    .await
    .unwrap();
    let c = reqwest::Client::new();

    let r = c
        .get(format!("{api}/whoami"))
        .basic_auth("admin", Some("admin-pass"))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(r.headers()["www-authenticate"], "Bearer realm=\"ferroacs\"");

    for (username, password) in [("admin", "wrong"), ("ghost", "admin-pass")] {
        let r = c
            .post(format!("{api}/login/token"))
            .json(&json!({"username": username, "password": password}))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED, "{username}");
    }
    let r = c
        .post(format!("{api}/login/token"))
        .json(&json!({"username": "admin", "password": "admin-pass"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(r.headers().get("set-cookie").is_none());
    let login: Value = r.json().await.unwrap();
    assert_eq!(login["user"]["username"], "admin");
    assert!(login["expires_at"].is_string(), "{login}");
    let token = login["token"].as_str().unwrap();
    let hours: f64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM expires_at - now()) / 3600)::float8 FROM api_tokens",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!((hours - 12.0).abs() < 0.01, "{hours}");

    let whoami = async |token: &str| {
        c.get(format!("{api}/whoami"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status()
    };
    let logout = async |token: &str| {
        let r = c
            .post(format!("{api}/logout"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
    };
    // Logging out ends a password login, and leaves a personal token alone.
    users::create_token(&pool, admin, "ci", "personal", None, &Authority::Standing)
        .await
        .unwrap();
    assert_eq!(whoami(token).await, StatusCode::OK);
    logout(token).await;
    logout("personal").await;
    assert_eq!(whoami(token).await, StatusCode::UNAUTHORIZED);
    assert_eq!(whoami("personal").await, StatusCode::OK);

    // Expired logins are swept; expired personal tokens stay listed.
    let past = time::OffsetDateTime::now_utc() - time::Duration::minutes(1);
    users::create_login_token(&pool, admin, "old-login", past)
        .await
        .unwrap();
    users::create_token(&pool, admin, "old", "old", Some(past), &Authority::Standing)
        .await
        .unwrap();
    assert_eq!(whoami("old-login").await, StatusCode::UNAUTHORIZED);
    let report = ferroacs_server::maintenance::run_once(&server.state)
        .await
        .unwrap();
    assert_eq!(report.auth_rows_deleted, 1);
    let names: Vec<String> = users::tokens(&pool, admin)
        .await
        .unwrap()
        .into_iter()
        .map(|t| t.name)
        .collect();
    assert_eq!(names, ["ci", "old"]);
}
