//! `scope_map`: the identity provider decides unit type and profile scopes (design/OIDC.md
//! §3), with the in-process IdP. `oidc` runs scenario 10 against an external mock.
use crate::common;
use crate::common::browser::Browser;
use crate::common::idp::{AUDIENCE, Idp};
use crate::oidc_flow::{add_user, config_from, identity, provider_toml, sign_in};

use std::fmt::Write as _;

use ferroacs_model::ids::{ProfileId, ProfileName, UnitTypeId, UnitTypeName, UserId};
use ferroacs_storage::users::{self, Role, Scope};
use ferroacs_storage::{profiles, unit_types};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use sqlx::PgPool;

/// The unit types the maps below name: `HGW`, and `STB` with a profile `lab`.
struct Fleet {
    hgw: UnitTypeId,
    stb: UnitTypeId,
    lab: ProfileId,
}

async fn fleet(pool: &PgPool) -> Fleet {
    let unit_type = async |name: &str| {
        let new = unit_types::NewUnitType {
            name: UnitTypeName::try_from(name).unwrap(),
            vendor: String::new(),
            description: String::new(),
            protocol: "cwmp".parse().unwrap(),
        };
        unit_types::create(pool, &new).await.unwrap()
    };
    let (hgw, stb) = (unit_type("HGW").await, unit_type("STB").await);
    let lab = ProfileName::try_from("lab").unwrap();
    let lab = profiles::create(pool, stb, &lab).await.unwrap();
    Fleet { hgw, stb, lab }
}

impl Fleet {
    fn all_of_hgw(&self) -> Scope {
        Scope {
            unit_type_id: self.hgw,
            profile_id: None,
        }
    }

    fn lab_of_stb(&self) -> Scope {
        Scope {
            unit_type_id: self.stb,
            profile_id: Some(self.lab),
        }
    }
}

/// Roles from `groups`, scopes from `claim`. Two entries name things that do not exist.
fn mapped(idp: &Idp, claim: &str) -> String {
    let mut toml = provider_toml("staff", &idp.base, "");
    let _ = write!(
        toml,
        "[providers.staff.api]\naudience = \"{AUDIENCE}\"\nalgorithms = [\"ES256\"]\n\
         [providers.staff.claims]\nscopes = \"{claim}\"\n\
         [providers.staff.provisioning]\njit = true\n\
         [providers.staff.role_map]\nadmin = [\"admins\"]\noperator = [\"ops\"]\n"
    );
    for (group, unit_type, profile) in [
        ("vendor-a", "HGW", None),
        ("vendor-b", "STB", Some("lab")),
        ("vendor-a", "Nothing", None),
        ("vendor-a", "STB", Some("missing")),
    ] {
        let _ = write!(
            toml,
            "[[providers.staff.scope_map]]\ngroups = [\"{group}\"]\nunit_type = \"{unit_type}\"\n"
        );
        if let Some(profile) = profile {
            let _ = writeln!(toml, "profile = \"{profile}\"");
        }
    }
    toml
}

async fn user_id(pool: &PgPool, name: &str) -> UserId {
    users::list(pool)
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.username.as_str() == name)
        .unwrap()
        .id
}

/// The permissions of `name`: their ids, which change when rows are rewritten, and scopes.
async fn permissions(pool: &PgPool, name: &str) -> (Vec<i64>, Vec<Scope>) {
    let id = user_id(pool, name).await;
    let mut rows = users::scopes(pool, id).await.unwrap();
    rows.sort_by_key(|(_, s)| s.unit_type_id.get());
    rows.into_iter().unzip()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_ui_login_gives_exactly_the_mapped_scopes(pool: PgPool) {
    let fleet = fleet(&pool).await;
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), config_from(&mapped(&idp, "teams"))).await;
    let login = async |teams: Value| {
        let mut browser = Browser::new(&server.base);
        let claims = json!({"preferred_username": "alice", "groups": ["ops"], "teams": teams});
        assert_eq!(
            sign_in(&mut browser, &idp, "staff", claims).await,
            "/devices"
        );
        browser
    };

    // A user created at this login. What the map names but does not exist is left out.
    login(json!(["vendor-a"])).await;
    let first = permissions(&pool, "alice").await;
    assert_eq!(first.1, [fleet.all_of_hgw()]);
    // Nothing changed, so nothing is written.
    login(json!(["vendor-a", "unmapped"])).await;
    assert_eq!(permissions(&pool, "alice").await, first);

    let mut browser = login(json!(["vendor-a", "vendor-b"])).await;
    let both = [fleet.all_of_hgw(), fleet.lab_of_stb()];
    assert_eq!(permissions(&pool, "alice").await.1, both);
    let listed: Value = browser
        .get("/api/v1/unit-types")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 2, "{listed}");

    login(json!("vendor-b")).await;
    assert_eq!(permissions(&pool, "alice").await.1, [fleet.lab_of_stb()]);
    // Scopes are read at each request, so an older session has lost them as well.
    let listed: Value = browser
        .get("/api/v1/unit-types")
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(listed.as_array().unwrap().len(), 1, "{listed}");

    // An ID token without the claim says that there are none.
    login(Value::Null).await;
    assert_eq!(permissions(&pool, "alice").await.1, []);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn access_tokens_apply_the_scopes_they_carry(pool: PgPool) {
    let fleet = fleet(&pool).await;
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), config_from(&mapped(&idp, "teams"))).await;
    let alice = identity(&idp, "sub-1");
    add_user(&pool, "alice", Role::Operator, Some(&alice)).await;
    // The names of the unit types a token lets its bearer see.
    let sees = async |teams: Option<Value>| {
        let mut claims = json!({"groups": ["ops"]});
        if let Some(teams) = teams {
            claims["teams"] = teams;
        }
        let r = reqwest::Client::new()
            .get(format!("{}/api/v1/unit-types", server.base))
            .bearer_auth(idp.access_token(&claims))
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let listed: Vec<Value> = r.json().await.unwrap();
        listed
            .iter()
            .map(|u| u["name"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };

    assert_eq!(sees(Some(json!(["vendor-a"]))).await, ["HGW"]);
    let first = permissions(&pool, "alice").await;
    assert_eq!(first.1, [fleet.all_of_hgw()]);
    assert_eq!(sees(Some(json!(["vendor-a"]))).await, ["HGW"]);
    assert_eq!(permissions(&pool, "alice").await, first);
    // A token without the claim says nothing about scopes: the stored ones stand.
    assert_eq!(sees(None).await, ["HGW"]);
    assert_eq!(permissions(&pool, "alice").await, first);

    assert_eq!(sees(Some(json!(["vendor-b"]))).await, ["STB"]);
    assert_eq!(permissions(&pool, "alice").await.1, [fleet.lab_of_stb()]);
    assert_eq!(sees(Some(json!([]))).await, Vec::<String>::new());
    assert_eq!(permissions(&pool, "alice").await.1, []);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn managed_scopes_cannot_be_changed_by_hand(pool: PgPool) {
    let fleet = fleet(&pool).await;
    let (staff, partners) = (Idp::start().await, Idp::start().await);
    let toml = mapped(&staff, "groups") + &provider_toml("partners", &partners.base, "");
    let server = common::start(pool.clone(), config_from(&toml)).await;
    add_user(
        &pool,
        "root",
        Role::Admin,
        Some(&identity(&staff, "sub-root")),
    )
    .await;
    add_user(
        &pool,
        "paula",
        Role::Operator,
        Some(&identity(&partners, "sub-1")),
    )
    .await;
    add_user(&pool, "local", Role::Operator, None).await;
    let paula = user_id(&pool, "paula").await;
    users::add_scope(&pool, paula, fleet.all_of_hgw(), &[])
        .await
        .unwrap();

    let mut alice = Browser::new(&server.base);
    let claims = json!({"preferred_username": "alice", "groups": ["ops", "vendor-a"]});
    sign_in(&mut alice, &staff, "staff", claims).await;
    // A provider without a scope map leaves scopes alone.
    let mut browser = Browser::new(&server.base);
    assert_eq!(
        sign_in(&mut browser, &partners, "partners", json!({})).await,
        "/devices"
    );
    assert_eq!(permissions(&pool, "paula").await.1, [fleet.all_of_hgw()]);

    // An administrator, through the API.
    let token = staff.access_token(&json!({"sub": "sub-root", "groups": ["admins"]}));
    let call = async |method: Method, path: String, body: Value| {
        let r = reqwest::Client::new()
            .request(method, format!("{}/api/v1{path}", server.base))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        (r.status(), r.json::<Value>().await.unwrap())
    };
    let scope = json!({"unit_type_id": fleet.stb, "profile_id": null});
    let managed = user_id(&pool, "alice").await;
    let (held, before) = permissions(&pool, "alice").await;
    let path = format!("/users/{managed}/permissions");
    let (status, v) = call(Method::POST, path, scope.clone()).await;
    assert_eq!(status, StatusCode::CONFLICT, "{v}");
    assert!(v["error"].as_str().unwrap().contains("identity provider"));
    // Whose permission it is counts, not whose the path says.
    for owner in [managed, paula] {
        let path = format!("/users/{owner}/permissions/{}", held[0]);
        let (status, v) = call(Method::DELETE, path, Value::Null).await;
        assert_eq!(status, StatusCode::CONFLICT, "{v}");
    }
    assert_eq!(
        permissions(&pool, "alice").await,
        (held.clone(), before.clone())
    );
    for name in ["paula", "local"] {
        let id = user_id(&pool, name).await;
        let path = format!("/users/{id}/permissions");
        let (status, v) = call(Method::POST, path.clone(), scope.clone()).await;
        assert_eq!(status, StatusCode::OK, "{name}: {v}");
        let path = format!("{path}/{}", v["id"]);
        let (status, v) = call(Method::DELETE, path, Value::Null).await;
        assert_eq!(status, StatusCode::OK, "{name}: {v}");
    }

    // The same through the UI.
    let mut root = Browser::new(&server.base);
    let claims = json!({"sub": "sub-root", "groups": ["admins"]});
    sign_in(&mut root, &staff, "staff", claims).await;
    let (user, unit_type) = (managed.to_string(), fleet.stb.to_string());
    let (status, body) = root
        .server_fn::<ferroacs_ui::server::Grant>(&[("user", &user), ("unit_type", &unit_type)])
        .await;
    assert!(
        !status.is_success() && body.contains("identity provider"),
        "{status} {body}"
    );
    let permission = held[0].to_string();
    let (status, body) = root
        .server_fn::<ferroacs_ui::server::Revoke>(&[("permission", &permission)])
        .await;
    assert!(
        !status.is_success() && body.contains("identity provider"),
        "{status} {body}"
    );
    assert_eq!(permissions(&pool, "alice").await, (held, before.clone()));

    // Unlinked, the user is managed here again, starting from what they had.
    users::set_identity(&pool, managed, None).await.unwrap();
    assert_eq!(permissions(&pool, "alice").await.1, before);
    let path = format!("/users/{managed}/permissions");
    let (status, v) = call(Method::POST, path, scope).await;
    assert_eq!(status, StatusCode::OK, "{v}");
}

/// A scope map goes by names, so a renamed unit type is no longer the one it means.
#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn a_renamed_unit_type_leaves_its_entry_behind(pool: PgPool) {
    let fleet = fleet(&pool).await;
    let idp = Idp::start().await;
    let server = common::start(pool.clone(), config_from(&mapped(&idp, "groups"))).await;
    add_user(
        &pool,
        "root",
        Role::Admin,
        Some(&identity(&idp, "sub-root")),
    )
    .await;
    let alice = json!({"preferred_username": "alice", "groups": ["ops", "vendor-a", "vendor-b"]});
    let mut browser = Browser::new(&server.base);
    sign_in(&mut browser, &idp, "staff", alice.clone()).await;
    assert_eq!(permissions(&pool, "alice").await.1.len(), 2);

    let token = idp.access_token(&json!({"sub": "sub-root", "groups": ["admins"]}));
    let http = reqwest::Client::new();
    let put = async |path: String, body: Value| {
        let url = format!("{}/api/v1{path}", server.base);
        let r = http.put(url).bearer_auth(&token).json(&body);
        assert_eq!(r.send().await.unwrap().status(), StatusCode::OK);
    };
    let renamed = json!({"name": "HGW-2", "vendor": "", "description": "", "protocol": "cwmp"});
    put(format!("/unit-types/{}", fleet.hgw), renamed).await;
    let mut profile = serde_json::to_value(profiles::get(&pool, fleet.lab).await.unwrap()).unwrap();
    profile["name"] = json!("bench");
    put(format!("/profiles/{}", fleet.lab), profile).await;

    sign_in(&mut Browser::new(&server.base), &idp, "staff", alice).await;
    assert_eq!(permissions(&pool, "alice").await.1, []);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn the_users_page_says_who_manages_the_scopes(pool: PgPool) {
    let _fleet = fleet(&pool).await;
    let idp = Idp::start().await;
    let config = config_from(&mapped(&idp, "groups"));
    let root = identity(&idp, "sub-root");
    add_user(&pool, "root", Role::Admin, Some(&root)).await;
    add_user(
        &pool,
        "alice",
        Role::Operator,
        Some(&identity(&idp, "sub-1")),
    )
    .await;
    add_user(&pool, "local", Role::Operator, None).await;
    let admin = user_id(&pool, "root").await;
    let session = users::IdpSession {
        issuer: &idp.base,
        sid: None,
        subject: "sub-root",
        id_token: "id-token",
        issued_at: time::OffsetDateTime::now_utc(),
    };
    let ttl = time::Duration::hours(1);
    users::create_idp_session(&pool, admin, "page-session", ttl, &root, session)
        .await
        .unwrap();
    let note = "Managed by the identity provider";
    for (name, managed) in [("alice", true), ("local", false)] {
        let id = user_id(&pool, name).await;
        let path = format!("/users/{id}");
        let page = common::render(&pool, config.clone(), &path, "page-session").await;
        assert!(page.contains(name), "{page}");
        assert_eq!(page.contains(note), managed, "{name}: {page}");
        assert_eq!(page.contains("Grant…"), !managed, "{name}: {page}");
    }
}
