//! Every UI page renders on the server's runtime. A page that needs more stack than its
//! threads have aborts the test process, as it would the server.
use crate::common;

use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{GroupName, JobName, ProfileName, UnitTypeName, Username};
use ferroacs_model::job::{JobKind, Stage, StageCap};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::jobs_admin::{self, JobInput};
use ferroacs_storage::users::{self, Authority, Role};
use ferroacs_storage::{profiles, unit_types};
use sqlx::PgPool;

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn every_page_renders(pool: PgPool) {
    let admin = users::create(
        &pool,
        &Username::try_from("admin").unwrap(),
        "Admin",
        &ferroacs_server::api::hash_password("admin-pass").unwrap(),
        Role::Admin,
    )
    .await
    .unwrap();
    users::create_session(
        &pool,
        admin,
        "page-session",
        time::Duration::hours(1),
        &Authority::Standing,
    )
    .await
    .unwrap();

    // One of everything with a page of its own, so no page renders only its "not found".
    let server = common::start(pool.clone(), common::config()).await;
    common::cpe(&server, "UI001").session(&[]).await.unwrap();
    let device: String = sqlx::query_scalar("SELECT device_id FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    let unit_type = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let profile = profiles::create(
        &pool,
        unit_type,
        &ProfileName::try_from("ui-profile").unwrap(),
    )
    .await
    .unwrap();
    let group = groups::create(
        &pool,
        unit_type,
        &GroupInput {
            name: GroupName::try_from("ui-group").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let job = jobs_admin::create(
        &pool,
        unit_type,
        &JobInput {
            name: JobName::try_from("ui-job").unwrap(),
            description: String::new(),
            group_id: group,
            kind: JobKind::Restart,
            class: None,
            file_id: None,
            params: std::collections::BTreeMap::default(),
            stop_rules: "".parse().unwrap(),
            unconfirmed_timeout_secs: 600,
            depends_on: None,
            repeat_count: None,
            repeat_interval_secs: None,
            stages: vec![Stage {
                cap: StageCap::Percent(100),
                soak_secs: 0,
            }],
        },
    )
    .await
    .unwrap();

    // Each page with text that only its own content has.
    let pages = [
        ("/login".to_owned(), "Sign in"),
        ("/".to_owned(), "Fleet health"),
        ("/reports".to_owned(), "software distribution"),
        ("/devices".to_owned(), "UI001"),
        (format!("/devices/{device}"), "UI001"),
        ("/unit-types".to_owned(), "SimGW"),
        (format!("/unit-types/{unit_type}"), "ui-profile"),
        (format!("/profiles/{profile}"), "Profile ui-profile"),
        ("/jobs".to_owned(), "ui-job"),
        ("/jobs/new".to_owned(), "Staged rollouts"),
        (format!("/jobs/{job}"), "ui-job"),
        ("/syslog".to_owned(), "Messages from devices"),
        ("/users".to_owned(), "Users &amp; permissions"),
        (format!("/users/{admin}"), "Revoke all access"),
        ("/cluster".to_owned(), "Server nodes"),
    ];
    for (path, expected) in pages {
        let page = common::render(&pool, common::config(), &path, "page-session").await;
        assert!(page.contains(expected), "{path}: {page}");
    }
}
