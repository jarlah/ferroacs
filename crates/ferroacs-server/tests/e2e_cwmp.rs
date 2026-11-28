//! TR-069 end-to-end tests: ferroacs-sim CPE ↔ in-process server ↔ real Postgres.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use ferroacs_model::ids::{DeviceId, UnitTypeName};
use ferroacs_model::param::{ParameterPath, TypedValue};
use ferroacs_storage::{devices, profiles, unit_types};
use sqlx::PgPool;

fn p(s: &str) -> ParameterPath {
    ParameterPath::try_from(s).unwrap()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn bootstrap_discovery_provisioning_and_fast_path(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "E2E0001");

    // 1. Bootstrap: discovery (GPN + GPV of the tree), then the periodic interval is set.
    let s1 = cpe.session(&[]).await.unwrap();
    assert_eq!(
        s1.rpcs,
        vec![
            "GetParameterNames",
            "GetParameterValues",
            "SetParameterValues"
        ],
        "{s1:?}"
    );
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .expect("unit type created by discovery");
    assert!(
        ut.schema.len() >= 20,
        "schema discovered: {}",
        ut.schema.len()
    );
    let id = DeviceId::try_from("00D09E-SimGW-E2E0001").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    assert!(!b.discover_requested);
    assert_eq!(
        b.periodic_interval,
        cpe.value("Device.ManagementServer.PeriodicInformInterval")
            .and_then(|v| v.parse().ok())
    );
    let first_key = cpe.parameter_key().to_owned();
    assert_eq!(first_key.len(), 24, "ParameterKey = desired hash");

    // 2. The operator sets a profile value: next session reads and writes only the diff.
    profiles::set_param(
        &pool,
        b.profile_id,
        &p("Device.WiFi.SSID.1.SSID"),
        &TypedValue::string("ferro"),
    )
    .await
    .unwrap();
    let s2 = cpe.session(&[]).await.unwrap();
    assert_eq!(
        s2.rpcs,
        vec!["GetParameterValues", "SetParameterValues"],
        "{s2:?}"
    );
    assert_eq!(cpe.value("Device.WiFi.SSID.1.SSID"), Some("ferro"));
    assert_ne!(cpe.parameter_key(), first_key);
    // The ACS's stored view follows a successful SPV (the fast path never re-reads it).
    let tree = devices::load_params(&pool, &id).await.unwrap();
    assert_eq!(
        tree.value(&p("Device.WiFi.SSID.1.SSID")),
        Some("ferro"),
        "stored tree must reflect the applied value"
    );

    // 3. Steady state: two HTTP round trips, no RPCs (ADR-0004).
    let s3 = cpe.session(&[]).await.unwrap();
    assert!(s3.rpcs.is_empty(), "{s3:?}");
    assert_eq!(s3.http_requests, 2);

    // Provisioning events were recorded for every session.
    let n: i64 =
        sqlx::query_scalar("SELECT count(*) FROM provisioning_events WHERE device_id = $1")
            .bind(id.as_str())
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(n, 3);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn wrong_credentials_are_rejected(pool: PgPool) {
    let server = common::start(pool, common::config()).await;
    let mut c = ferroacs_sim::cwmp::CpeConfig::new(server.cwmp_url(), "BAD1").unwrap();
    c.username = Some("acs".into());
    c.password = Some("wrong".into());
    let mut cpe = ferroacs_sim::cwmp::Cpe::new(c, reqwest::Client::new()).unwrap();
    assert!(cpe.session(&[]).await.is_err());
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn unknown_device_without_registration_gets_no_rpcs(pool: PgPool) {
    let mut cfg = common::config();
    cfg.provisioning.registration = ferroacs_server::config::Registration::Off;
    let server = common::start(pool.clone(), cfg).await;
    let mut cpe = common::cpe(&server, "UNKNOWN1");
    let s = cpe.session(&[]).await.unwrap();
    assert_eq!(s.rpcs, [] as [&str; 0]);
    let n: i64 = sqlx::query_scalar("SELECT count(*) FROM devices")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn provisioning_via_rules(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "RULE01");
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-RULE01").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    let ut = unit_types::get(&pool, b.unit_type_id).await.unwrap();
    let src = r#"
        rule "ssid per device" priority 5
        when param("Device.DeviceInfo.ModelName") ?? "" == "SimGW-1"
        set "Device.WiFi.SSID.1.SSID" = concat("ferro-", lower(serial))

        rule "ntp" set "Device.Time.NTPServer1" = "ntp.ferroacs.example"
    "#;
    // Validated at save time against the discovered schema.
    ferroacs_rules::compile(src, &ut.schema).unwrap();
    assert!(
        ferroacs_rules::compile(
            r#"rule "x" set "Device.DeviceInfo.ModelName" = "y""#,
            &ut.schema
        )
        .is_err()
    );
    let mut prof = profiles::get(&pool, b.profile_id).await.unwrap();
    prof.rules = src.into();
    profiles::update(&pool, &prof).await.unwrap();

    let s = cpe.session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"SetParameterValues"), "{s:?}");
    assert_eq!(cpe.value("Device.WiFi.SSID.1.SSID"), Some("ferro-rule01"));
    assert_eq!(
        cpe.value("Device.Time.NTPServer1"),
        Some("ntp.ferroacs.example")
    );
    // Converged: the rule output is part of the desired hash; no writes next time.
    let s = cpe.session(&[]).await.unwrap();
    assert!(!s.rpcs.contains(&"SetParameterValues"), "{s:?}");
}
