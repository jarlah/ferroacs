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

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn conversation_log_and_quirks(pool: PgPool) {
    use ferroacs_model::device::{ProvisioningMode, Quirk, Quirks};
    use ferroacs_storage::events;

    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "DBG001");
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-DBG001").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();

    // P-21: enable conversation log and run a session with NextLevel0InGpn + XmlCharFilter.
    let mut quirks = Quirks::default();
    quirks.0.insert(Quirk::NextLevel0InGpn);
    quirks.0.insert(Quirk::XmlCharFilter);
    unit_types::set_quirks(
        &pool,
        b.unit_type_id,
        &quirks,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();
    devices::set_debug_until(
        &pool,
        &id,
        Some(time::OffsetDateTime::now_utc() + time::Duration::minutes(10)),
    )
    .await
    .unwrap();
    devices::set_mode(&pool, &id, ProvisioningMode::Regular, true)
        .await
        .unwrap();
    // Embed an illegal XML 1.0 control character (\x01) in a CPE value.
    cpe.set_value("Device.Time.NTPServer1", "ab\u{0001}cd");
    cpe.session(&[]).await.unwrap();

    let logs = events::session_logs(&pool, &id, 50).await.unwrap();
    assert!(
        logs.iter()
            .any(|l| l.direction == "in" && l.body.contains("Inform")),
        "{logs:?}"
    );
    assert!(
        logs.iter()
            .any(|l| l.direction == "out" && l.body.contains("<NextLevel>0</NextLevel>")),
        "NextLevel0InGpn quirk must emit <NextLevel>0</NextLevel>: {logs:?}"
    );
    // XmlCharFilter stripped \x01 from the stored parameter value.
    let tree = devices::load_params(&pool, &id).await.unwrap();
    assert_eq!(tree.value(&p("Device.Time.NTPServer1")), Some("abcd"));

    // Turning debug off stops logging subsequent sessions.
    let count_before = logs.len();
    devices::set_debug_until(&pool, &id, None).await.unwrap();
    cpe.session(&[]).await.unwrap();
    assert_eq!(
        events::session_logs(&pool, &id, 50).await.unwrap().len(),
        count_before
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn spv_status_1_schedules_reboot_for_boot_required_param(pool: PgPool) {
    use ferroacs_model::device::PendingAction;
    use ferroacs_model::param::ParamType;
    use ferroacs_model::schema::{ParamDef, ParamFlags};

    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "SD08A");
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-SD08A").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();

    // Mark SSID as RWB (boot required), and make the CPE reply Status=1 to SPV (SD-08).
    unit_types::upsert_params(
        &pool,
        b.unit_type_id,
        &[ParamDef {
            path: p("Device.WiFi.SSID.1.SSID"),
            ty: ParamType::String,
            flags: "RWB".parse::<ParamFlags>().unwrap(),
            constraint: None,
        }],
    )
    .await
    .unwrap();
    profiles::set_param(
        &pool,
        b.profile_id,
        &p("Device.WiFi.SSID.1.SSID"),
        &TypedValue::string("needs-reboot"),
    )
    .await
    .unwrap();
    cpe.cfg.spv_status = 1;
    let s1 = cpe.session(&[]).await.unwrap();
    assert!(s1.rpcs.contains(&"SetParameterValues"), "{s1:?}");
    let after = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    assert_eq!(
        after.pending_action,
        Some(PendingAction::Reboot),
        "SPV status 1 on B-flagged param must schedule a Reboot"
    );

    // Next session executes the scheduled Reboot.
    let s2 = cpe.session(&[]).await.unwrap();
    assert!(s2.rpcs.contains(&"Reboot"), "{s2:?}");
    let after2 = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    assert_eq!(after2.pending_action, None);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn parameter_key_quirk_completes_config_job_on_spv(pool: PgPool) {
    use ferroacs_model::device::{Quirk, Quirks};
    use ferroacs_model::group::GroupFilter;
    use ferroacs_model::ids::{GroupName, JobName};
    use ferroacs_model::job::{JobKind, JobStatus};
    use ferroacs_storage::groups::{self, GroupInput};
    use ferroacs_storage::jobs_admin::{self, JobInput};

    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "PKQ01");
    cpe.cfg.ignore_parameter_key = true;
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-PKQ01").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();

    let mut quirks = Quirks::default();
    quirks.0.insert(Quirk::ParameterKey);
    unit_types::set_quirks(
        &pool,
        b.unit_type_id,
        &quirks,
        &std::collections::BTreeMap::new(),
    )
    .await
    .unwrap();
    let g = groups::create(
        &pool,
        b.unit_type_id,
        &GroupInput {
            name: GroupName::try_from("all").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let mut params = std::collections::BTreeMap::new();
    params.insert(p("Device.Time.NTPServer1"), TypedValue::string("ntp.quirk"));
    let job = jobs_admin::create(
        &pool,
        b.unit_type_id,
        &JobInput {
            name: JobName::try_from("cfg-quirk").unwrap(),
            description: String::new(),
            group_id: g,
            kind: JobKind::Config,
            class: None,
            file_id: None,
            params,
            stop_rules: "".parse().unwrap(),
            unconfirmed_timeout_secs: 600,
            depends_on: None,
            repeat_count: None,
            repeat_interval_secs: None,
            stages: vec![],
        },
    )
    .await
    .unwrap();
    jobs_admin::set_status(&pool, job, JobStatus::Started, None)
        .await
        .unwrap();

    // P-17: single session completes the CONFIG job immediately after SPV even though the CPE
    // never updates ParameterKey.
    let s = cpe.session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"SetParameterValues"), "{s:?}");
    assert_eq!(cpe.value("Device.Time.NTPServer1"), Some("ntp.quirk"));
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 1, "{j:?}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn device_without_periodic_inform_interval_still_provisions(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "NOPII");
    // Drop PeriodicInformInterval before discovery (SD-18 / P-10).
    cpe.params
        .remove(&p("Device.ManagementServer.PeriodicInformInterval"));
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-NOPII").unwrap();
    let b = devices::load_bundle(&pool, &id).await.unwrap().unwrap();
    profiles::set_param(
        &pool,
        b.profile_id,
        &p("Device.WiFi.SSID.1.SSID"),
        &TypedValue::string("still-works"),
    )
    .await
    .unwrap();
    let s = cpe.session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"SetParameterValues"), "{s:?}");
    assert_eq!(cpe.value("Device.WiFi.SSID.1.SSID"), Some("still-works"));
    let err: Option<String> = sqlx::query_scalar(
        "SELECT error FROM provisioning_events WHERE device_id = $1 ORDER BY time DESC LIMIT 1",
    )
    .bind(id.as_str())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        err.as_deref()
            .is_some_and(|e| e.contains("PeriodicInformInterval")),
        "missing PII defect should be logged: {err:?}"
    );
}
