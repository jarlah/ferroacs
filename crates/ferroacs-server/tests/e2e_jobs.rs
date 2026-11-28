//! Jobs end-to-end: staged firmware rollout with canary stage, verification via
//! TransferComplete, stop rules, reboot jobs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use ferroacs_model::device::FileKind;
use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{FileName, GroupName, JobName, SoftwareVersion, UnitTypeName};
use ferroacs_model::job::{JobKind, JobStatus, Stage, StageCap};
use ferroacs_sim::cwmp::Cpe;
use ferroacs_storage::files::{self, NewFile};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::jobs_admin::{self, JobInput};
use ferroacs_storage::unit_types;
use sqlx::PgPool;
use time::OffsetDateTime;

async fn fleet(server: &common::TestServer, n: usize, prefix: &str) -> Vec<Cpe> {
    let mut cpes = Vec::new();
    for i in 0..n {
        let mut c = common::cpe(server, &format!("{prefix}{i:03}"));
        c.session(&[]).await.unwrap();
        cpes.push(c);
    }
    cpes
}

async fn setup_job(
    pool: &PgPool,
    kind: JobKind,
    stages: Vec<Stage>,
    rules: &str,
) -> ferroacs_model::ids::JobId {
    let ut = unit_types::by_name(pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let file = if kind == JobKind::Software {
        Some(
            files::create(
                pool,
                ut,
                &NewFile {
                    name: FileName::try_from(format!("fw-{rules}.bin")).unwrap(),
                    kind: FileKind::Firmware,
                    version: Some(SoftwareVersion::try_from("2.0.0").unwrap()),
                    description: String::new(),
                    target_name: None,
                    owner: None,
                },
                b"FERROACS-SIM-FW:2.0.0\nbinary...",
            )
            .await
            .unwrap(),
        )
    } else {
        None
    };
    let group = groups::create(
        pool,
        ut,
        &GroupInput {
            name: GroupName::try_from(format!("all-{rules}")).unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let job = jobs_admin::create(
        pool,
        ut,
        &JobInput {
            name: JobName::try_from(format!("job-{rules}")).unwrap(),
            description: String::new(),
            group_id: group,
            kind,
            class: None,
            file_id: file,
            params: std::collections::BTreeMap::default(),
            stop_rules: rules.parse().unwrap(),
            unconfirmed_timeout_secs: 600,
            depends_on: None,
            repeat_count: None,
            repeat_interval_secs: None,
            stages,
        },
    )
    .await
    .unwrap();
    jobs_admin::set_status(pool, job, JobStatus::Started, None)
        .await
        .unwrap();
    job
}

async fn tick(pool: &PgPool) -> ferroacs_jobs::TickReport {
    ferroacs_jobs::tick(pool, OffsetDateTime::now_utc())
        .await
        .unwrap()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn staged_firmware_rollout(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 10, "FW").await;
    let job = setup_job(
        &pool,
        JobKind::Software,
        vec![
            Stage {
                cap: StageCap::Count(2),
                soak_secs: 0,
            },
            Stage {
                cap: StageCap::Percent(100),
                soak_secs: 0,
            },
        ],
        "a3",
    )
    .await;
    // Before the scheduler computed the first stage limit, a staged job admits nobody.
    let s = cpes[0].session(&[]).await.unwrap();
    assert!(
        !s.rpcs.contains(&"Download"),
        "admitted before the stage limit existed: {s:?}"
    );
    tick(&pool).await;
    assert_eq!(
        jobs_admin::get(&pool, job).await.unwrap().stage_limit,
        Some(2)
    );

    // Canary stage: exactly two devices get the Download.
    let mut downloaded = Vec::new();
    for (i, c) in cpes.iter_mut().enumerate() {
        let s = c.session(&[]).await.unwrap();
        if s.rpcs.contains(&"Download") {
            downloaded.push(i);
        }
    }
    assert_eq!(downloaded.len(), 2, "canary stage admits two");
    // They reboot into the new firmware and report TransferComplete: verified OK.
    for &i in &downloaded {
        cpes[i].session(&[]).await.unwrap();
        assert_eq!(
            cpes[i].value("Device.DeviceInfo.SoftwareVersion"),
            Some("2.0.0")
        );
    }
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 2, "{j:?}");

    // Stage filled and soaked: the scheduler opens the 100 % stage.
    let r = tick(&pool).await;
    assert_eq!(r.stage_advances, 1);
    assert_eq!(
        jobs_admin::get(&pool, job).await.unwrap().stage_limit,
        Some(10)
    );
    for c in &mut cpes {
        c.session(&[]).await.unwrap();
        c.session(&[]).await.unwrap();
        assert_eq!(c.value("Device.DeviceInfo.SoftwareVersion"), Some("2.0.0"));
    }
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 10);
    assert_eq!(j.started_count, 10);
    // A non-repeatable job never runs twice on a device.
    let s = cpes[0].session(&[]).await.unwrap();
    assert!(!s.rpcs.contains(&"Download"));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn stop_rule_pauses_failing_rollout(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 6, "BAD").await;
    for c in &mut cpes {
        c.cfg.download_fault = 9010;
    }
    let job = setup_job(&pool, JobKind::Software, vec![], "c3").await;
    for c in &mut cpes {
        c.session(&[]).await.unwrap(); // Download
        c.session(&[]).await.unwrap(); // TransferComplete with fault → confirmed failed
        let j = jobs_admin::get(&pool, job).await.unwrap();
        if j.counters.confirmed_failed >= 3 {
            break;
        }
    }
    let r = tick(&pool).await;
    assert_eq!(r.paused.len(), 1, "{r:?}");
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.status, JobStatus::Paused);
    assert!(j.paused_reason.unwrap().contains("c3"));
    // Paused jobs are not offered to devices.
    let s = cpes[5].session(&[]).await.unwrap();
    assert!(!s.rpcs.contains(&"Download"));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn reboot_job_verified_by_m_reboot(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 1, "RB").await;
    let job = setup_job(&pool, JobKind::Restart, vec![], "n5").await;
    let s = cpes[0].session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"Reboot"), "{s:?}");
    assert_eq!(
        jobs_admin::get(&pool, job)
            .await
            .unwrap()
            .counters
            .completed_ok,
        0
    );
    cpes[0].session(&[]).await.unwrap();
    assert_eq!(
        jobs_admin::get(&pool, job)
            .await
            .unwrap()
            .counters
            .completed_ok,
        1
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn unconfirmed_timeout_fails_silent_devices(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 1, "TO").await;
    let job = setup_job(&pool, JobKind::Software, vec![], "a9").await;
    let s = cpes[0].session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"Download"));
    // The device never comes back; 11 minutes later the 600 s timeout fires.
    let later = OffsetDateTime::now_utc() + time::Duration::minutes(11);
    let r = ferroacs_jobs::tick(&pool, later).await.unwrap();
    assert_eq!(r.timed_out, 1);
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.unconfirmed_failed, 1);
    let rows = jobs_admin::devices(&pool, job, None, 10).await.unwrap();
    assert_eq!(rows[0].reason.as_deref(), Some("unconfirmed timeout"));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn download_status_1_waits_for_transfer_complete(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 1, "SD19").await;
    cpes[0].cfg.defer_transfer_complete = true;
    let job = setup_job(&pool, JobKind::Software, vec![], "a5").await;

    // Session 1: Download accepted with Status=1 (async transfer).
    let s1 = cpes[0].session(&[]).await.unwrap();
    assert!(s1.rpcs.contains(&"Download"), "{s1:?}");
    // Session 2: interim periodic Inform without TransferComplete keeps job STARTED (SD-19).
    let s2 = cpes[0].session(&[]).await.unwrap();
    assert!(!s2.rpcs.contains(&"Download"), "{s2:?}");
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 0, "{j:?}");
    assert_eq!(j.counters.confirmed_failed, 0, "{j:?}");

    // Session 3: TransferComplete + new SoftwareVersion arrives -> COMPLETED_OK.
    cpes[0].cfg.defer_transfer_complete = false;
    cpes[0].session(&[]).await.unwrap();
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 1, "{j:?}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn vendor_config_job_sends_file_type_3(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 1, "VCF").await;
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let file = files::create(
        &pool,
        ut,
        &NewFile {
            name: FileName::try_from("cfg.xml").unwrap(),
            kind: FileKind::VendorConfig,
            version: None,
            description: String::new(),
            target_name: Some("vendor.cfg".into()),
            owner: None,
        },
        b"<vendor-config/>",
    )
    .await
    .unwrap();
    let group = groups::create(
        &pool,
        ut,
        &GroupInput {
            name: GroupName::try_from("all-vcf").unwrap(),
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
        ut,
        &JobInput {
            name: JobName::try_from("vcf-job").unwrap(),
            description: String::new(),
            group_id: group,
            kind: JobKind::VendorConfig,
            class: None,
            file_id: Some(file),
            params: std::collections::BTreeMap::default(),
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

    let s = cpes[0].session(&[]).await.unwrap();
    assert!(s.rpcs.contains(&"Download"), "{s:?}");
    assert_eq!(
        cpes[0].last_download_file_type,
        Some(ferroacs_cwmp::message::FileType::VendorConfig)
    );
    // TransferComplete verifies the vendor config download.
    cpes[0].session(&[]).await.unwrap();
    assert_eq!(
        jobs_admin::get(&pool, job)
            .await
            .unwrap()
            .counters
            .completed_ok,
        1
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn job_chain_requires_dependency_completed_ok(pool: PgPool) {
    use ferroacs_model::param::{ParameterPath, TypedValue};

    let server = common::start(pool.clone(), common::config()).await;
    let mut cpes = fleet(&server, 2, "CHN").await;
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let group = groups::create(
        &pool,
        ut,
        &GroupInput {
            name: GroupName::try_from("all-chain").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let mut params = std::collections::BTreeMap::new();
    params.insert(
        ParameterPath::try_from("Device.Time.NTPServer1").unwrap(),
        TypedValue::string("ntp.chain"),
    );
    let step1 = jobs_admin::create(
        &pool,
        ut,
        &JobInput {
            name: JobName::try_from("step1-cfg").unwrap(),
            description: String::new(),
            group_id: group,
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
    let step2 = jobs_admin::create(
        &pool,
        ut,
        &JobInput {
            name: JobName::try_from("step2-reboot").unwrap(),
            description: String::new(),
            group_id: group,
            kind: JobKind::Restart,
            class: None,
            file_id: None,
            params: std::collections::BTreeMap::default(),
            stop_rules: "".parse().unwrap(),
            unconfirmed_timeout_secs: 600,
            depends_on: Some(step1),
            repeat_count: None,
            repeat_interval_secs: None,
            stages: vec![],
        },
    )
    .await
    .unwrap();
    jobs_admin::set_status(&pool, step1, JobStatus::Started, None)
        .await
        .unwrap();
    jobs_admin::set_status(&pool, step2, JobStatus::Started, None)
        .await
        .unwrap();

    // Device 0 succeeds step1 (session 1: SPV, session 2: verified OK -> step2 Reboot starts,
    // session 3: M Reboot verifies step2).
    let s1 = cpes[0].session(&[]).await.unwrap();
    assert!(s1.rpcs.contains(&"SetParameterValues") && !s1.rpcs.contains(&"Reboot"));
    let s2 = cpes[0].session(&[]).await.unwrap();
    assert!(
        s2.rpcs.contains(&"Reboot"),
        "step2 runs after step1 OK: {s2:?}"
    );
    cpes[0].session(&[]).await.unwrap();
    assert_eq!(
        jobs_admin::get(&pool, step1)
            .await
            .unwrap()
            .counters
            .completed_ok,
        1
    );
    assert_eq!(
        jobs_admin::get(&pool, step2)
            .await
            .unwrap()
            .counters
            .completed_ok,
        1
    );

    // Device 1 fails step1 (make NTPServer1 read-only so SPV faults 9008) -> step2 MUST NOT run (SD-23).
    cpes[1]
        .params
        .get_mut(&ParameterPath::try_from("Device.Time.NTPServer1").unwrap())
        .unwrap()
        .writable = false;
    cpes[1].session(&[]).await.unwrap();
    let s_after = cpes[1].session(&[]).await.unwrap();
    assert!(
        !s_after.rpcs.contains(&"Reboot"),
        "dependent job must not run when parent job failed: {s_after:?}"
    );
    assert_eq!(
        jobs_admin::get(&pool, step1)
            .await
            .unwrap()
            .counters
            .confirmed_failed,
        1
    );
    assert_eq!(
        jobs_admin::get(&pool, step2).await.unwrap().started_count,
        1
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn concurrent_download_limit_is_enforced(pool: PgPool) {
    let mut cfg = common::config();
    cfg.provisioning.concurrent_download_limit = 2;
    let server = common::start(pool.clone(), cfg).await;
    let mut cpes = fleet(&server, 6, "CDL").await;
    for c in &mut cpes {
        c.cfg.defer_transfer_complete = true;
    }
    let _job = setup_job(&pool, JobKind::Software, vec![], "a10").await;

    // All 6 devices connect concurrently; at most 2 may acquire download slots (J-17 / SD-25).
    let results = futures_util::future::join_all(cpes.iter_mut().map(|c| c.session(&[]))).await;
    let downloaded: Vec<usize> = results
        .into_iter()
        .enumerate()
        .filter(|(_, r)| r.as_ref().unwrap().rpcs.contains(&"Download"))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        downloaded.len(),
        2,
        "concurrent_download_limit=2 must admit exactly 2 simultaneous downloads"
    );

    // Complete those 2 downloads (releasing their slots), then the next batch gets 2 more slots.
    for &i in &downloaded {
        cpes[i].cfg.defer_transfer_complete = false;
        cpes[i].session(&[]).await.unwrap();
    }
    let rest: Vec<usize> = (0..6).filter(|i| !downloaded.contains(i)).collect();
    let mut next_dl = 0;
    for i in rest {
        let s = cpes[i].session(&[]).await.unwrap();
        if s.rpcs.contains(&"Download") {
            next_dl += 1;
        }
    }
    assert_eq!(next_dl, 2, "2 more devices admitted after slots released");
}
