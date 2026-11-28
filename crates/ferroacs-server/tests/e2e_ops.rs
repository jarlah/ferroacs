//! Operations: Prometheus metrics, count snapshots and retention.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{GroupName, UnitTypeName};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::unit_types;
use sqlx::PgPool;

fn metric(body: &str, name_and_labels: &str) -> f64 {
    body.lines()
        .find(|l| l.starts_with(name_and_labels))
        .and_then(|l| l.rsplit(' ').next())
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| panic!("metric {name_and_labels} missing in:\n{body}"))
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn metrics_report_sessions_and_fleet(pool: PgPool) {
    let server = common::start(pool, common::config()).await;
    for i in 0..3 {
        common::cpe(&server, &format!("OPS{i:04}"))
            .session(&[])
            .await
            .unwrap();
    }
    let body = reqwest::get(format!("{}/metrics", server.base))
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    // Gauges come from the database, so they are exact for this test's fleet.
    assert_eq!(metric(&body, "ferroacs_devices "), 3.0);
    assert_eq!(metric(&body, "ferroacs_devices_active_24h "), 3.0);
    // Counters are process-wide (tests share a recorder), so only lower bounds hold.
    assert!(body.contains("ferroacs_provisioning_sessions_total{protocol=\"cwmp\""));
    assert!(body.contains("ferroacs_http_requests_total{route=\"/cwmp\""));
    assert!(body.contains("ferroacs_provisioning_session_duration_seconds_bucket"));
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn metrics_token_is_enforced(pool: PgPool) {
    let mut cfg = common::config();
    cfg.metrics_token = Some("scrape-secret".into());
    let server = common::start(pool, cfg).await;
    let url = format!("{}/metrics", server.base);
    let c = reqwest::Client::new();
    assert_eq!(c.get(&url).send().await.unwrap().status(), 401);
    assert_eq!(
        c.get(&url)
            .bearer_auth("wrong")
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        c.get(&url)
            .bearer_auth("scrape-secret")
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maintenance_snapshots_counts_and_applies_retention(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    for i in 0..2 {
        common::cpe(&server, &format!("SNAP{i:04}"))
            .session(&[])
            .await
            .unwrap();
    }
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    groups::create(
        &pool,
        ut,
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
    // An expired session_log row (retention 7 days) in its own old chunk.
    sqlx::query(
        "INSERT INTO session_log (time, device_id, direction, body)
         VALUES (now() - interval '30 days', 'x', 'in', '')",
    )
    .execute(&pool)
    .await
    .unwrap();

    let r = ferroacs_server::maintenance::run_once(&server.state)
        .await
        .unwrap();
    assert_eq!(
        r.snapshot,
        Some((1, 1)),
        "one unit type/profile/version row, one group"
    );
    let (devices, active): (i64, i64) =
        sqlx::query_as("SELECT devices, active_24h FROM device_counts")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((devices, active), (2, 2));
    let group: i64 = sqlx::query_scalar("SELECT devices FROM group_counts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(group, 2);

    let tsl = ferroacs_storage::maintenance::tsl_retention_active(&pool)
        .await
        .unwrap();
    let old: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session_log WHERE time < now() - interval '7 days'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    if tsl {
        // TimescaleDB's own policy job owns retention; the worker leaves it alone.
        assert_eq!(r.chunks_dropped, 0);
    } else {
        assert!(r.chunks_dropped >= 1, "{r:?}");
        assert_eq!(old, 0, "expired rows must be gone");
    }

    // The Apache-edition path (drop_chunks) works on either edition: exercise it directly.
    let dropped = ferroacs_storage::maintenance::drop_expired_chunks(&pool)
        .await
        .unwrap();
    let old_after: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM session_log WHERE time < now() - interval '7 days'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(old_after, 0, "drop_chunks removed the expired chunk");
    assert!(
        tsl || dropped == 0,
        "the worker already dropped it on a TSL-less install"
    );
    let fresh: i64 = sqlx::query_scalar("SELECT count(*) FROM device_counts")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(fresh, 1, "recent rows are kept");

    // A second pass within the hour takes no new snapshot.
    let r2 = ferroacs_server::maintenance::run_once(&server.state)
        .await
        .unwrap();
    assert_eq!(r2.snapshot, None);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn maintenance_deletes_old_completed_jobs(pool: PgPool) {
    use ferroacs_model::ids::JobName;
    use ferroacs_model::job::{JobKind, JobStatus};
    use ferroacs_storage::jobs_admin::{self, JobInput};

    let mut cfg = common::config();
    cfg.job_retention_days = 30;
    let server = common::start(pool.clone(), cfg).await;
    common::cpe(&server, "J18A").session(&[]).await.unwrap();
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let g = groups::create(
        &pool,
        ut,
        &GroupInput {
            name: GroupName::try_from("all-j18").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let mk = |name: &str| JobInput {
        name: JobName::try_from(name).unwrap(),
        description: String::new(),
        group_id: g,
        kind: JobKind::Restart,
        class: None,
        file_id: None,
        params: std::collections::BTreeMap::default(),
        stop_rules: "".parse().unwrap(),
        unconfirmed_timeout_secs: 600,
        depends_on: None,
        repeat_count: None,
        repeat_interval_secs: None,
        stages: vec![],
    };
    let old_job = jobs_admin::create(&pool, ut, &mk("old-done"))
        .await
        .unwrap();
    let fresh_job = jobs_admin::create(&pool, ut, &mk("fresh-done"))
        .await
        .unwrap();
    let active_job = jobs_admin::create(&pool, ut, &mk("still-running"))
        .await
        .unwrap();
    jobs_admin::set_status(&pool, old_job, JobStatus::Started, None)
        .await
        .unwrap();
    jobs_admin::set_status(&pool, old_job, JobStatus::Completed, None)
        .await
        .unwrap();
    jobs_admin::set_status(&pool, fresh_job, JobStatus::Started, None)
        .await
        .unwrap();
    jobs_admin::set_status(&pool, fresh_job, JobStatus::Completed, None)
        .await
        .unwrap();
    jobs_admin::set_status(&pool, active_job, JobStatus::Started, None)
        .await
        .unwrap();

    // Backdate old_job's completed_at past the 30-day retention window (J-18).
    sqlx::query("UPDATE jobs SET completed_at = now() - interval '45 days' WHERE id = $1")
        .bind(old_job.get())
        .execute(&pool)
        .await
        .unwrap();

    let r = ferroacs_server::maintenance::run_once(&server.state)
        .await
        .unwrap();
    assert_eq!(r.jobs_deleted, 1, "{r:?}");
    assert!(jobs_admin::get(&pool, old_job).await.is_err());
    assert!(jobs_admin::get(&pool, fresh_job).await.is_ok());
    assert!(jobs_admin::get(&pool, active_job).await.is_ok());
}
