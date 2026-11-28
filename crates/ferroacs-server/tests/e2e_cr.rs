//! Connection requests end-to-end: HTTP with digest, TR-111 STUN binding + UDP request, KICK jobs.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{DeviceId, GroupName, JobName, UnitTypeName};
use ferroacs_model::job::{JobKind, JobStatus};
use ferroacs_sim::cr::CrListener;
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::jobs_admin::{self, JobInput};
use ferroacs_storage::{devices, unit_types};
use sqlx::PgPool;

async fn hit(l: &mut CrListener) -> &'static str {
    tokio::time::timeout(std::time::Duration::from_secs(5), l.hits.recv())
        .await
        .expect("connection request arrived")
        .unwrap()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn http_then_udp_via_stun(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut listener = CrListener::start().await.unwrap();
    let mut cpe = common::cpe(&server, "CR001");
    cpe.attach(&listener);
    // Bootstrap: the ACS sets the generated connection-request credentials (SD-29).
    cpe.session(&[]).await.unwrap();
    assert_eq!(
        cpe.value("Device.ManagementServer.ConnectionRequestUsername"),
        Some("CR001")
    );
    assert_eq!(
        cpe.value("Device.ManagementServer.ConnectionRequestPassword")
            .map(str::len),
        Some(20)
    );
    let id = DeviceId::try_from("00D09E-SimGW-CR001").unwrap();

    // HTTP connection request with the CPE's digest challenge.
    let r = ferroacs_server::cr::kick(&server.state, &id).await.unwrap();
    assert!(r.ok, "{r:?}");
    assert_eq!(hit(&mut listener).await, "http");

    // Behind NAT: the HTTP URL is unreachable; the CPE learns its binding via STUN.
    cpe.set_value(
        "Device.ManagementServer.ConnectionRequestURL",
        "http://127.0.0.1:9/unreachable",
    );
    cpe.session(&[]).await.unwrap();
    let stun = server
        .state
        .stun_socket
        .get()
        .unwrap()
        .local_addr()
        .unwrap();
    let mapped = listener.stun_bind(stun, "CR001").await.unwrap();
    assert_eq!(mapped, listener.udp_addr);
    let info = devices::cr_info(&pool, &id).await.unwrap().unwrap();
    assert_eq!(
        info.udp_connection_request_address.as_deref(),
        Some(mapped.to_string().as_str())
    );
    let r = ferroacs_server::cr::kick(&server.state, &id).await.unwrap();
    assert!(r.ok && r.method == "udp", "{r:?}");
    assert_eq!(hit(&mut listener).await, "udp");

    // The kicked CPE informs with 6 CONNECTION REQUEST.
    let s = cpe
        .session(&[ferroacs_cwmp::message::EventCode::ConnectionRequest])
        .await
        .unwrap();
    assert!(s.http_requests >= 2);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn kick_job_reaches_every_device_in_group(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut listeners = Vec::new();
    for i in 0..3 {
        let l = CrListener::start().await.unwrap();
        let mut cpe = common::cpe(&server, &format!("KJ{i}"));
        cpe.attach(&l);
        cpe.session(&[]).await.unwrap();
        listeners.push(l);
    }
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let g = groups::create(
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
    let job = jobs_admin::create(
        &pool,
        ut,
        &JobInput {
            name: JobName::try_from("kick-all").unwrap(),
            description: String::new(),
            group_id: g,
            kind: JobKind::Kick,
            class: None,
            file_id: None,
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
    let r = ferroacs_jobs::tick(&pool, time::OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(r.kicks_enqueued, 3);
    // Idempotent: a second tick enqueues nobody new.
    assert_eq!(
        ferroacs_jobs::tick(&pool, time::OffsetDateTime::now_utc())
            .await
            .unwrap()
            .kicks_enqueued,
        0
    );
    assert_eq!(
        ferroacs_server::cr::drain_queue(&server.state)
            .await
            .unwrap(),
        3
    );
    for l in &mut listeners {
        assert_eq!(hit(l).await, "http");
    }
    assert_eq!(
        jobs_admin::get(&pool, job)
            .await
            .unwrap()
            .counters
            .completed_ok,
        3
    );
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn http_cr_rewrites_private_host_to_public_ip(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut listener = CrListener::start().await.unwrap();
    let mut cpe = common::cpe(&server, "NAT01");
    cpe.attach(&listener);
    // Report a different private/loopback IP (127.0.0.2) that refuses connections, while the
    // real listener is on the device's observed public IP (127.0.0.1) at the same port (C-03).
    let port = listener.http_addr.port();
    cpe.set_value(
        "Device.ManagementServer.ConnectionRequestURL",
        &format!("http://127.0.0.2:{port}/cr"),
    );
    cpe.session(&[]).await.unwrap();
    let id = DeviceId::try_from("00D09E-SimGW-NAT01").unwrap();

    let r = ferroacs_server::cr::kick(&server.state, &id).await.unwrap();
    assert!(r.ok && r.method == "http", "{r:?}");
    assert!(
        r.detail.contains(&format!("127.0.0.1:{port}")),
        "expected rewritten public IP in detail: {r:?}"
    );
    assert_eq!(hit(&mut listener).await, "http");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn repeatable_kick_job_runs_again_after_interval(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut l = CrListener::start().await.unwrap();
    let mut cpe = common::cpe(&server, "RKJ1");
    cpe.attach(&l);
    cpe.session(&[]).await.unwrap();
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let g = groups::create(
        &pool,
        ut,
        &GroupInput {
            name: GroupName::try_from("all-rk").unwrap(),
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
            name: JobName::try_from("repeat-kick").unwrap(),
            description: String::new(),
            group_id: g,
            kind: JobKind::Kick,
            class: None,
            file_id: None,
            params: std::collections::BTreeMap::default(),
            stop_rules: "".parse().unwrap(),
            unconfirmed_timeout_secs: 600,
            depends_on: None,
            repeat_count: Some(2),
            repeat_interval_secs: Some(60),
            stages: vec![],
        },
    )
    .await
    .unwrap();
    jobs_admin::set_status(&pool, job, JobStatus::Started, None)
        .await
        .unwrap();

    let t0 = time::OffsetDateTime::now_utc();
    assert_eq!(
        ferroacs_jobs::tick(&pool, t0).await.unwrap().kicks_enqueued,
        1
    );
    assert_eq!(
        ferroacs_server::cr::drain_queue(&server.state)
            .await
            .unwrap(),
        1
    );
    assert_eq!(hit(&mut l).await, "http");

    // Before the 60 s repeat interval: nothing enqueued.
    assert_eq!(
        ferroacs_jobs::tick(&pool, t0 + time::Duration::seconds(30))
            .await
            .unwrap()
            .kicks_enqueued,
        0
    );
    // After the 60 s interval: second run enqueued and delivered (C-07).
    assert_eq!(
        ferroacs_jobs::tick(&pool, t0 + time::Duration::seconds(61))
            .await
            .unwrap()
            .kicks_enqueued,
        1
    );
    assert_eq!(
        ferroacs_server::cr::drain_queue(&server.state)
            .await
            .unwrap(),
        1
    );
    assert_eq!(hit(&mut l).await, "http");
    assert_eq!(
        jobs_admin::get(&pool, job)
            .await
            .unwrap()
            .counters
            .completed_ok,
        2
    );

    // Repeat count (2) exhausted: no third run.
    assert_eq!(
        ferroacs_jobs::tick(&pool, t0 + time::Duration::seconds(180))
            .await
            .unwrap()
            .kicks_enqueued,
        0
    );
}
