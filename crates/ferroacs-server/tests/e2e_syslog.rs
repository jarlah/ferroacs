//! Syslog ingestion, syslog events, triggers (webhook action) and heartbeats end-to-end.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use axum::routing::post;
use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{GroupName, Name, UnitTypeName};
use ferroacs_model::trigger::{NotifyType, StorePolicy, Thresholds, TriggerAction, TriggerKind};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::syslog::{
    self, HeartbeatInput, SearchFilter, SyslogEventInput, TriggerInput,
};
use ferroacs_storage::unit_types;
use sqlx::PgPool;
use time::OffsetDateTime;

async fn send(server: &common::TestServer, lines: &[&str]) {
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = *server.state.syslog_addr.get().unwrap();
    for l in lines {
        sock.send_to(l.as_bytes(), to).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(700)).await;
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn events_triggers_and_heartbeats(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let mut cpe = common::cpe(&server, "SL1");
    cpe.session(&[]).await.unwrap();
    let ut = unit_types::by_name(&pool, &UnitTypeName::try_from("SimGW").unwrap())
        .await
        .unwrap()
        .unwrap()
        .id;
    let ev = |no, name: &str, expr: &str, policy| SyslogEventInput {
        event_no: no,
        name: Name::try_from(name).unwrap(),
        description: String::new(),
        group_id: None,
        expression: expr.parse().unwrap(),
        store_policy: policy,
        delete_limit: None,
    };
    let link = syslog::create_event(
        &pool,
        ut,
        &ev(100, "link down", "link down", StorePolicy::Store),
    )
    .await
    .unwrap();
    syslog::create_event(&pool, ut, &ev(101, "noise", "^noise", StorePolicy::Discard))
        .await
        .unwrap();
    syslog::create_event(&pool, ut, &ev(102, "dup", "dup*", StorePolicy::Duplicate))
        .await
        .unwrap();

    // Webhook receiver.
    let hits: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
    let h2 = Arc::clone(&hits);
    let app = axum::Router::new().route(
        "/hook",
        post(move |axum::Json(v): axum::Json<serde_json::Value>| {
            let h = Arc::clone(&h2);
            async move {
                h.lock().unwrap().push(v);
                "ok"
            }
        }),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook = format!("http://{}/hook", l.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(l, app).await.unwrap() });

    syslog::create_trigger(
        &pool,
        ut,
        &TriggerInput {
            name: Name::try_from("links").unwrap(),
            description: String::new(),
            kind: TriggerKind::Basic,
            notify: NotifyType::Alarm,
            active: true,
            group_id: None,
            parent_id: None,
            syslog_event_id: Some(link),
            eval_period_minutes: 15,
            notify_interval_hours: Some(1),
            thresholds: Thresholds {
                no_events: Some(2),
                no_events_per_device: Some(1),
                no_devices: Some(1),
            },
            actions: vec![TriggerAction::Webhook { url: hook }],
        },
    )
    .await
    .unwrap();

    send(
        &server,
        &[
            "<11>Nov 28 10:00:00 SL1 kernel: eth0 link down",
            "<11>Nov 28 10:00:01 SL1 kernel: eth1 link down",
            "<14>Nov 28 10:00:02 SL1 app: noise noise",
            "<14>Nov 28 10:00:03 SL1 app: dup message",
            "<14>Nov 28 10:00:04 SL1 app: dup message",
            "<14>Nov 28 10:00:05 unknown-host app: from nobody",
        ],
    )
    .await;
    let rows = syslog::search(
        &pool,
        &SearchFilter {
            limit: 100,
            ..SearchFilter::default()
        },
    )
    .await
    .unwrap();
    let msgs: Vec<_> = rows
        .iter()
        .map(|r| (r.message.as_str(), r.event_no))
        .collect();
    assert_eq!(
        rows.iter().filter(|r| r.event_no == Some(100)).count(),
        2,
        "{msgs:?}"
    );
    assert!(
        !rows.iter().any(|r| r.message.starts_with("noise")),
        "discarded"
    );
    assert_eq!(
        rows.iter().filter(|r| r.event_no == Some(102)).count(),
        1,
        "duplicate suppressed"
    );
    // Attributed by hostname = serial; the unknown host is still stored, unattributed
    // (both come from 127.0.0.1, which is also the device IP, so it is attributed by IP).
    assert!(
        rows.iter()
            .filter(|r| r.event_no == Some(100))
            .all(|r| r.device_id.as_deref() == Some("00D09E-SimGW-SL1"))
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.message == "eth0 link down")
            .unwrap()
            .severity,
        3
    );

    let r = ferroacs_server::triggers::evaluate(&server.state, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(r.released.len(), 1, "{r:?}");
    assert_eq!(r.notified.len(), 1);
    assert_eq!(hits.lock().unwrap()[0]["events"], 2);
    // Events were consumed: no second release.
    let r = ferroacs_server::triggers::evaluate(&server.state, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(r.released, [] as [i64; 0]);

    // Heartbeat: the device never sent "alive".
    let all = groups::create(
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
    syslog::create_heartbeat(
        &pool,
        ut,
        &HeartbeatInput {
            name: Name::try_from("hb").unwrap(),
            group_id: all,
            expression: "alive".parse().unwrap(),
            timeout_hours: 1,
        },
    )
    .await
    .unwrap();
    let now = OffsetDateTime::now_utc();
    assert_eq!(
        ferroacs_server::triggers::heartbeats(&server.state, now)
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        ferroacs_server::triggers::heartbeats(&server.state, now)
            .await
            .unwrap(),
        0,
        "emitted once per window"
    );
    send(&server, &["<14>Nov 28 10:00:09 SL1 app: I am alive"]).await;
    let rows = syslog::search(
        &pool,
        &SearchFilter {
            contains: Some("Heartbeat missing".into()),
            limit: 10,
            ..SearchFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 1);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn spooled_messages_are_replayed(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let msg = |text: &str| syslog::Message {
        time: OffsetDateTime::now_utc(),
        device_id: None,
        unit_type_id: None,
        ip: "192.0.2.9".into(),
        facility: 1,
        severity: 5,
        hostname: String::new(),
        tag: String::new(),
        message: text.into(),
        event_no: None,
    };
    // As if the database had been down when these arrived.
    ferroacs_server::syslog::spool(&server.state.config.spool_dir, &[msg("one"), msg("two")])
        .await
        .unwrap();
    // The next successful batch replays the spool.
    ferroacs_server::syslog::process_batch(&server.state, vec![])
        .await
        .unwrap();
    let rows = syslog::search(
        &pool,
        &SearchFilter {
            limit: 10,
            ..SearchFilter::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(!server.state.config.spool_dir.join("syslog.jsonl").exists());
}

/// Minimal in-process SMTP sink for testing T-03 trigger e-mails.
async fn start_mock_smtp() -> (u16, Arc<Mutex<Vec<String>>>) {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let captured: Arc<Mutex<Vec<String>>> = Arc::default();
    let out = Arc::clone(&captured);
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let out = Arc::clone(&out);
            tokio::spawn(async move {
                let (r, mut w) = stream.into_split();
                let mut r = BufReader::new(r);
                let _ = w.write_all(b"220 ferroacs-test.local ESMTP\r\n").await;
                let mut line = String::new();
                let mut in_data = false;
                let mut msg = String::new();
                while r.read_line(&mut line).await.unwrap_or(0) > 0 {
                    if in_data {
                        if line == ".\r\n" || line == ".\n" {
                            in_data = false;
                            out.lock().unwrap().push(std::mem::take(&mut msg));
                            let _ = w.write_all(b"250 OK\r\n").await;
                        } else {
                            msg.push_str(&line);
                        }
                    } else {
                        let up = line.to_ascii_uppercase();
                        if up.starts_with("EHLO") || up.starts_with("HELO") {
                            let _ = w.write_all(b"250-ferroacs-test.local\r\n250 OK\r\n").await;
                        } else if up.starts_with("MAIL FROM") || up.starts_with("RCPT TO") {
                            let _ = w.write_all(b"250 OK\r\n").await;
                        } else if up.starts_with("DATA") {
                            in_data = true;
                            let _ = w
                                .write_all(b"354 End data with <CR><LF>.<CR><LF>\r\n")
                                .await;
                        } else if up.starts_with("QUIT") {
                            let _ = w.write_all(b"221 Bye\r\n").await;
                            break;
                        } else {
                            let _ = w.write_all(b"250 OK\r\n").await;
                        }
                    }
                    line.clear();
                }
            });
        }
    });
    (port, captured)
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn trigger_email_and_start_job_actions(pool: PgPool) {
    use ferroacs_model::ids::JobName;
    use ferroacs_model::job::{JobKind, JobStatus};
    use ferroacs_storage::jobs_admin::{self, JobInput};

    let (smtp_port, mails) = start_mock_smtp().await;
    let mut cfg = common::config();
    cfg.smtp = Some(ferroacs_server::config::SmtpConfig {
        host: "127.0.0.1".into(),
        port: smtp_port,
        from: "acs@ferroacs.test".into(),
        username: None,
        password: None,
        security: "none".into(),
    });
    let server = common::start(pool.clone(), cfg).await;
    let mut cpe = common::cpe(&server, "SMTP1");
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
            name: GroupName::try_from("all-smtp").unwrap(),
            description: String::new(),
            parent_id: None,
            profile_id: None,
            filter: GroupFilter::all(),
        },
    )
    .await
    .unwrap();
    let ready_job = jobs_admin::create(
        &pool,
        ut,
        &JobInput {
            name: JobName::try_from("auto-reboot").unwrap(),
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
        },
    )
    .await
    .unwrap();
    assert_eq!(
        jobs_admin::get(&pool, ready_job).await.unwrap().status,
        JobStatus::Ready
    );

    let ev = syslog::create_event(
        &pool,
        ut,
        &SyslogEventInput {
            event_no: 200,
            name: Name::try_from("overheat").unwrap(),
            description: String::new(),
            group_id: None,
            expression: "overheat".parse().unwrap(),
            store_policy: StorePolicy::Store,
            delete_limit: None,
        },
    )
    .await
    .unwrap();
    let trig = syslog::create_trigger(
        &pool,
        ut,
        &TriggerInput {
            name: Name::try_from("thermal-alert").unwrap(),
            description: String::new(),
            kind: TriggerKind::Basic,
            notify: NotifyType::Alarm,
            active: true,
            group_id: None,
            parent_id: None,
            syslog_event_id: Some(ev),
            eval_period_minutes: 15,
            notify_interval_hours: Some(1),
            thresholds: Thresholds {
                no_events: Some(1),
                no_events_per_device: None,
                no_devices: None,
            },
            actions: vec![
                TriggerAction::Email {
                    to: vec!["ops@ferroacs.test".into()],
                },
                TriggerAction::StartJob { job_id: ready_job },
            ],
        },
    )
    .await
    .unwrap();

    send(&server, &["<11>Nov 28 12:00:00 SMTP1 sensor: cpu overheat"]).await;
    let r = ferroacs_server::triggers::evaluate(&server.state, OffsetDateTime::now_utc())
        .await
        .unwrap();
    assert_eq!(r.notified.len(), 1, "{r:?}");

    // T-03: email received by mock SMTP sink.
    {
        let received = mails.lock().unwrap();
        assert_eq!(received.len(), 1, "{received:?}");
        assert!(
            received[0].contains("thermal-alert") && received[0].contains("ops@ferroacs.test"),
            "{}",
            received[0]
        );
    }
    // T-04: StartJob action transitioned the job from Ready -> Started.
    assert_eq!(
        jobs_admin::get(&pool, ready_job).await.unwrap().status,
        JobStatus::Started
    );
    let releases = syslog::releases(&pool, trig, 10).await.unwrap();
    assert!(releases[0].action_results.to_string().contains("\"sent\""));
}
