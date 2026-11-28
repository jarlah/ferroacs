//! USP end-to-end over WebSocket and MQTT: subscriptions, discovery, provisioning,
//! firmware via FirmwareImage Download() verified by OperationComplete + Boot!.
use crate::common;

use std::time::Duration;

use ferroacs_model::device::FileKind;
use ferroacs_model::group::GroupFilter;
use ferroacs_model::ids::{DeviceId, FileName, GroupName, JobName, SoftwareVersion};
use ferroacs_model::job::{JobKind, JobStatus};
use ferroacs_model::param::{ParameterPath, TypedValue};
use ferroacs_sim::usp::{Agent, AgentConfig, Mtp};
use ferroacs_storage::files::{self, NewFile};
use ferroacs_storage::groups::{self, GroupInput};
use ferroacs_storage::jobs_admin::{self, JobInput};
use ferroacs_storage::{devices, profiles};
use sqlx::PgPool;

async fn settle(a: &Agent) {
    a.settle(Duration::from_millis(1200), Duration::from_secs(15))
        .await;
}

async fn scenario(pool: PgPool, server: &common::TestServer, agent: Agent, id: &str) {
    settle(&agent).await;
    let rx = agent.received();
    assert!(rx.contains(&"GetSupportedDM".to_owned()), "{rx:?}");
    assert_eq!(rx.iter().filter(|r| *r == "Add").count(), 3, "{rx:?}");
    let mut subs = agent.subscription_ids();
    subs.sort();
    assert_eq!(
        subs,
        vec!["ferroacs-boot", "ferroacs-opcomplete", "ferroacs-periodic"]
    );
    let dev = DeviceId::try_from(id).unwrap();
    let b = devices::load_bundle(&pool, &dev)
        .await
        .unwrap()
        .expect("registered by discovery");
    assert_eq!(b.protocol, ferroacs_model::device::Protocol::Usp);
    // The CWMP periodic interval was mapped onto the controller's PeriodicNotifInterval.
    assert!(rx.contains(&"Set".to_owned()), "{rx:?}");
    assert_eq!(
        b.periodic_interval,
        agent
            .value("Device.LocalAgent.Controller.1.PeriodicNotifInterval")
            .and_then(|v| v.parse().ok())
    );

    // Provisioning a profile value on the next Periodic! (with P-21 debug conversation log on).
    devices::set_debug_until(
        &pool,
        &dev,
        Some(time::OffsetDateTime::now_utc() + time::Duration::minutes(5)),
    )
    .await
    .unwrap();
    let ssid = ParameterPath::try_from("Device.WiFi.SSID.1.SSID").unwrap();
    profiles::set_param(&pool, b.profile_id, &ssid, &TypedValue::string("usp-ferro"))
        .await
        .unwrap();
    assert!(agent.periodic());
    settle(&agent).await;
    assert_eq!(
        agent.value("Device.WiFi.SSID.1.SSID").as_deref(),
        Some("usp-ferro")
    );
    let logs = ferroacs_storage::events::session_logs(&pool, &dev, 50)
        .await
        .unwrap();
    assert!(
        logs.iter().any(|l| l.direction == "in") && logs.iter().any(|l| l.direction == "out"),
        "USP debug session_log must record both directions: {logs:?}"
    );
    devices::set_debug_until(&pool, &dev, None).await.unwrap();

    // Firmware job: Download() into the inactive image, OperationComplete, reboot, Boot!.
    let fw = files::create(
        &pool,
        b.unit_type_id,
        &NewFile {
            name: FileName::try_from("fw.bin").unwrap(),
            kind: FileKind::Firmware,
            version: Some(SoftwareVersion::try_from("2.0.0").unwrap()),
            description: String::new(),
            target_name: None,
            owner: None,
        },
        b"FERROACS-SIM-FW:2.0.0\n...",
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
    let job = jobs_admin::create(
        &pool,
        b.unit_type_id,
        &JobInput {
            name: JobName::try_from("fw").unwrap(),
            description: String::new(),
            group_id: g,
            kind: JobKind::Software,
            class: None,
            file_id: Some(fw),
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
    assert!(agent.periodic());
    settle(&agent).await;
    let rx = agent.received();
    assert!(
        rx.iter()
            .any(|r| r == "Operate Device.DeviceInfo.FirmwareImage.2.Download()"),
        "{rx:?}"
    );
    assert_eq!(
        agent.value("Device.DeviceInfo.SoftwareVersion").as_deref(),
        Some("2.0.0")
    );
    let j = jobs_admin::get(&pool, job).await.unwrap();
    assert_eq!(j.counters.completed_ok, 1, "{j:?}");
    let _ = server;
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn usp_over_websocket(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let url = format!("{}/usp", server.base.replace("http://", "ws://"));
    let agent = Agent::start(AgentConfig::new("WS0001", Mtp::WebSocket { url }).unwrap())
        .await
        .unwrap();
    scenario(pool, &server, agent, "os::00D09E-WS0001").await;
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

async fn spawn_mosquitto(conf: &std::path::Path, ready_port: u16) -> std::process::Child {
    let mut broker = std::process::Command::new("mosquitto")
        .arg("-c")
        .arg(conf)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("mosquitto must be installed on PATH");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = broker.try_wait().unwrap() {
            let mut err = String::new();
            if let Some(mut stderr) = broker.stderr.take() {
                use std::io::Read as _;
                let _ = stderr.read_to_string(&mut err);
            }
            panic!("mosquitto exited early with {status}: {err}");
        }
        if tokio::net::TcpStream::connect(("127.0.0.1", ready_port))
            .await
            .is_ok()
        {
            return broker;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "mosquitto failed to listen on 127.0.0.1:{ready_port} within 5s"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn usp_over_mqtt(pool: PgPool) {
    let port = free_port();
    let conf = std::env::temp_dir().join(format!("mosq-{port}.conf"));
    std::fs::write(
        &conf,
        format!("listener {port} 127.0.0.1\nallow_anonymous true\n"),
    )
    .unwrap();
    let mut broker = spawn_mosquitto(&conf, port).await;
    let mut cfg = common::config();
    cfg.usp.mqtt = Some(ferroacs_server::config::MqttConfig {
        host: "127.0.0.1".into(),
        port,
        topic: "usp/controller/ferroacs".into(),
        username: None,
        password: None,
        tls: None,
    });
    let server = common::start(pool.clone(), cfg).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let agent = Agent::start(
        AgentConfig::new(
            "MQ0001",
            Mtp::Mqtt {
                host: "127.0.0.1".into(),
                port,
                controller_topic: "usp/controller/ferroacs".into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    scenario(pool, &server, agent, "os::00D09E-MQ0001").await;
    let _ = broker.kill();
    let _ = broker.wait();
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn usp_over_mqtt_tls(pool: PgPool) {
    let tls_port = free_port();
    let plain_port = free_port();
    let dir = std::env::temp_dir().join(format!("ferroacs-mqtt-tls-{tls_port}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let run = |args: &[&str]| {
        let out = std::process::Command::new("openssl")
            .args(args)
            .output()
            .expect("openssl from nix shell");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let ca_key = dir.join("ca.key");
    let ca_crt = dir.join("ca.crt");
    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_crt = dir.join("srv.crt");
    let cli_key = dir.join("cli.key");
    let cli_csr = dir.join("cli.csr");
    let cli_crt = dir.join("cli.crt");
    let ext = dir.join("ext.cnf");
    std::fs::write(&ext, "subjectAltName=DNS:localhost,IP:127.0.0.1\n").unwrap();
    // Self-signed CA, server cert (SAN=127.0.0.1/localhost), client cert for mTLS.
    run(&[
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_crt.to_str().unwrap(),
        "-days",
        "1",
        "-subj",
        "/CN=ferroacs-test-ca",
    ]);
    run(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_crt.to_str().unwrap(),
        "-days",
        "1",
        "-extfile",
        ext.to_str().unwrap(),
    ]);
    run(&[
        "req",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-keyout",
        cli_key.to_str().unwrap(),
        "-out",
        cli_csr.to_str().unwrap(),
        "-subj",
        "/CN=ferroacs-controller",
    ]);
    run(&[
        "x509",
        "-req",
        "-in",
        cli_csr.to_str().unwrap(),
        "-CA",
        ca_crt.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        cli_crt.to_str().unwrap(),
        "-days",
        "1",
    ]);

    let conf = dir.join("mosquitto.conf");
    std::fs::write(
        &conf,
        format!(
            "per_listener_settings true\n\
             listener {tls_port} 127.0.0.1\n\
             allow_anonymous true\n\
             cafile {}\n\
             certfile {}\n\
             keyfile {}\n\
             require_certificate true\n\
             listener {plain_port} 127.0.0.1\n\
             allow_anonymous true\n",
            ca_crt.display(),
            srv_crt.display(),
            srv_key.display()
        ),
    )
    .unwrap();
    let mut broker = spawn_mosquitto(&conf, plain_port).await;

    let mut cfg = common::config();
    cfg.usp.mqtt = Some(ferroacs_server::config::MqttConfig {
        host: "127.0.0.1".into(),
        port: tls_port,
        topic: "usp/controller/ferroacs".into(),
        username: None,
        password: None,
        tls: Some(ferroacs_server::config::MqttTlsConfig {
            ca_cert: Some(ca_crt),
            client_cert: Some(cli_crt),
            client_key: Some(cli_key),
            server_name: Some("localhost".into()),
        }),
    });
    let server = common::start(pool.clone(), cfg).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    let agent = Agent::start(
        AgentConfig::new(
            "MQTLS1",
            Mtp::Mqtt {
                host: "127.0.0.1".into(),
                port: plain_port,
                controller_topic: "usp/controller/ferroacs".into(),
            },
        )
        .unwrap(),
    )
    .await
    .unwrap();
    scenario(pool, &server, agent, "os::00D09E-MQTLS1").await;
    let _ = broker.kill();
    let _ = broker.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
