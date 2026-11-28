//! End-to-end tests for TR-069 (CWMP) and TR-369 (USP) on-demand commands,
//! CWMP Upload sink, DUStateChangeComplete, USP ValueChange live merge,
//! Subscribe/Unsubscribe, and USP E2E SessionContext + SAR reassembly.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::collections::BTreeMap;
use std::time::Duration;

use clap::Parser as _;
use ferroacs_model::api::{
    DeviceCommandKind, DeviceCommandStatus, DuOpInput, NewDeviceCommand, SetAttrInput,
};
use ferroacs_model::ids::DeviceId;
use ferroacs_sim::usp::{Agent, AgentConfig, Mtp};
use ferroacs_storage::{commands, devices};
use serde_json::Value;
use sqlx::PgPool;

async fn settle(a: &Agent) {
    a.settle(Duration::from_millis(800), Duration::from_secs(15))
        .await;
}

async fn api_client(server: &common::TestServer) -> (reqwest::Client, String, String) {
    let hash = ferroacs_server::api::hash_password("test-admin-pw").unwrap();
    ferroacs_storage::users::create(
        &server.pool,
        &ferroacs_model::ids::Username::try_from("admin").unwrap(),
        "",
        &hash,
        ferroacs_storage::users::Role::Admin,
    )
    .await
    .unwrap();
    (
        reqwest::Client::new(),
        "admin".to_owned(),
        "test-admin-pw".to_owned(),
    )
}

async fn enqueue_api(
    http: &reqwest::Client,
    base: &str,
    user: &str,
    pass: &str,
    device_id: &str,
    req: &NewDeviceCommand,
) -> i64 {
    let resp = http
        .post(format!("{base}/api/v1/devices/{device_id}/commands"))
        .basic_auth(user, Some(pass))
        .json(req)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "enqueue failed: {} {}",
        resp.status(),
        resp.text().await.unwrap_or_default()
    );
    let body: Value = resp.json().await.unwrap();
    body["id"].as_i64().unwrap()
}

async fn wait_cmd_done(pool: &PgPool, id: i64) -> ferroacs_model::api::DeviceCommand {
    for _ in 0..80 {
        let cmd = commands::get(pool, id).await.unwrap().unwrap();
        if matches!(
            cmd.status,
            DeviceCommandStatus::Completed | DeviceCommandStatus::Failed
        ) {
            return cmd;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    commands::get(pool, id).await.unwrap().unwrap()
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cwmp_all_commands_e2e(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let (http, user, pass) = api_client(&server).await;

    let mut cpe = common::cpe(&server, "CMD0001");
    cpe.session(&[]).await.unwrap();
    let dev = DeviceId::try_from("00D09E-SimGW-CMD0001").unwrap();
    assert!(devices::load_bundle(&pool, &dev).await.unwrap().is_some());

    // 1. AddObject with initial params (AddObject + follow-up SPV) via CLI!
    let cli = ferroacs_cli::Cli::try_parse_from([
        "ferroacs",
        "--url",
        &server.base,
        "--user",
        &user,
        "--password",
        &pass,
        "--json",
        "device",
        "add-object",
        dev.as_str(),
        "Device.NAT.PortMapping.",
        "--param",
        "ExternalPort=8080",
        "--param",
        "Description=web",
    ])
    .unwrap();
    let out = ferroacs_cli::run(cli).await.unwrap();
    let add_id = serde_json::from_str::<Value>(&out).unwrap()["id"]
        .as_i64()
        .unwrap();

    // 2. GetInstances (CWMP GetParameterNames fallback)
    let inst_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::GetInstances {
                paths: vec!["Device.NAT.PortMapping.".into()],
                first_level_only: true,
            },
            kick: false,
        },
    )
    .await;

    // 3. SetParameterAttributes + GetParameterAttributes
    let set_attr_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::SetAttributes {
                attrs: vec![SetAttrInput {
                    name: "Device.WiFi.SSID.1.SSID".into(),
                    notification_change: true,
                    notification: 2,
                    access_list_change: true,
                    access_list: vec!["Subscriber".into()],
                }],
            },
            kick: false,
        },
    )
    .await;
    let get_attr_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::GetAttributes {
                names: vec!["Device.WiFi.SSID.1.SSID".into()],
            },
            kick: false,
        },
    )
    .await;

    // 4. Upload (HTTP PUT to /uploads/{id}/{token} + TransferComplete in next session)
    let upload_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Upload {
                file_type: "1 Vendor Configuration File".into(),
                delay_seconds: 0,
            },
            kick: false,
        },
    )
    .await;

    // 5. ScheduleInform
    let sched_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::ScheduleInform { delay_seconds: 45 },
            kick: false,
        },
    )
    .await;

    // 6. ChangeDUState (completed by DUStateChangeComplete in next session)
    let du_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::ChangeDuState {
                operations: vec![DuOpInput::Install {
                    url: "https://pkg.example/demo.ipk".into(),
                    uuid: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee".into(),
                    username: String::new(),
                    password: String::new(),
                    execution_env_ref: "Device.SoftwareModules.ExecEnv.1.".into(),
                }],
            },
            kick: false,
        },
    )
    .await;

    // 7. Unsupported USP-only command should fail cleanly without blocking the rest.
    let bad_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Operate {
                command: "Device.SelfTestDiagnostics()".into(),
                args: BTreeMap::new(),
            },
            kick: false,
        },
    )
    .await;

    // Session 2 executes all queued CWMP commands in sequence.
    let stats = cpe.session(&[]).await.unwrap();
    for expected in [
        "AddObject",
        "SetParameterValues",
        "GetParameterNames",
        "SetParameterAttributes",
        "GetParameterAttributes",
        "Upload",
        "ScheduleInform",
        "ChangeDUState",
    ] {
        assert!(
            stats.rpcs.contains(&expected),
            "missing RPC {expected} in {:?}",
            stats.rpcs
        );
    }

    // Verify AddObject + SPV created the instance and parameters on the CPE.
    let add_cmd = commands::get(&pool, add_id).await.unwrap().unwrap();
    assert_eq!(
        add_cmd.status,
        DeviceCommandStatus::Completed,
        "{add_cmd:?}"
    );
    assert_eq!(
        add_cmd.result.as_ref().unwrap()["path"],
        "Device.NAT.PortMapping.1."
    );
    assert_eq!(
        cpe.value("Device.NAT.PortMapping.1.ExternalPort"),
        Some("8080")
    );
    assert_eq!(
        cpe.value("Device.NAT.PortMapping.1.Description"),
        Some("web")
    );

    // Verify GetInstances fallback discovered the object.
    let inst_cmd = commands::get(&pool, inst_id).await.unwrap().unwrap();
    assert_eq!(
        inst_cmd.status,
        DeviceCommandStatus::Completed,
        "{inst_cmd:?}"
    );
    let insts = inst_cmd.result.as_ref().unwrap()["instances"]
        .as_array()
        .unwrap();
    assert!(
        insts
            .iter()
            .any(|v| v["path"] == "Device.NAT.PortMapping.1."),
        "{insts:?}"
    );

    // Verify SetParameterAttributes + GetParameterAttributes.
    assert_eq!(
        commands::get(&pool, set_attr_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DeviceCommandStatus::Completed
    );
    let ga_cmd = commands::get(&pool, get_attr_id).await.unwrap().unwrap();
    assert_eq!(ga_cmd.status, DeviceCommandStatus::Completed, "{ga_cmd:?}");
    assert_eq!(
        ga_cmd.result.as_ref().unwrap()["attributes"][0]["notification"],
        2
    );

    // Verify ScheduleInform.
    assert_eq!(
        commands::get(&pool, sched_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DeviceCommandStatus::Completed
    );
    assert_eq!(cpe.last_schedule_inform.as_ref().map(|x| x.0), Some(45));

    // Verify unsupported USP command failed cleanly.
    let bad_cmd = commands::get(&pool, bad_id).await.unwrap().unwrap();
    assert_eq!(bad_cmd.status, DeviceCommandStatus::Failed);

    // Upload and ChangeDUState are async: still `sent` until TransferComplete / DUStateChangeComplete.
    assert_eq!(
        commands::get(&pool, upload_id)
            .await
            .unwrap()
            .unwrap()
            .status,
        DeviceCommandStatus::Sent
    );
    assert_eq!(
        commands::get(&pool, du_id).await.unwrap().unwrap().status,
        DeviceCommandStatus::Sent
    );

    // Queue DeleteObject too, then run Session 3 so CPE delivers TransferComplete + DUStateChangeComplete and runs DeleteObject.
    let del_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::DeleteObject {
                object: "Device.NAT.PortMapping.1.".into(),
            },
            kick: false,
        },
    )
    .await;
    cpe.session(&[]).await.unwrap();

    // Verify Upload received the HTTP body AND completed via TransferComplete.
    let up_cmd = commands::get(&pool, upload_id).await.unwrap().unwrap();
    assert_eq!(up_cmd.status, DeviceCommandStatus::Completed, "{up_cmd:?}");
    let up_res = up_cmd.result.as_ref().unwrap();
    assert!(
        up_res["upload"]["content"]
            .as_str()
            .unwrap_or("")
            .contains("FERROACS-SIM-UPLOAD"),
        "{up_res}"
    );
    assert_eq!(up_res["transfer_complete"]["fault_code"], 0);

    // Verify ChangeDUState completed via DUStateChangeComplete.
    let du_cmd = commands::get(&pool, du_id).await.unwrap().unwrap();
    assert_eq!(du_cmd.status, DeviceCommandStatus::Completed, "{du_cmd:?}");
    assert_eq!(
        du_cmd.result.as_ref().unwrap()["results"][0]["current_state"],
        "Installed"
    );

    // Verify DeleteObject removed the instance from the CPE.
    let del_cmd = commands::get(&pool, del_id).await.unwrap().unwrap();
    assert_eq!(
        del_cmd.status,
        DeviceCommandStatus::Completed,
        "{del_cmd:?}"
    );
    assert_eq!(cpe.value("Device.NAT.PortMapping.1.ExternalPort"), None);

    // Verify CLI `device commands` and `device command` read endpoints.
    let list_cli = ferroacs_cli::Cli::try_parse_from([
        "ferroacs",
        "--url",
        &server.base,
        "--user",
        &user,
        "--password",
        &pass,
        "--json",
        "device",
        "commands",
        dev.as_str(),
    ])
    .unwrap();
    let list_out = ferroacs_cli::run(list_cli).await.unwrap();
    let rows: Vec<Value> = serde_json::from_str(&list_out).unwrap();
    assert!(rows.len() >= 8, "expected >=8 commands, got {}", rows.len());
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn usp_all_commands_and_value_change_e2e(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let (http, user, pass) = api_client(&server).await;

    let ws_url = format!("{}/usp", server.base.replace("http://", "ws://"));
    let cfg = AgentConfig::new("USPCMD1", Mtp::WebSocket { url: ws_url }).unwrap();
    let dev = DeviceId::try_from(cfg.endpoint.as_str()).unwrap();
    let agent = Agent::start(cfg).await.unwrap();
    settle(&agent).await;

    // 1. GetSupportedProtocol
    let proto_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::GetSupportedProtocol,
            kick: true,
        },
    )
    .await;
    let proto_cmd = wait_cmd_done(&pool, proto_id).await;
    assert_eq!(
        proto_cmd.status,
        DeviceCommandStatus::Completed,
        "{proto_cmd:?}"
    );
    assert!(
        proto_cmd.result.as_ref().unwrap()["versions"]
            .as_str()
            .unwrap()
            .contains("1.5")
    );

    // 2. AddObject + GetInstances + DeleteObject
    let add_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::AddObject {
                object: "Device.NAT.PortMapping.".into(),
                params: BTreeMap::from([
                    ("Enable".into(), "true".into()),
                    ("Alias".into(), "http-fwd".into()),
                ]),
            },
            kick: true,
        },
    )
    .await;
    let add_cmd = wait_cmd_done(&pool, add_id).await;
    assert_eq!(
        add_cmd.status,
        DeviceCommandStatus::Completed,
        "{add_cmd:?}"
    );
    assert_eq!(
        add_cmd.result.as_ref().unwrap()["created"][0],
        "Device.NAT.PortMapping.1."
    );

    let inst_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::GetInstances {
                paths: vec!["Device.NAT.PortMapping.".into()],
                first_level_only: true,
            },
            kick: true,
        },
    )
    .await;
    let inst_cmd = wait_cmd_done(&pool, inst_id).await;
    assert_eq!(
        inst_cmd.status,
        DeviceCommandStatus::Completed,
        "{inst_cmd:?}"
    );
    assert_eq!(
        inst_cmd.result.as_ref().unwrap()["instances"][0]["path"],
        "Device.NAT.PortMapping.1."
    );
    assert_eq!(
        inst_cmd.result.as_ref().unwrap()["instances"][0]["unique_keys"]["Alias"],
        "http-fwd"
    );

    let del_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::DeleteObject {
                object: "Device.NAT.PortMapping.1.".into(),
            },
            kick: true,
        },
    )
    .await;
    let del_cmd = wait_cmd_done(&pool, del_id).await;
    assert_eq!(
        del_cmd.status,
        DeviceCommandStatus::Completed,
        "{del_cmd:?}"
    );
    assert_eq!(agent.value("Device.NAT.PortMapping.1.Alias"), None);

    // 3. Synchronous Operate: Device.SelfTestDiagnostics()
    let sync_op_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Operate {
                command: "Device.SelfTestDiagnostics()".into(),
                args: BTreeMap::new(),
            },
            kick: true,
        },
    )
    .await;
    let sync_op = wait_cmd_done(&pool, sync_op_id).await;
    assert_eq!(
        sync_op.status,
        DeviceCommandStatus::Completed,
        "{sync_op:?}"
    );
    assert_eq!(
        sync_op.result.as_ref().unwrap()["output_args"]["Results"],
        "PASS"
    );

    // 4. Asynchronous Operate: Device.IP.Diagnostics.IPPing() -> OperationComplete
    let async_op_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Operate {
                command: "Device.IP.Diagnostics.IPPing()".into(),
                args: BTreeMap::from([("Host".into(), "1.1.1.1".into())]),
            },
            kick: true,
        },
    )
    .await;
    let async_op = wait_cmd_done(&pool, async_op_id).await;
    assert_eq!(
        async_op.status,
        DeviceCommandStatus::Completed,
        "{async_op:?}"
    );
    assert_eq!(
        async_op.result.as_ref().unwrap()["output_args"]["SuccessCount"],
        "4"
    );
    assert_eq!(
        async_op.result.as_ref().unwrap()["output_args"]["Host"],
        "1.1.1.1"
    );

    // 5. Subscribe to ValueChange, emit ValueChange, verify live merge into devices.params, then Unsubscribe!
    let sub_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Subscribe {
                id: "watch-ssid".into(),
                notif_type: "ValueChange".into(),
                reference_list: "Device.WiFi.SSID.1.SSID".into(),
                persistent: true,
            },
            kick: true,
        },
    )
    .await;
    let sub_cmd = wait_cmd_done(&pool, sub_id).await;
    assert_eq!(
        sub_cmd.status,
        DeviceCommandStatus::Completed,
        "{sub_cmd:?}"
    );

    assert!(agent.value_change("Device.WiFi.SSID.1.SSID", "live-ssid-change"));
    // Wait briefly for ValueChange notification to be merged into Postgres.
    let ssid_path =
        ferroacs_model::param::ParameterPath::try_from("Device.WiFi.SSID.1.SSID").unwrap();
    let mut merged = None;
    for _ in 0..40 {
        let tree = devices::load_params(&pool, &dev).await.unwrap();
        if tree.value(&ssid_path) == Some("live-ssid-change") {
            merged = Some("live-ssid-change");
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(merged, Some("live-ssid-change"));

    let unsub_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Unsubscribe {
                id: "watch-ssid".into(),
            },
            kick: true,
        },
    )
    .await;
    let unsub_cmd = wait_cmd_done(&pool, unsub_id).await;
    assert_eq!(
        unsub_cmd.status,
        DeviceCommandStatus::Completed,
        "{unsub_cmd:?}"
    );
    assert!(!agent.value_change("Device.WiFi.SSID.1.SSID", "after-unsub"));

    // 6. CWMP-only command fails cleanly on USP.
    let cwmp_only_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Upload {
                file_type: "1 Vendor Configuration File".into(),
                delay_seconds: 0,
            },
            kick: true,
        },
    )
    .await;
    let cwmp_only = wait_cmd_done(&pool, cwmp_only_id).await;
    assert_eq!(cwmp_only.status, DeviceCommandStatus::Failed);
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn usp_session_context_and_sar_reassembly_e2e(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let (http, user, pass) = api_client(&server).await;

    let ws_url = format!("{}/usp", server.base.replace("http://", "ws://"));
    let cfg = AgentConfig::new("USPSAR1", Mtp::WebSocket { url: ws_url }).unwrap();
    let dev = DeviceId::try_from(cfg.endpoint.as_str()).unwrap();
    let agent = Agent::start(cfg).await.unwrap();
    settle(&agent).await;

    // Switch agent to E2E SessionContext mode with 24-byte SAR chunks so responses
    // are segmented across Begin -> Inprocess -> Complete records.
    agent.set_session_context(Some(9001), 24);
    assert!(agent.periodic());
    settle(&agent).await;

    // Queue GetSupportedProtocol and Operate over the active E2E SessionContext.
    let proto_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::GetSupportedProtocol,
            kick: true,
        },
    )
    .await;
    let proto_cmd = wait_cmd_done(&pool, proto_id).await;
    assert_eq!(
        proto_cmd.status,
        DeviceCommandStatus::Completed,
        "{proto_cmd:?}"
    );
    assert!(
        proto_cmd.result.as_ref().unwrap()["versions"]
            .as_str()
            .unwrap()
            .contains("1.5")
    );

    let op_id = enqueue_api(
        &http,
        &server.base,
        &user,
        &pass,
        dev.as_str(),
        &NewDeviceCommand {
            command: DeviceCommandKind::Operate {
                command: "Device.SelfTestDiagnostics()".into(),
                args: BTreeMap::new(),
            },
            kick: true,
        },
    )
    .await;
    let op_cmd = wait_cmd_done(&pool, op_id).await;
    assert_eq!(op_cmd.status, DeviceCommandStatus::Completed, "{op_cmd:?}");
    assert_eq!(
        op_cmd.result.as_ref().unwrap()["output_args"]["Results"],
        "PASS"
    );

    // Confirm the controller replied inside E2E SessionContext records.
    assert!(
        agent.session_records_received() >= 2,
        "expected >=2 SessionContext replies from controller, got {}",
        agent.session_records_received()
    );
}
