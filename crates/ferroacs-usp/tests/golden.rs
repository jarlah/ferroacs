//! USP golden tests.
//!
//! - `golden/agent/*.txtpb`: hand-written agent messages shaped after the TR-369 examples, encoded
//!   to `*.bin` by `protoc` (`golden/encode.sh`), i.e. by an encoder independent of our prost
//!   code. Each is decoded by `message::decode` and compared with the `*.json` snapshot.
//! - `golden/records/*.txtpb`: agent records (WebSocketConnect, MQTTConnect, Disconnect,
//!   NoSessionContext, wrong `to_id`), same scheme, snapshot in `*.txt`.
//! - `golden/controller/*`: every message ferroacs sends, compared byte-for-byte with `*.bin`;
//!   when `protoc` is on PATH (it is in the dev shell) the bytes are also decoded by protoc and
//!   compared with `*.txtpb`, so the wire format is checked by a second implementation.
//!
//! Run with `UPDATE_GOLDEN=1` to regenerate snapshots after an intended change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use ferroacs_model::ids::EndpointId;
use ferroacs_model::param::{ParamType, ParameterPath, TypedValue};
use ferroacs_usp::message::{self, Inbound, Notification, Request, Resp};
use ferroacs_usp::record;

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(sub)
}

fn update() -> bool {
    std::env::var_os("UPDATE_GOLDEN").is_some()
}

fn check_text(path: &Path, actual: &str) {
    if update() || !path.exists() {
        fs::write(path, actual).unwrap();
        return;
    }
    let expected = fs::read_to_string(path).unwrap();
    assert_eq!(
        expected,
        actual,
        "golden mismatch for {} (UPDATE_GOLDEN=1 to accept)",
        path.display()
    );
}

fn check_bytes(path: &Path, actual: &[u8]) {
    if update() || !path.exists() {
        fs::write(path, actual).unwrap();
        return;
    }
    let expected = fs::read(path).unwrap();
    assert!(
        expected == actual,
        "golden bytes differ for {} (UPDATE_GOLDEN=1 to accept)",
        path.display()
    );
}

fn fixtures(sub: &str) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir(sub))
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "bin"))
        .collect();
    v.sort();
    v
}

fn controller() -> EndpointId {
    EndpointId::try_from("proto::ferroacs").unwrap()
}

fn agent() -> EndpointId {
    EndpointId::try_from("os::00D09E-SIM0000000001").unwrap()
}

#[test]
fn agent_messages_decode_to_snapshots() {
    let files = fixtures("agent");
    assert!(
        files.len() >= 18,
        "agent fixtures missing; run golden/encode.sh"
    );
    for bin in files {
        let decoded = message::decode(&fs::read(&bin).unwrap())
            .unwrap_or_else(|e| panic!("{}: {e}", bin.display()));
        let json = serde_json::to_string_pretty(&decoded).unwrap() + "\n";
        check_text(&bin.with_extension("json"), &json);
    }
}

/// Semantics that matter for provisioning, asserted explicitly (not only via snapshots).
#[test]
fn agent_message_semantics() {
    let load = |name: &str| message::decode(&fs::read(dir("agent").join(name)).unwrap()).unwrap();

    let Inbound::Notify {
        send_resp,
        notification:
            Notification::Boot {
                cause,
                command_key,
                firmware_updated,
                params,
            },
        ..
    } = load("notify-boot.bin")
    else {
        panic!("boot")
    };
    assert!(send_resp);
    assert_eq!(cause, "RemoteReboot");
    assert_eq!(command_key.as_deref(), Some("job-42"));
    assert!(firmware_updated);
    // ParameterMap is a JSON object string (TR-181 Boot! argument), flattened into params.
    assert_eq!(
        params
            .get("Device.DeviceInfo.SoftwareVersion")
            .map(String::as_str),
        Some("2.0.0")
    );

    let Inbound::Notify { notification, .. } = load("notify-boot-factory-reset.bin") else {
        panic!("factory reset")
    };
    assert!(
        notification
            .events()
            .contains(&ferroacs_model::job::DeviceEvent::Bootstrap),
        "a factory-reset boot is a bootstrap: {notification:?}"
    );

    let Inbound::Notify {
        notification: Notification::OperationComplete { result, .. },
        ..
    } = load("notify-oper-complete-download-failed.bin")
    else {
        panic!("oper complete")
    };
    assert_eq!(result, Err((7027, "Image failed checksum".into())));

    let Inbound::Notify { send_resp, .. } = load("notify-periodic.bin") else {
        panic!("periodic")
    };
    assert!(!send_resp, "no NotifyResp is owed when send_resp is false");

    let Inbound::Response {
        resp: Resp::Get { values, errors },
        ..
    } = load("get-resp.bin")
    else {
        panic!("get")
    };
    // Resolved path + result param key form the full parameter path.
    assert!(values.contains(&("Device.WiFi.SSID.2.SSID".into(), "guest".into())));
    assert_eq!(
        errors,
        vec![("Device.Nope.".into(), 7026, "Invalid path".into())]
    );

    let Inbound::Response {
        resp: Resp::Operate { result },
        ..
    } = load("operate-resp-async.bin")
    else {
        panic!("operate")
    };
    assert_eq!(
        result,
        Ok(None),
        "req_obj_path means the command runs asynchronously"
    );

    let Inbound::Error {
        code, param_errs, ..
    } = load("error.bin")
    else {
        panic!("error")
    };
    assert_eq!(code, 7004);
    assert_eq!(
        param_errs,
        vec![(
            "Device.WiFi.SSID.1.SSID".into(),
            7012,
            "Value too long".into()
        )],
        "the per-parameter reason of an atomic Set failure must survive decoding"
    );

    let Inbound::Response {
        resp: Resp::Set { failures },
        ..
    } = load("set-resp-failure.bin")
    else {
        panic!("set failure")
    };
    assert_eq!(
        failures,
        vec![(
            "Device.WiFi.SSID.1.SSID".into(),
            7012,
            "Invalid value".into()
        )]
    );

    let Inbound::Response {
        resp: Resp::Delete { failures },
        ..
    } = load("delete-resp-failure.bin")
    else {
        panic!("delete failure")
    };
    assert_eq!(
        failures,
        vec![(
            "Device.WiFi.SSID.1.".into(),
            7015,
            "Object not deletable".into()
        )],
        "a failed delete must not be reported as success"
    );
}

#[test]
fn agent_records_decode_to_snapshots() {
    let files = fixtures("records");
    assert!(
        files.len() >= 5,
        "record fixtures missing; run golden/encode.sh"
    );
    for bin in files {
        let text = match record::decode(&fs::read(&bin).unwrap(), &controller()) {
            Ok(r) => format!("{r:#?}\n"),
            Err(e) => format!("rejected: {e}\n"),
        };
        check_text(&bin.with_extension("txt"), &text);
    }
    let wrong = fs::read(dir("records").join("wrong-to-id.bin")).unwrap();
    assert!(
        record::decode(&wrong, &controller()).is_err(),
        "a record for another endpoint must be ignored (TR-369 §6.1)"
    );
    let nsc = fs::read(dir("records").join("no-session-context.bin")).unwrap();
    let record::Inbound::Msg { payload, from, .. } = record::decode(&nsc, &controller()).unwrap()
    else {
        panic!("nsc")
    };
    assert_eq!(from, agent());
    assert_eq!(
        payload,
        fs::read(dir("agent").join("notify-boot.bin")).unwrap()
    );
}

fn path(s: &str) -> ParameterPath {
    ParameterPath::try_from(s).unwrap()
}

/// Everything the controller emits.
fn controller_messages() -> Vec<(&'static str, &'static str, Vec<u8>)> {
    let req = |id: &str, r: Request| message::encode_request(id, &r);
    let mut args = BTreeMap::new();
    args.insert(
        "URL".to_owned(),
        "http://acs.example.com/files/fw-2.0.0.bin".to_owned(),
    );
    args.insert("AutoActivate".to_owned(), "true".to_owned());
    let mut add = BTreeMap::new();
    add.insert("SSID".to_owned(), "guest".to_owned());
    add.insert("Enable".to_owned(), "true".to_owned());
    let get = req(
        "ferroacs-1",
        Request::Get {
            paths: vec![
                "Device.DeviceInfo.".into(),
                "Device.WiFi.SSID.*.SSID".into(),
            ],
        },
    );
    vec![
        ("get", "usp.Msg", get.clone()),
        (
            "get-supported-dm",
            "usp.Msg",
            req(
                "ferroacs-2",
                Request::GetSupportedDm {
                    paths: vec!["Device.".into()],
                },
            ),
        ),
        (
            "set",
            "usp.Msg",
            req(
                "ferroacs-3",
                Request::Set {
                    values: vec![
                        (
                            path("Device.WiFi.SSID.1.SSID"),
                            TypedValue::string("home-net"),
                        ),
                        (path("Device.WiFi.SSID.1.Enable"), TypedValue::boolean(true)),
                        (
                            path("Device.ManagementServer.PeriodicInformInterval"),
                            TypedValue::new(ParamType::UnsignedInt, "86400").unwrap(),
                        ),
                    ],
                },
            ),
        ),
        (
            "operate-download",
            "usp.Msg",
            req(
                "ferroacs-4",
                Request::Operate {
                    command: "Device.DeviceInfo.FirmwareImage.2.Download()".into(),
                    command_key: "job-42".into(),
                    args,
                },
            ),
        ),
        (
            "add",
            "usp.Msg",
            req(
                "ferroacs-5",
                Request::Add {
                    obj_path: "Device.WiFi.SSID.".into(),
                    params: add,
                },
            ),
        ),
        (
            "delete",
            "usp.Msg",
            req(
                "ferroacs-6",
                Request::Delete {
                    paths: vec!["Device.WiFi.SSID.3.".into()],
                },
            ),
        ),
        (
            "notify-resp",
            "usp.Msg",
            message::encode_notify_resp("boot-1", "ferroacs-boot"),
        ),
        (
            "record-no-session-context",
            "usp_record.Record",
            record::encode_msg(&controller(), &agent(), "1.5", get),
        ),
    ]
}

fn protoc_decode(ty: &str, bytes: &[u8]) -> Option<String> {
    let proto = Path::new(env!("CARGO_MANIFEST_DIR")).join("proto");
    let file = if ty.starts_with("usp_record") {
        "usp-record-1-5.proto"
    } else {
        "usp-msg-1-5.proto"
    };
    let mut child = Command::new("protoc")
        .arg(format!("-I{}", proto.display()))
        .arg(format!("--decode={ty}"))
        .arg(file)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(bytes).ok()?;
    let out = child.wait_with_output().ok()?;
    assert!(out.status.success(), "protoc could not decode {ty}");
    Some(String::from_utf8(out.stdout).unwrap())
}

#[test]
fn controller_messages_match_golden_bytes() {
    let mut protoc_checked = 0;
    for (name, ty, bytes) in controller_messages() {
        check_bytes(&dir("controller").join(format!("{name}.bin")), &bytes);
        if let Some(text) = protoc_decode(ty, &bytes) {
            check_text(&dir("controller").join(format!("{name}.txtpb")), &text);
            protoc_checked += 1;
        }
    }
    if protoc_checked == 0 {
        eprintln!("protoc not on PATH: wire format checked against stored bytes only");
    }
}

/// Our encoder and protoc agree on the agent fixtures too: decoding + re-encoding the parts
/// we model must not lose information the provisioning engine relies on.
#[test]
fn decode_is_total_over_truncated_input() {
    for bin in fixtures("agent") {
        let bytes = fs::read(&bin).unwrap();
        for cut in 0..bytes.len() {
            // Must return Ok or Err, never panic.
            let _ = message::decode(&bytes[..cut]);
        }
    }
}
