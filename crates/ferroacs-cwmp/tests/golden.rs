//! Golden-file tests.
//!
//! - `golden/cpe/*.xml`: real-world CPE envelopes (FreeACS fixtures, tr069tc client, hand-written
//!   edge cases). Each is parsed and compared with `*.json`; then written and re-parsed (the
//!   round trip must be lossless).
//! - `golden/acs/*.xml`: every ACS message ferroacs emits, compared byte-for-byte.
//!
//! Run with `UPDATE_GOLDEN=1` to regenerate snapshots after an intended change.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::{Path, PathBuf};

use ferroacs_cwmp::message::{
    Body, CwmpFault, CwmpVersion, Download, Envelope, FileType, Header, SpvFault, parse, write,
};
use ferroacs_model::ids::{CommandKey, ParameterKey};
use ferroacs_model::param::{ObjectPath, ParamType, ParameterPath, PathRef, TypedValue};

fn dir(sub: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden")
        .join(sub)
}

fn check(path: &Path, actual: &str) {
    if std::env::var_os("UPDATE_GOLDEN").is_some() || !path.exists() {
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

#[test]
fn cpe_envelopes() {
    let mut n = 0;
    for entry in fs::read_dir(dir("cpe")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("xml") {
            continue;
        }
        n += 1;
        let xml = fs::read_to_string(&path).unwrap();
        let env = parse(&xml, false).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let json = serde_json::to_string_pretty(&env).unwrap() + "\n";
        check(&path.with_extension("json"), &json);
        // Lossless round trip (warnings are parse-side only).
        let mut clean = env.clone();
        clean.warnings.clear();
        let reparsed = parse(&write(&clean), false).unwrap();
        assert_eq!(reparsed, clean, "round trip of {}", path.display());
    }
    assert!(n >= 10, "expected the harvested fixtures, found {n}");
}

#[test]
fn specific_semantics() {
    let inform = parse(
        &fs::read_to_string(dir("cpe").join("inform_tr181_custom_prefixes.xml")).unwrap(),
        false,
    )
    .unwrap();
    // Namespace detected through a non-`cwmp` prefix.
    assert_eq!(inform.version, CwmpVersion::V1_4);
    assert_eq!(inform.header.id.as_deref(), Some("a1&b2"));
    assert_eq!(inform.warnings.len(), 1, "bad name dropped with a warning");
    let Body::Inform(i) = inform.body else {
        panic!()
    };
    assert_eq!(i.device_id.oui.as_str(), "00D09E");
    assert!(i.device_id.product_class.is_none());
    assert_eq!(i.device_id.serial_number.as_str(), "SN-42%20x");

    let large = parse(
        &fs::read_to_string(dir("cpe").join("gpn_response_large_owera.xml")).unwrap(),
        false,
    )
    .unwrap();
    let Body::GetParameterNamesResponse { params } = large.body else {
        panic!()
    };
    assert!(params.len() > 3000, "{}", params.len());
}

fn env(version: CwmpVersion, id: &str, body: Body) -> Envelope {
    Envelope {
        version,
        header: Header {
            id: Some(id.into()),
            hold_requests: false,
        },
        body,
        warnings: vec![],
    }
}

fn p(s: &str) -> ParameterPath {
    ParameterPath::try_from(s).unwrap()
}

#[test]
fn acs_messages() {
    let key = ParameterKey::try_from("0123456789abcdef01234567").unwrap();
    let ck = CommandKey::try_from("j3r1").unwrap();
    let cases: Vec<(&str, Body)> = vec![
        ("inform_response", Body::InformResponse { max_envelopes: 1 }),
        ("transfer_complete_response", Body::TransferCompleteResponse),
        (
            "get_rpc_methods_response",
            Body::GetRpcMethodsResponse {
                methods: ferroacs_cwmp::message::ACS_METHODS
                    .iter()
                    .map(|s| (*s).to_owned())
                    .collect(),
            },
        ),
        (
            "gpv",
            Body::GetParameterValues {
                names: vec![
                    PathRef::Parameter(p("Device.ManagementServer.PeriodicInformInterval")),
                    PathRef::Object(ObjectPath::try_from("Device.WiFi.").unwrap()),
                ],
            },
        ),
        (
            "gpn",
            Body::GetParameterNames {
                path: Some(ObjectPath::try_from("InternetGatewayDevice.").unwrap()),
                next_level: false,
            },
        ),
        (
            "spv",
            Body::SetParameterValues {
                values: vec![
                    (
                        p("Device.WiFi.SSID.1.SSID"),
                        TypedValue::string("café & <bar>"),
                    ),
                    (
                        p("Device.ManagementServer.PeriodicInformInterval"),
                        TypedValue::new(ParamType::UnsignedInt, "86400").unwrap(),
                    ),
                    (
                        p("Device.ManagementServer.PeriodicInformEnable"),
                        TypedValue::boolean(true),
                    ),
                ],
                key: key.clone(),
            },
        ),
        (
            "download",
            Body::Download(Download {
                command_key: ck.clone(),
                file_type: FileType::Firmware,
                url: "https://acs.example.com/files/7/fw-2.0.bin".into(),
                username: "cpe".into(),
                password: "s3cret".into(),
                file_size: 12_345_678,
                target_file_name: "fw.bin".into(),
                delay_seconds: 0,
                success_url: String::new(),
                failure_url: String::new(),
            }),
        ),
        ("reboot", Body::Reboot { command_key: ck }),
        ("factory_reset", Body::FactoryReset),
        (
            "add_object",
            Body::AddObject {
                object: ObjectPath::try_from("Device.NAT.PortMapping.").unwrap(),
                key: key.clone(),
            },
        ),
        (
            "fault_8003",
            Body::Fault(CwmpFault {
                code: 8003,
                string: "Invalid arguments".into(),
                spv_faults: vec![SpvFault {
                    name: "x".into(),
                    code: 9007,
                    string: "bad".into(),
                }],
            }),
        ),
    ];
    for (name, body) in cases {
        let e = env(CwmpVersion::V1_2, "ferroacs-1", body);
        let xml = write(&e);
        check(&dir("acs").join(format!("{name}.xml")), &xml);
        assert_eq!(parse(&xml, false).unwrap(), e, "{name} reparse");
    }
}
