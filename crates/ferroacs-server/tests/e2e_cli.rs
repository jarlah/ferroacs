//! The CLI against a real server (the old shell's main capabilities).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use clap::Parser;
use ferroacs_model::ids::Username;
use ferroacs_storage::users::{self, Role};
use sqlx::PgPool;

async fn cli(base: &str, token: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut v = vec!["ferroacs", "--url", base, "--token", token, "--json"];
    v.extend_from_slice(args);
    ferroacs_cli::run(ferroacs_cli::Cli::try_parse_from(v)?).await
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_drives_the_api(pool: PgPool) {
    let server = common::start(pool.clone(), common::config()).await;
    let hash = ferroacs_server::api::hash_password("admin-pass").unwrap();
    users::create(
        &pool,
        &Username::try_from("admin").unwrap(),
        "",
        &hash,
        Role::Admin,
    )
    .await
    .unwrap();
    let token = ferroacs_cli::run(
        ferroacs_cli::Cli::try_parse_from([
            "ferroacs",
            "--url",
            &server.base,
            "--user",
            "admin",
            "--password",
            "admin-pass",
            "token",
            "create",
            "t",
            "--raw",
        ])
        .unwrap(),
    )
    .await
    .unwrap();
    assert!(token.starts_with("fa_"));
    let b = &server.base;

    let mut cpe = common::cpe(&server, "CLI1");
    cpe.session(&[]).await.unwrap(); // discovery creates unit type 1
    let uts: serde_json::Value =
        serde_json::from_str(&cli(b, &token, &["unit-type", "list"]).await.unwrap()).unwrap();
    let ut = uts[0]["id"].as_i64().unwrap();
    let list = cli(
        b,
        &token,
        &["device", "list", "--unit-type", &ut.to_string()],
    )
    .await
    .unwrap();
    assert!(list.contains("00D09E-SimGW-CLI1"));
    cli(
        b,
        &token,
        &[
            "device",
            "set-param",
            "00D09E-SimGW-CLI1",
            "Device.Time.NTPServer1",
            "ntp.cli",
        ],
    )
    .await
    .unwrap();
    cpe.session(&[]).await.unwrap();
    assert_eq!(cpe.value("Device.Time.NTPServer1"), Some("ntp.cli"));
    let params = cli(b, &token, &["device", "params", "00D09E-SimGW-CLI1"])
        .await
        .unwrap();
    assert!(params.contains("Device.DeviceInfo.SoftwareVersion"));
    cli(b, &token, &["device", "readall", "00D09E-SimGW-CLI1"])
        .await
        .unwrap();
    let s = cpe.session(&[]).await.unwrap();
    assert_eq!(
        s.rpcs,
        vec!["GetParameterValues"],
        "READALL reads, never writes"
    );
    let err = cli(b, &token, &["device", "show", "nope"])
        .await
        .unwrap_err();
    assert!(err.to_string().contains("404"), "{err}");

    // D-04: validateflags, generate --from-device, generate-enum.
    let valid = cli(b, &token, &["param", "validate", "RWBC"])
        .await
        .unwrap();
    assert!(valid.contains("\"valid\": true") && valid.contains("\"boot_required\": true"));
    assert!(cli(b, &token, &["param", "validate", "RWA"]).await.is_err());

    let ut_s = ut.to_string();
    // Delete one schema parameter, then regenerate it from the device (D-04 generate).
    cli(
        b,
        &token,
        &["param", "delete", &ut_s, "Device.Time.NTPServer1"],
    )
    .await
    .unwrap();
    let generated = cli(
        b,
        &token,
        &[
            "param",
            "generate",
            &ut_s,
            "--from-device",
            "00D09E-SimGW-CLI1",
        ],
    )
    .await
    .unwrap();
    assert!(generated.contains("\"added\": 1"), "{generated}");

    // D-04 generate-enum from distinct reported device values.
    let gen_enum = cli(
        b,
        &token,
        &[
            "param",
            "generate-enum",
            &ut_s,
            "Device.DeviceInfo.ModelName",
        ],
    )
    .await
    .unwrap();
    assert!(gen_enum.contains("SimGW-1"), "{gen_enum}");

    // P-21: enable debug via CLI, run a session, read session-log via CLI.
    cli(
        b,
        &token,
        &["device", "debug", "00D09E-SimGW-CLI1", "--minutes", "5"],
    )
    .await
    .unwrap();
    cpe.session(&[]).await.unwrap();
    let slog = cli(b, &token, &["device", "session-log", "00D09E-SimGW-CLI1"])
        .await
        .unwrap();
    assert!(slog.contains("InformResponse"), "{slog}");

    // D-13: unit-type export -> file -> unit-type import.
    let exported = cli(b, &token, &["unit-type", "export", &ut_s])
        .await
        .unwrap();
    let tmp = std::env::temp_dir().join(format!("ferroacs-cli-ut-{ut}.json"));
    std::fs::write(&tmp, exported).unwrap();
    let imp = cli(
        b,
        &token,
        &[
            "unit-type",
            "import",
            tmp.to_str().unwrap(),
            "--name",
            "SimGW-CLI-Import",
        ],
    )
    .await
    .unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert!(imp.contains("\"profiles\""), "{imp}");

    let table = ferroacs_cli::render(&serde_json::from_str(&uts.to_string()).unwrap(), false);
    assert!(table.starts_with("id") || table.contains("name"));
}
