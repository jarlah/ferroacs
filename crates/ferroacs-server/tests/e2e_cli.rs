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
    let table = ferroacs_cli::render(&serde_json::from_str(&uts.to_string()).unwrap(), false);
    assert!(table.starts_with("id") || table.contains("name"));
}
