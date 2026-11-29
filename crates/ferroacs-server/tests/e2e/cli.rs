//! The CLI against a real server (the old shell's main capabilities).
use crate::common;
use crate::common::cli::{credentials_file, run as stored, run_piped};

use clap::Parser;
use ferroacs_model::ids::Username;
use ferroacs_storage::users::{self, Role};
use sqlx::PgPool;

async fn cli(base: &str, token: &str, args: &[&str]) -> anyhow::Result<String> {
    let mut v = vec!["ferroacs", "--url", base, "--token", token, "--json"];
    v.extend_from_slice(args);
    ferroacs_cli::run(ferroacs_cli::Cli::try_parse_from(v)?).await
}

const LOGIN: [&str; 3] = ["login", "--username", "admin"];

/// `ferroacs login` as `admin`, with the password piped in as `echo` would.
async fn log_in(base: &str, credentials: &str) -> anyhow::Result<String> {
    run_piped(base, credentials, "admin-pass\n", &LOGIN).await
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_logs_in_and_out(pool: PgPool) {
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
    let base = server.base.as_str();
    let file = credentials_file("login");
    let logins = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM api_tokens WHERE password_login")
            .fetch_one(&pool)
            .await
            .unwrap()
    };
    let whoami = async || stored(base, &file, &["whoami"]).await;

    let error = whoami().await.unwrap_err().to_string();
    assert!(error.contains("run `ferroacs login`"), "{error}");
    let error = run_piped(base, &file, "wrong", &LOGIN)
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("invalid credentials"), "{error}");
    assert!(!std::path::Path::new(&file).exists());

    let out = log_in(base, &file).await.unwrap();
    assert!(out.contains("as admin until "), "{out}");
    let saved = std::fs::read_to_string(&file).unwrap();
    assert!(!saved.contains("admin-pass"), "{saved}");
    assert!(whoami().await.unwrap().contains("admin"));
    // A trailing slash is the same server.
    let slash = format!("{base}/");
    assert!(stored(&slash, &file, &["whoami"]).await.is_ok());
    // `--token` wins over the stored login.
    let error = cli(base, "not-a-token", &["--credentials", &file, "whoami"])
        .await
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("401") && !error.contains("stored"),
        "{error}"
    );

    // Logging in again revokes the login it replaces.
    log_in(base, &file).await.unwrap();
    assert_eq!(logins().await, 1);

    // A login that ended at the server is reported as such.
    sqlx::query("DELETE FROM api_tokens")
        .execute(&pool)
        .await
        .unwrap();
    let error = whoami().await.unwrap_err().to_string();
    assert!(error.contains("expired or was revoked"), "{error}");

    log_in(base, &file).await.unwrap();
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
    let token = saved[base]["token"].as_str().unwrap().to_owned();
    let out = stored(base, &file, &["logout"]).await.unwrap();
    assert!(out.starts_with("logged out"), "{out}");
    assert_eq!(logins().await, 0);
    assert!(cli(base, &token, &["whoami"]).await.is_err());
    let out = stored(base, &file, &["logout"]).await.unwrap();
    assert!(out.starts_with("not logged in"), "{out}");
}

/// Types the answers to the prompts for a username and password.
struct Typist;

impl ferroacs_cli::Terminal for Typist {
    fn show(&self, _: &str) {}
    fn ask(&self, prompt: &str) -> std::io::Result<Option<String>> {
        assert_eq!(prompt, "Username: ");
        Ok(Some("admin".into()))
    }
    fn ask_secret(&self, prompt: &str) -> std::io::Result<Option<String>> {
        assert_eq!(prompt, "Password: ");
        Ok(Some("admin-pass".into()))
    }
    /// A terminal: nothing is piped.
    fn piped_input(&self) -> std::io::Result<Option<String>> {
        Ok(None)
    }
    fn open_browser(&self, _: &str) -> bool {
        false
    }
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_asks_for_the_username_and_password(pool: PgPool) {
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
    let file = credentials_file("asks");
    let base = server.base.as_str();
    // With nobody to ask, it says what to pass instead.
    let error = stored(base, &file, &["login"]).await.unwrap_err();
    assert!(error.to_string().contains("pass --username"), "{error}");
    let args = ["login", "--username", "admin"];
    let error = stored(base, &file, &args).await.unwrap_err();
    assert!(error.to_string().contains("pipe it in"), "{error}");

    // On a terminal both are asked for.
    let args = ["ferroacs", "--url", base, "--credentials", &file, "login"];
    let cli = ferroacs_cli::Cli::try_parse_from(args).unwrap();
    let out = ferroacs_cli::run_with(cli, &Typist).await.unwrap();
    assert!(out.contains("as admin until "), "{out}");
}

#[sqlx::test(migrator = "ferroacs_storage::MIGRATOR")]
async fn cli_creates_users_with_a_piped_or_typed_password(pool: PgPool) {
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
    let file = credentials_file("creates");
    let base = server.base.as_str();
    log_in(base, &file).await.unwrap();

    let create = ["user", "create", "piped"];
    run_piped(base, &file, "piped-password\n", &create)
        .await
        .unwrap();
    let args = ["ferroacs", "--url", base, "--credentials", &file];
    let args = args
        .into_iter()
        .chain(["user", "create", "typed", "--token", ""]);
    let cli = ferroacs_cli::Cli::try_parse_from(args).unwrap();
    ferroacs_cli::run_with(cli, &Typist).await.unwrap();
    for (name, password) in [("piped", "piped-password"), ("typed", "admin-pass")] {
        let login = ["login", "--username", name];
        let file = credentials_file(name);
        let out = run_piped(base, &file, password, &login).await.unwrap();
        assert!(out.contains(&format!("as {name} until ")), "{out}");
    }

    // With nothing to give and nobody to ask, no user is made.
    let create = ["user", "create", "none"];
    let error = run_piped(base, &file, "", &create).await.unwrap_err();
    assert!(error.to_string().contains("no password"), "{error}");
    let error = stored(base, &file, &create).await.unwrap_err();
    assert!(error.to_string().contains("pipe it in"), "{error}");
    assert_eq!(users::count(&pool).await.unwrap(), 3);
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
    let credentials = credentials_file("drives");
    log_in(&server.base, &credentials).await.unwrap();
    let token = stored(
        &server.base,
        &credentials,
        &["token", "create", "t", "--raw"],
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
