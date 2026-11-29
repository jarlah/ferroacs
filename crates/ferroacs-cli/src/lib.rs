//! `ferroacs` command-line client over the REST API (ADR-0014). FreeACS shell commands map to
//! `ferroacs <noun> <verb>`, see design/PARITY.md §12.

pub mod credentials;

use std::fmt::Write as _;
use std::io::{BufRead as _, IsTerminal as _};
use std::path::PathBuf;

use anyhow::{Context as _, bail};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};

#[derive(Parser, Debug)]
#[command(name = "ferroacs", version, about = "ferroacs ACS command-line client")]
pub struct Cli {
    /// Base URL of the ferroacs server.
    #[arg(
        long,
        env = "FERROACS_URL",
        default_value = "http://127.0.0.1:8080",
        global = true
    )]
    pub url: String,
    /// API token (see `ferroacs token create`); overrides a stored login.
    #[arg(long, env = "FERROACS_TOKEN", global = true, hide_env_values = true)]
    pub token: Option<String>,
    /// Where logins are stored [default: `$XDG_CONFIG_HOME/ferroacs/credentials.json`].
    #[arg(long, env = "FERROACS_CREDENTIALS", global = true)]
    pub credentials: Option<PathBuf>,
    /// Print raw JSON.
    #[arg(long, global = true)]
    pub json: bool,
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Subcommand, Debug)]
pub enum Cmd {
    /// Sign in with a username and password. The password is sent once; the token that comes
    /// back is stored for `--url` and used until it expires.
    Login {
        /// Asked for when left out.
        #[arg(long, env = "FERROACS_USER")]
        username: Option<String>,
        /// Asked for when left out; prefer the prompt or the environment variable, which
        /// other users of this machine cannot see.
        #[arg(long, env = "FERROACS_PASSWORD", hide_env_values = true)]
        password: Option<String>,
    },
    /// End the stored login for `--url`.
    Logout,
    /// Server status (FreeACS `dbinfo`).
    Status,
    /// The authenticated user (FreeACS `userinfo`).
    Whoami,
    #[command(subcommand, name = "unit-type")]
    UnitType(UnitTypeCmd),
    /// Unit type parameters (FreeACS `generate`, `generateenum`, `validateflags`, SH-09).
    #[command(subcommand)]
    Param(ParamCmd),
    #[command(subcommand)]
    Profile(ProfileCmd),
    #[command(subcommand)]
    Group(GroupCmd),
    #[command(subcommand)]
    Device(DeviceCmd),
    #[command(subcommand)]
    Job(JobCmd),
    #[command(subcommand)]
    File(FileCmd),
    #[command(subcommand)]
    Syslog(SyslogCmd),
    /// Syslog events, heartbeats and triggers of a unit type.
    #[command(subcommand)]
    Event(DefCmd),
    #[command(subcommand)]
    Heartbeat(DefCmd),
    #[command(subcommand)]
    Trigger(DefCmd),
    #[command(subcommand)]
    User(UserCmd),
    #[command(subcommand)]
    Token(TokenCmd),
}

#[derive(Subcommand, Debug)]
pub enum UnitTypeCmd {
    List,
    Show {
        id: i64,
    },
    Create {
        name: String,
        #[arg(long, default_value = "cwmp")]
        protocol: String,
        #[arg(long, default_value = "")]
        vendor: String,
    },
    Delete {
        id: i64,
        #[arg(long)]
        cascade: bool,
    },
    /// Unit type, parameters, profiles and groups as JSON (FreeACS `unittypeexport`).
    Export {
        id: i64,
    },
    /// Import a unit type bundle from JSON (FreeACS `unittypeimport`, D-13).
    Import {
        file: PathBuf,
        #[arg(long)]
        name: Option<String>,
    },
    /// Set unit-type quirks (P-20), e.g. `parameter_key xml_char_filter next_level_0_in_gpn`.
    SetQuirks {
        id: i64,
        quirks: Vec<String>,
    },
    /// Define a parameter (FreeACS `setparam` in unittype context).
    SetParam {
        id: i64,
        path: String,
        #[arg(long, default_value = "string")]
        r#type: String,
        #[arg(long, default_value = "RW")]
        flags: String,
    },
    DelParam {
        id: i64,
        path: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum ParamCmd {
    /// List parameter definitions of a unit type.
    List { unit_type: i64 },
    /// Define or update a parameter on a unit type.
    Set {
        unit_type: i64,
        path: String,
        #[arg(long, default_value = "string")]
        r#type: String,
        #[arg(long, default_value = "RW")]
        flags: String,
    },
    /// Delete a parameter from a unit type.
    Delete { unit_type: i64, path: String },
    /// Generate parameter definitions from a device's reported tree (D-04 `generate`).
    Generate {
        unit_type: i64,
        #[arg(long = "from-device")]
        from_device: String,
    },
    /// Generate an enum constraint from distinct reported device values (D-04 `generateenum`).
    GenerateEnum { unit_type: i64, path: String },
    /// Validate a FreeACS parameter flag string (D-04 `validateflags`).
    Validate { flags: String },
}

#[derive(Subcommand, Debug)]
pub enum ProfileCmd {
    List {
        unit_type: i64,
    },
    Show {
        id: i64,
    },
    Create {
        unit_type: i64,
        name: String,
    },
    SetParam {
        id: i64,
        path: String,
        value: String,
        #[arg(long, default_value = "string")]
        r#type: String,
    },
    DelParam {
        id: i64,
        path: String,
    },
    /// Replace the profile's rules with the contents of a file (validated by the server).
    SetRules {
        id: i64,
        file: PathBuf,
    },
    Delete {
        id: i64,
    },
    /// Delete every device of the profile (FreeACS `delallunits`).
    DeleteDevices {
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum GroupCmd {
    List {
        unit_type: i64,
    },
    /// Group with its device count (FreeACS `count`).
    Show {
        id: i64,
    },
    /// Create a group; `--filter` is a JSON array of conditions.
    Create {
        unit_type: i64,
        name: String,
        #[arg(long)]
        parent: Option<i64>,
        #[arg(long, default_value = "[]")]
        filter: String,
    },
    Delete {
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum DeviceCmd {
    List {
        #[arg(long)]
        unit_type: Option<i64>,
        #[arg(long)]
        profile: Option<i64>,
        #[arg(long)]
        group: Option<i64>,
        #[arg(long)]
        search: Option<String>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    Show {
        id: String,
    },
    /// The reported parameter tree (FreeACS `listallparams`).
    Params {
        id: String,
    },
    /// Device-level desired value (FreeACS `setparam` in unit context).
    SetParam {
        id: String,
        path: String,
        value: String,
        #[arg(long, default_value = "string")]
        r#type: String,
    },
    /// Remove one override, or `*` for all (FreeACS `delallparams`).
    DelParam {
        id: String,
        path: String,
    },
    Kick {
        id: String,
    },
    Reboot {
        id: String,
    },
    FactoryReset {
        id: String,
    },
    /// READALL mode (FreeACS `readall`).
    Readall {
        id: String,
    },
    /// Back to REGULAR mode (FreeACS `regular`).
    Regular {
        id: String,
    },
    /// Rediscover the parameter tree next session.
    Discover {
        id: String,
    },
    /// Move to another profile (FreeACS `moveunit`).
    Move {
        id: String,
        profile: i64,
    },
    Syslog {
        id: String,
    },
    /// Enable or disable raw protocol conversation logging (P-21).
    Debug {
        id: String,
        #[arg(long, default_value_t = 60)]
        minutes: i64,
        #[arg(long)]
        off: bool,
    },
    /// View raw protocol exchanges captured while debug mode was active (P-21).
    SessionLog {
        id: String,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
    /// Create a multi-instance object (CWMP `AddObject` / USP `Add`).
    AddObject {
        id: String,
        object: String,
        /// Optional initial parameter `Key=Value` pairs.
        #[arg(long = "param")]
        params: Vec<String>,
        #[arg(long)]
        kick: bool,
    },
    /// Delete a multi-instance object (CWMP `DeleteObject` / USP `Delete`).
    DeleteObject {
        id: String,
        object: String,
        #[arg(long)]
        kick: bool,
    },
    /// Execute a USP `Operate` command (e.g. `Device.SelfTestDiagnostics()`).
    Operate {
        id: String,
        command: String,
        /// Optional input arguments as `Key=Value` pairs.
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        kick: bool,
    },
    /// Query existing object instances (USP `GetInstances` / CWMP `GetParameterNames`).
    GetInstances {
        id: String,
        paths: Vec<String>,
        #[arg(long)]
        first_level_only: bool,
        #[arg(long)]
        kick: bool,
    },
    /// Query CWMP parameter notification/access attributes (`GetParameterAttributes`).
    GetAttributes {
        id: String,
        names: Vec<String>,
        #[arg(long)]
        kick: bool,
    },
    /// Set CWMP parameter notification/access attributes (`SetParameterAttributes`).
    SetAttributes {
        id: String,
        name: String,
        /// Notification level: 0 = off, 1 = passive, 2 = active.
        #[arg(long)]
        notification: Option<u8>,
        /// Comma-separated access list entries (e.g. `Subscriber`).
        #[arg(long)]
        access_list: Option<String>,
        #[arg(long)]
        kick: bool,
    },
    /// Request a CWMP `Upload` from the device to the ACS.
    Upload {
        id: String,
        #[arg(long, default_value = "1 Vendor Configuration File")]
        file_type: String,
        #[arg(long, default_value_t = 0)]
        delay_seconds: u32,
        #[arg(long)]
        kick: bool,
    },
    /// Request a CWMP `ScheduleInform`.
    ScheduleInform {
        id: String,
        delay_seconds: u32,
        #[arg(long)]
        kick: bool,
    },
    /// Queue a CWMP `ChangeDUState` operation (`install`, `update`, `uninstall`).
    ChangeDuState {
        id: String,
        #[arg(long)]
        op: String,
        #[arg(long, default_value = "")]
        url: String,
        #[arg(long, default_value = "")]
        uuid: String,
        #[arg(long, default_value = "")]
        version: String,
        #[arg(long, default_value = "")]
        username: String,
        #[arg(long, default_value = "")]
        password: String,
        #[arg(long, default_value = "")]
        exec_env: String,
        #[arg(long)]
        kick: bool,
    },
    /// Query USP supported protocol versions (`GetSupportedProtocol`).
    SupportedProtocol {
        id: String,
        #[arg(long)]
        kick: bool,
    },
    /// Create a USP subscription (`Device.LocalAgent.Subscription.`).
    Subscribe {
        id: String,
        sub_id: String,
        #[arg(long, default_value = "ValueChange")]
        notif_type: String,
        #[arg(long)]
        reference_list: String,
        #[arg(long, default_value_t = true)]
        persistent: bool,
        #[arg(long)]
        kick: bool,
    },
    /// Delete a USP subscription by its `ID`.
    Unsubscribe {
        id: String,
        sub_id: String,
        #[arg(long)]
        kick: bool,
    },
    /// List on-demand commands for a device.
    Commands {
        id: String,
        #[arg(long, default_value_t = 50)]
        limit: i64,
    },
    /// Show one on-demand command by ID.
    Command {
        command_id: i64,
    },
    Delete {
        id: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum JobCmd {
    List {
        unit_type: i64,
    },
    Show {
        id: i64,
    },
    /// Create from a JSON file (see the API's JobInput).
    Create {
        unit_type: i64,
        file: PathBuf,
    },
    Start {
        id: i64,
    },
    Pause {
        id: i64,
    },
    Finish {
        id: i64,
    },
    /// Per-device results (FreeACS `listfailedunits` with `--status`).
    Devices {
        id: i64,
        #[arg(long)]
        status: Option<String>,
    },
    /// Let failed devices run again (FreeACS `delfailedunits`).
    RetryFailed {
        id: i64,
    },
    Delete {
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum FileCmd {
    List {
        unit_type: i64,
    },
    Upload {
        unit_type: i64,
        path: PathBuf,
        #[arg(long)]
        name: Option<String>,
        #[arg(long, default_value = "firmware")]
        kind: String,
        #[arg(long)]
        version: Option<String>,
    },
    /// FreeACS `exportfile`.
    Download {
        id: i64,
        out: PathBuf,
    },
    Delete {
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum SyslogCmd {
    Search {
        #[arg(long)]
        unit_type: Option<i64>,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        contains: Option<String>,
        #[arg(long)]
        max_severity: Option<i16>,
        #[arg(long)]
        event: Option<i32>,
        #[arg(long, default_value_t = 100)]
        limit: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum DefCmd {
    List {
        unit_type: i64,
    },
    /// Create from a JSON file.
    Create {
        unit_type: i64,
        file: PathBuf,
    },
    Delete {
        unit_type: i64,
        id: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum UserCmd {
    List,
    /// Create a user. A server without OIDC needs a password unless `--oidc-subject` is
    /// given; a server with OIDC takes none.
    Create {
        username: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long, default_value = "operator")]
        role: String,
        /// OIDC provider of `--oidc-subject`; optional when the server has only one.
        #[arg(long, requires = "oidc_subject")]
        provider: Option<String>,
        /// Link the user to this subject at the provider.
        #[arg(long)]
        oidc_subject: Option<String>,
    },
    /// Link or relink a user to an OIDC provider subject. Relinking deletes the user's
    /// sessions and API tokens.
    SetSubject {
        id: i64,
        /// Optional when the server has only one provider.
        #[arg(long)]
        provider: Option<String>,
        #[arg(long)]
        oidc_subject: String,
    },
    /// Remove a user's link to an OIDC provider, with their sessions and API tokens.
    UnsetSubject {
        id: i64,
    },
    Delete {
        id: i64,
    },
    Perms {
        id: i64,
    },
    /// Grant a unit type, optionally narrowed to a profile (FreeACS `setperm`).
    Grant {
        id: i64,
        unit_type: i64,
        #[arg(long)]
        profile: Option<i64>,
    },
    Revoke {
        id: i64,
        permission: i64,
    },
}

#[derive(Subcommand, Debug)]
pub enum TokenCmd {
    List,
    /// Create a token; `--raw` prints only the secret.
    Create {
        name: String,
        #[arg(long)]
        days: Option<i64>,
        #[arg(long)]
        raw: bool,
    },
    Delete {
        id: i64,
    },
}

struct Api {
    base: String,
    http: reqwest::Client,
    auth: Auth,
}

/// What requests are authenticated with.
enum Auth {
    /// `--token` or `FERROACS_TOKEN`.
    Given(String),
    /// A stored login.
    Stored(String),
    None,
}

impl Api {
    fn req(&self, m: reqwest::Method, path: &str) -> reqwest::RequestBuilder {
        let r = self.http.request(
            m,
            format!("{}/api/v1{path}", self.base.trim_end_matches('/')),
        );
        match &self.auth {
            Auth::Given(t) | Auth::Stored(t) => r.bearer_auth(t),
            Auth::None => r,
        }
    }

    async fn send(&self, r: reqwest::RequestBuilder) -> anyhow::Result<Value> {
        let resp = r.send().await.context("request failed")?;
        let status = resp.status();
        let text = resp.text().await?;
        let v: Value = serde_json::from_str(&text).unwrap_or(Value::String(text));
        if !status.is_success() {
            let msg = v
                .get("error")
                .and_then(Value::as_str)
                .map_or_else(|| v.to_string(), str::to_owned);
            let hint = match &self.auth {
                _ if status != reqwest::StatusCode::UNAUTHORIZED => "",
                Auth::Given(_) => "",
                Auth::Stored(_) => {
                    " (the stored login has expired or was revoked; run `ferroacs login` again)"
                }
                Auth::None => " (run `ferroacs login`, or pass --token)",
            };
            bail!("{status}: {msg}{hint}");
        }
        Ok(v)
    }

    async fn get(&self, path: &str) -> anyhow::Result<Value> {
        self.send(self.req(reqwest::Method::GET, path)).await
    }
    async fn post(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        self.send(self.req(reqwest::Method::POST, path).json(body))
            .await
    }
    async fn put(&self, path: &str, body: &Value) -> anyhow::Result<Value> {
        self.send(self.req(reqwest::Method::PUT, path).json(body))
            .await
    }
    async fn delete(&self, path: &str) -> anyhow::Result<Value> {
        self.send(self.req(reqwest::Method::DELETE, path)).await
    }
}

/// Asks on the terminal; fails when there is none to ask on.
fn ask(what: &str, secret: bool) -> anyhow::Result<String> {
    if !std::io::stdin().is_terminal() {
        bail!(
            "no {what} given: pass --{what} or set FERROACS_{}",
            if secret { "PASSWORD" } else { "USER" }
        );
    }
    if secret {
        return Ok(rpassword::prompt_password("Password: ")?);
    }
    eprint!("Username: ");
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

/// Revokes a stored login at the server.
async fn end_login(api: &mut Api, login: &credentials::Login) -> anyhow::Result<()> {
    api.auth = Auth::Stored(login.token.clone());
    api.post("/logout", &json!({})).await?;
    Ok(())
}

async fn log_in(
    api: &mut Api,
    path: &std::path::Path,
    username: Option<String>,
    password: Option<String>,
) -> anyhow::Result<String> {
    // Fails on an unreadable file before a token is issued that could not be stored.
    let previous = credentials::get(path, &api.base)?;
    let username = match username {
        Some(u) => u,
        None => ask("username", false)?,
    };
    let password = match password {
        Some(p) => p,
        None => ask("password", true)?,
    };
    api.auth = Auth::None;
    let body = json!({"username": username, "password": password});
    let request = api.req(reqwest::Method::POST, "/login/token").json(&body);
    let response = request.send().await.context("request failed")?;
    let status = response.status();
    let v: Value = response.json().await.unwrap_or_default();
    if !status.is_success() {
        bail!(
            "{status}: {}",
            v["error"].as_str().unwrap_or("login failed")
        );
    }
    let field = |name: &str| {
        v[name]
            .as_str()
            .map(str::to_owned)
            .with_context(|| format!("the server sent no {name}"))
    };
    let login = credentials::Login {
        username: username.clone(),
        token: field("token")?,
        expires_at: field("expires_at")?,
    };
    credentials::set(path, &api.base, Some(login.clone()))?;
    if let Some(previous) = previous
        && let Err(e) = end_login(api, &previous).await
    {
        eprintln!("warning: the previous login was not revoked: {e:#}");
    }
    Ok(format!(
        "logged in to {} as {username} until {}",
        api.base, login.expires_at
    ))
}

async fn log_out(api: &mut Api, path: &std::path::Path) -> anyhow::Result<String> {
    let Some(login) = credentials::get(path, &api.base)? else {
        return Ok(format!("not logged in to {}", api.base));
    };
    let revoked = end_login(api, &login).await;
    // Forgotten here whatever the server says.
    credentials::set(path, &api.base, None)?;
    revoked.with_context(|| {
        format!(
            "the stored login was removed, but the server did not revoke it; it expires at {}",
            login.expires_at
        )
    })?;
    Ok(format!("logged out of {}", api.base))
}

/// Encodes a value for a URL path segment.
fn seg(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            o.push(char::from(b));
        } else {
            let _ = write!(o, "%{b:02X}");
        }
    }
    o
}

fn read_json(path: &PathBuf) -> anyhow::Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    Ok(serde_json::from_str(&text)?)
}

/// Renders arrays of objects as aligned columns, everything else as pretty JSON.
pub fn render(v: &Value, as_json: bool) -> String {
    if as_json {
        return serde_json::to_string_pretty(v).unwrap_or_default();
    }
    let Some(rows) = v.as_array().filter(|a| a.iter().all(Value::is_object)) else {
        return serde_json::to_string_pretty(v).unwrap_or_default();
    };
    if rows.is_empty() {
        return "(none)".into();
    }
    let cols: Vec<String> = rows[0]
        .as_object()
        .map(|o| {
            o.iter()
                .filter(|(_, v)| !v.is_object() && !v.is_array())
                .map(|(k, _)| k.clone())
                .collect()
        })
        .unwrap_or_default();
    let cell = |r: &Value, c: &str| match &r[c] {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    };
    let widths: Vec<usize> = cols
        .iter()
        .map(|c| {
            rows.iter()
                .map(|r| cell(r, c).chars().count())
                .max()
                .unwrap_or(0)
                .max(c.len())
                .min(48)
        })
        .collect();
    let mut out = String::new();
    for (c, w) in cols.iter().zip(&widths) {
        let _ = write!(out, "{c:<w$}  ");
    }
    out.push('\n');
    for r in rows {
        for (c, w) in cols.iter().zip(&widths) {
            let v: String = cell(r, c).chars().take(*w).collect();
            let _ = write!(out, "{v:<w$}  ");
        }
        out.push('\n');
    }
    out.trim_end().to_owned()
}

fn typed(ty: &str, v: &str) -> Value {
    json!({ "t": ty, "v": v })
}

fn parse_kv_pairs(items: &[String]) -> anyhow::Result<serde_json::Map<String, Value>> {
    let mut map = serde_json::Map::new();
    for item in items {
        let Some((k, v)) = item.split_once('=') else {
            bail!("expected Key=Value pair, got '{item}'");
        };
        map.insert(k.to_owned(), Value::String(v.to_owned()));
    }
    Ok(map)
}

/// Runs a parsed command and returns what to print.
#[allow(clippy::too_many_lines)]
pub async fn run(cli: Cli) -> anyhow::Result<String> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut api = Api {
        base: cli.url.clone(),
        http: reqwest::Client::builder().build()?,
        auth: Auth::None,
    };
    let path = cli
        .credentials
        .or_else(|| credentials::default_path(|name| std::env::var(name).ok()));
    let given = cli.token.filter(|t| !t.is_empty());
    match cli.cmd {
        Cmd::Login { username, password } => {
            let path = path.context("no place to store the login: pass --credentials")?;
            return log_in(&mut api, &path, username, password).await;
        }
        Cmd::Logout => {
            let path = path.context("no place logins are stored: pass --credentials")?;
            return log_out(&mut api, &path).await;
        }
        _ => {}
    }
    api.auth = match (given, path) {
        (Some(token), _) => Auth::Given(token),
        (None, Some(path)) => credentials::get(&path, &api.base)?
            .map_or(Auth::None, |login| Auth::Stored(login.token)),
        (None, None) => Auth::None,
    };
    let v = match cli.cmd {
        // Handled above: they work on the stored logins.
        Cmd::Login { .. } | Cmd::Logout => Value::Null,
        Cmd::Status => api.get("/status").await?,
        Cmd::Whoami => api.get("/whoami").await?,
        Cmd::UnitType(c) => match c {
            UnitTypeCmd::List => api.get("/unit-types").await?,
            UnitTypeCmd::Show { id } => api.get(&format!("/unit-types/{id}")).await?,
            UnitTypeCmd::Export { id } => api.get(&format!("/unit-types/{id}/export")).await?,
            UnitTypeCmd::Import { file, name } => {
                let q = name
                    .map(|n| format!("?name={}", seg(&n)))
                    .unwrap_or_default();
                api.post(&format!("/unit-types/import{q}"), &read_json(&file)?)
                    .await?
            }
            UnitTypeCmd::SetQuirks { id, quirks } => {
                api.put(
                    &format!("/unit-types/{id}/quirks"),
                    &json!({"quirks": quirks, "version_quirks": {}}),
                )
                .await?
            }
            UnitTypeCmd::Create { name, protocol, vendor } => {
                api.post("/unit-types", &json!({"name": name, "vendor": vendor, "description": "", "protocol": protocol})).await?
            }
            UnitTypeCmd::Delete { id, cascade } => api.delete(&format!("/unit-types/{id}?cascade={cascade}")).await?,
            UnitTypeCmd::SetParam { id, path, r#type, flags } => {
                api.put(&format!("/unit-types/{id}/params"), &json!([{"path": path, "ty": r#type, "flags": flags}])).await?
            }
            UnitTypeCmd::DelParam { id, path } => api.delete(&format!("/unit-types/{id}/params/{}", seg(&path))).await?,
        },
        Cmd::Param(c) => match c {
            ParamCmd::List { unit_type } => {
                let ut = api.get(&format!("/unit-types/{unit_type}")).await?;
                let rows: Vec<Value> = ut["schema"]
                    .as_object()
                    .map(|o| o.values().cloned().collect())
                    .unwrap_or_default();
                Value::Array(rows)
            }
            ParamCmd::Set { unit_type, path, r#type, flags } => {
                api.put(
                    &format!("/unit-types/{unit_type}/params"),
                    &json!([{"path": path, "ty": r#type, "flags": flags}]),
                )
                .await?
            }
            ParamCmd::Delete { unit_type, path } => {
                api.delete(&format!("/unit-types/{unit_type}/params/{}", seg(&path)))
                    .await?
            }
            ParamCmd::Generate { unit_type, from_device } => {
                api.post(
                    &format!("/unit-types/{unit_type}/params/generate"),
                    &json!({"device_id": from_device}),
                )
                .await?
            }
            ParamCmd::GenerateEnum { unit_type, path } => {
                api.post(
                    &format!("/unit-types/{unit_type}/params/{}/generate-enum", seg(&path)),
                    &json!({}),
                )
                .await?
            }
            ParamCmd::Validate { flags } => {
                let parsed: ferroacs_model::schema::ParamFlags =
                    flags.parse().map_err(|e| anyhow::anyhow!("{e}"))?;
                json!({
                    "valid": true,
                    "flags": parsed.to_string(),
                    "writable": parsed.is_writable(),
                    "always_read": parsed.always_read(),
                    "boot_required": parsed.boot_required(),
                    "confidential": parsed.confidential(),
                    "displayable": parsed.displayable(),
                    "searchable": parsed.searchable(),
                })
            }
        },
        Cmd::Profile(c) => match c {
            ProfileCmd::List { unit_type } => api.get(&format!("/unit-types/{unit_type}/profiles")).await?,
            ProfileCmd::Show { id } => api.get(&format!("/profiles/{id}")).await?,
            ProfileCmd::Create { unit_type, name } => api.post(&format!("/unit-types/{unit_type}/profiles"), &json!({"name": name})).await?,
            ProfileCmd::SetParam { id, path, value, r#type } => {
                api.put(&format!("/profiles/{id}/params/{}", seg(&path)), &typed(&r#type, &value)).await?
            }
            ProfileCmd::DelParam { id, path } => api.delete(&format!("/profiles/{id}/params/{}", seg(&path))).await?,
            ProfileCmd::SetRules { id, file } => {
                let mut p = api.get(&format!("/profiles/{id}")).await?;
                p["rules"] = Value::String(std::fs::read_to_string(&file)?);
                api.put(&format!("/profiles/{id}"), &p).await?
            }
            ProfileCmd::Delete { id } => api.delete(&format!("/profiles/{id}")).await?,
            ProfileCmd::DeleteDevices { id } => api.delete(&format!("/profiles/{id}/devices")).await?,
        },
        Cmd::Group(c) => match c {
            GroupCmd::List { unit_type } => api.get(&format!("/unit-types/{unit_type}/groups")).await?,
            GroupCmd::Show { id } => api.get(&format!("/groups/{id}")).await?,
            GroupCmd::Create { unit_type, name, parent, filter } => {
                let filter: Value = serde_json::from_str(&filter).context("--filter must be JSON")?;
                api.post(
                    &format!("/unit-types/{unit_type}/groups"),
                    &json!({"name": name, "description": "", "parent_id": parent, "profile_id": null, "filter": filter}),
                )
                .await?
            }
            GroupCmd::Delete { id } => api.delete(&format!("/groups/{id}")).await?,
        },
        Cmd::Device(c) => {
            match c {
                DeviceCmd::List { unit_type, profile, group, search, limit } => {
                    let mut q = format!("/devices?limit={limit}");
                    for (k, v) in [("unit_type", unit_type), ("profile", profile), ("group", group)] {
                        if let Some(v) = v {
                            let _ = write!(q, "&{k}={v}");
                        }
                    }
                    if let Some(s) = search {
                        let _ = write!(q, "&search={}", seg(&s));
                    }
                    api.get(&q).await?
                }
                DeviceCmd::Show { id } => api.get(&format!("/devices/{}", seg(&id))).await?,
                DeviceCmd::Params { id } => {
                    let d = api.get(&format!("/devices/{}", seg(&id))).await?;
                    let rows: Vec<Value> = d["params"]
                        .as_object()
                        .map(|o| o.iter().map(|(k, v)| json!({"path": k, "value": v["v"], "type": v["t"]})).collect())
                        .unwrap_or_default();
                    Value::Array(rows)
                }
                DeviceCmd::SetParam { id, path, value, r#type } => {
                    api.put(&format!("/devices/{}/overrides/{}", seg(&id), seg(&path)), &typed(&r#type, &value)).await?
                }
                DeviceCmd::DelParam { id, path } => api.delete(&format!("/devices/{}/overrides/{}", seg(&id), seg(&path))).await?,
                DeviceCmd::Kick { id } => api.post(&format!("/devices/{}/kick", seg(&id)), &json!({})).await?,
                DeviceCmd::Reboot { id } => api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "reboot"})).await?,
                DeviceCmd::FactoryReset { id } => api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "factory_reset"})).await?,
                DeviceCmd::Readall { id } => api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "mode", "mode": "read_all"})).await?,
                DeviceCmd::Regular { id } => api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "mode", "mode": "regular"})).await?,
                DeviceCmd::Discover { id } => api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "discover"})).await?,
                DeviceCmd::Move { id, profile } => {
                    api.post(&format!("/devices/{}/action", seg(&id)), &json!({"action": "move", "profile_id": profile})).await?
                }
                DeviceCmd::Syslog { id } => api.get(&format!("/devices/{}/syslog", seg(&id))).await?,
                DeviceCmd::Debug { id, minutes, off } => {
                    let mins = (!off).then_some(minutes);
                    api.post(
                        &format!("/devices/{}/action", seg(&id)),
                        &json!({"action": "debug", "minutes": mins}),
                    )
                    .await?
                }
                DeviceCmd::SessionLog { id, limit } => {
                    api.get(&format!("/devices/{}/session-log?limit={limit}", seg(&id)))
                        .await?
                }
                DeviceCmd::AddObject { id, object, params, kick } => {
                    let map = parse_kv_pairs(&params)?;
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "add_object", "object": object, "params": map, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::DeleteObject { id, object, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "delete_object", "object": object, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::Operate { id, command, args, kick } => {
                    let map = parse_kv_pairs(&args)?;
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "operate", "command": command, "args": map, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::GetInstances { id, paths, first_level_only, kick } => {
                    let paths = if paths.is_empty() { vec!["Device.".to_owned()] } else { paths };
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "get_instances", "paths": paths, "first_level_only": first_level_only, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::GetAttributes { id, names, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "get_attributes", "names": names, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::SetAttributes { id, name, notification, access_list, kick } => {
                    let acl: Vec<String> = access_list
                        .as_deref()
                        .map(|s| s.split(',').filter(|x| !x.is_empty()).map(str::to_owned).collect())
                        .unwrap_or_default();
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({
                            "kind": "set_attributes",
                            "attrs": [{
                                "name": name,
                                "notification_change": notification.is_some(),
                                "notification": notification.unwrap_or(0),
                                "access_list_change": access_list.is_some(),
                                "access_list": acl,
                            }],
                            "kick": kick,
                        }),
                    )
                    .await?
                }
                DeviceCmd::Upload { id, file_type, delay_seconds, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "upload", "file_type": file_type, "delay_seconds": delay_seconds, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::ScheduleInform { id, delay_seconds, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "schedule_inform", "delay_seconds": delay_seconds, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::ChangeDuState { id, op, url, uuid, version, username, password, exec_env, kick } => {
                    let op_json = match op.to_ascii_lowercase().as_str() {
                        "install" => json!({"op": "install", "url": url, "uuid": uuid, "username": username, "password": password, "execution_env_ref": exec_env}),
                        "update" => json!({"op": "update", "uuid": uuid, "version": version, "url": url, "username": username, "password": password}),
                        "uninstall" => json!({"op": "uninstall", "url": url, "uuid": uuid, "version": version, "execution_env_ref": exec_env}),
                        other => bail!("unknown --op '{other}' (expected install, update, or uninstall)"),
                    };
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "change_du_state", "operations": [op_json], "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::SupportedProtocol { id, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "get_supported_protocol", "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::Subscribe { id, sub_id, notif_type, reference_list, persistent, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({
                            "kind": "subscribe",
                            "id": sub_id,
                            "notif_type": notif_type,
                            "reference_list": reference_list,
                            "persistent": persistent,
                            "kick": kick,
                        }),
                    )
                    .await?
                }
                DeviceCmd::Unsubscribe { id, sub_id, kick } => {
                    api.post(
                        &format!("/devices/{}/commands", seg(&id)),
                        &json!({"kind": "unsubscribe", "id": sub_id, "kick": kick}),
                    )
                    .await?
                }
                DeviceCmd::Commands { id, limit } => {
                    api.get(&format!("/devices/{}/commands?limit={limit}", seg(&id)))
                        .await?
                }
                DeviceCmd::Command { command_id } => {
                    api.get(&format!("/commands/{command_id}")).await?
                }
                DeviceCmd::Delete { id } => api.delete(&format!("/devices/{}", seg(&id))).await?,
            }
        }
        Cmd::Job(c) => match c {
            JobCmd::List { unit_type } => api.get(&format!("/unit-types/{unit_type}/jobs")).await?,
            JobCmd::Show { id } => api.get(&format!("/jobs/{id}")).await?,
            JobCmd::Create { unit_type, file } => api.post(&format!("/unit-types/{unit_type}/jobs"), &read_json(&file)?).await?,
            JobCmd::Start { id } => api.post(&format!("/jobs/{id}/status"), &json!({"status": "started"})).await?,
            JobCmd::Pause { id } => api.post(&format!("/jobs/{id}/status"), &json!({"status": "paused"})).await?,
            JobCmd::Finish { id } => api.post(&format!("/jobs/{id}/status"), &json!({"status": "completed"})).await?,
            JobCmd::Devices { id, status } => {
                let q = status.map(|s| format!("?status={s}")).unwrap_or_default();
                api.get(&format!("/jobs/{id}/devices{q}")).await?
            }
            JobCmd::RetryFailed { id } => api.post(&format!("/jobs/{id}/retry-failed"), &json!({})).await?,
            JobCmd::Delete { id } => api.delete(&format!("/jobs/{id}")).await?,
        },
        Cmd::File(c) => match c {
            FileCmd::List { unit_type } => api.get(&format!("/unit-types/{unit_type}/files")).await?,
            FileCmd::Upload { unit_type, path, name, kind, version } => {
                let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
                let name = name.unwrap_or_else(|| path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default());
                let mut q = format!("?name={}&kind={kind}", seg(&name));
                if let Some(v) = version {
                    let _ = write!(q, "&version={}", seg(&v));
                }
                api.send(api.req(reqwest::Method::POST, &format!("/unit-types/{unit_type}/files{q}")).body(bytes)).await?
            }
            FileCmd::Download { id, out } => {
                let resp = api.req(reqwest::Method::GET, &format!("/files/{id}")).send().await?;
                if !resp.status().is_success() {
                    bail!("{}", resp.status());
                }
                let bytes = resp.bytes().await?;
                std::fs::write(&out, &bytes)?;
                json!({"written": out.display().to_string(), "bytes": bytes.len()})
            }
            FileCmd::Delete { id } => api.delete(&format!("/files/{id}")).await?,
        },
        Cmd::Syslog(SyslogCmd::Search { unit_type, device, contains, max_severity, event, limit }) => {
            let mut q = format!("/syslog?limit={limit}");
            if let Some(v) = unit_type {
                let _ = write!(q, "&unit_type={v}");
            }
            if let Some(v) = device {
                let _ = write!(q, "&device_id={}", seg(&v));
            }
            if let Some(v) = contains {
                let _ = write!(q, "&contains={}", seg(&v));
            }
            if let Some(v) = max_severity {
                let _ = write!(q, "&max_severity={v}");
            }
            if let Some(v) = event {
                let _ = write!(q, "&event_no={v}");
            }
            api.get(&q).await?
        }
        Cmd::Event(c) => def(&api, "syslog-events", c).await?,
        Cmd::Heartbeat(c) => def(&api, "heartbeats", c).await?,
        Cmd::Trigger(c) => def(&api, "triggers", c).await?,
        Cmd::User(c) => match c {
            UserCmd::List => api.get("/users").await?,
            UserCmd::Create { username, password, role, provider, oidc_subject } => {
                let oidc = oidc_subject.map(|subject| json!({"provider": provider, "subject": subject}));
                api.post("/users", &json!({"username": username, "password": password, "role": role, "oidc": oidc})).await?
            }
            UserCmd::SetSubject { id, provider, oidc_subject } => {
                let body = json!({"provider": provider, "subject": oidc_subject});
                api.send(api.req(reqwest::Method::PUT, &format!("/users/{id}/oidc-identity")).json(&body)).await?
            }
            UserCmd::UnsetSubject { id } => api.delete(&format!("/users/{id}/oidc-identity")).await?,
            UserCmd::Delete { id } => api.delete(&format!("/users/{id}")).await?,
            UserCmd::Perms { id } => api.get(&format!("/users/{id}/permissions")).await?,
            UserCmd::Grant { id, unit_type, profile } => {
                api.post(&format!("/users/{id}/permissions"), &json!({"unit_type_id": unit_type, "profile_id": profile})).await?
            }
            UserCmd::Revoke { id, permission } => api.delete(&format!("/users/{id}/permissions/{permission}")).await?,
        },
        Cmd::Token(c) => match c {
            TokenCmd::List => api.get("/tokens").await?,
            TokenCmd::Create { name, days, raw } => {
                let v = api.post("/tokens", &json!({"name": name, "days": days})).await?;
                if raw {
                    return Ok(v["token"].as_str().unwrap_or_default().to_owned());
                }
                v
            }
            TokenCmd::Delete { id } => api.delete(&format!("/tokens/{id}")).await?,
        },
    };
    Ok(render(&v, cli.json))
}

async fn def(api: &Api, kind: &str, c: DefCmd) -> anyhow::Result<Value> {
    match c {
        DefCmd::List { unit_type } => api.get(&format!("/unit-types/{unit_type}/{kind}")).await,
        DefCmd::Create { unit_type, file } => {
            api.post(
                &format!("/unit-types/{unit_type}/{kind}"),
                &read_json(&file)?,
            )
            .await
        }
        DefCmd::Delete { unit_type, id } => {
            api.delete(&format!("/unit-types/{unit_type}/{kind}/{id}"))
                .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `user create --password` shares its name with the global Basic auth password: neither
    /// may stand in for the other.
    #[test]
    fn credentials_are_not_global_flags() {
        let parse = |args: &[&str]| Cli::try_parse_from(["ferroacs"].iter().chain(args));
        // Only `login` and `user create` take a password.
        for gone in [
            &["--user", "admin", "status"][..],
            &["status", "--password", "x"],
        ] {
            assert!(parse(gone).is_err(), "{gone:?}");
        }
        let Cmd::User(UserCmd::Create { password, .. }) =
            parse(&["user", "create", "bob", "--password", "bobs-pw"])
                .unwrap()
                .cmd
        else {
            panic!("user create");
        };
        assert_eq!(password.as_deref(), Some("bobs-pw"));
        // Whether a password is needed depends on the server.
        assert!(parse(&["user", "create", "bob"]).is_ok());
        assert!(parse(&["user", "create", "bob", "--provider", "p"]).is_err());
    }

    #[test]
    fn segments_and_tables() {
        assert_eq!(seg("os::00D09E-SN 1"), "os%3A%3A00D09E-SN%201");
        let t = render(
            &json!([{"id": 1, "name": "a"}, {"id": 22, "name": "bb"}]),
            false,
        );
        assert_eq!(t.lines().count(), 3);
        assert!(t.starts_with("id"));
        assert_eq!(render(&json!([]), false), "(none)");
        Cli::try_parse_from([
            "ferroacs",
            "device",
            "set-param",
            "x",
            "Device.A.B",
            "1",
            "--type",
            "unsignedInt",
        ])
        .unwrap();
    }
}
