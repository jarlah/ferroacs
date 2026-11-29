//! `ferroacs login` and `logout` (design/OIDC.md §5). The server says how people sign in:
//! with a password, which is traded for an expiring token, or at an identity provider.

use std::path::Path;

use anyhow::{Context as _, bail};
use ferroacs_model::api::{AuthConfig, CliProvider};
use reqwest::{Method, StatusCode};
use serde_json::{Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::credentials::{self, Login, OidcLogin, PasswordLogin};
use crate::idp::{self, Metadata, Tokens, printable};
use crate::loopback::{self, Expected};
use crate::terminal::Terminal;
use crate::{Api, Auth, LoginArgs};

/// An access token this close to its end is replaced before it is used.
const REFRESH_MARGIN: time::Duration = time::Duration::seconds(60);

/// Revokes a stored login where it was issued. `Ok(false)`: there is no way to, so it ends
/// when it expires.
async fn end_login(api: &mut Api, login: &Login) -> anyhow::Result<bool> {
    match login {
        Login::Password(login) => {
            api.auth = Auth::Stored(login.token.clone());
            api.post("/logout", &json!({})).await?;
        }
        Login::Oidc(login) => {
            let (Some(endpoint), Some(token)) = (&login.revocation_endpoint, &login.refresh_token)
            else {
                return Ok(false);
            };
            idp::revoke(&idp::client()?, endpoint, &login.client_id, token).await?;
        }
    }
    Ok(true)
}

/// Whether ending `old` could end `new` with it. A provider may keep both in one session, as
/// Keycloak does for sign-ins from the same browser session, and revoking either token then
/// ends that session.
fn may_share_a_session(old: &Login, new: &Login) -> bool {
    match (old, new) {
        (Login::Oidc(old), Login::Oidc(new)) => {
            old.token_endpoint == new.token_endpoint && old.client_id == new.client_id
        }
        _ => false,
    }
}

/// Stores `login` and revokes the one it replaces, where that is safe. A login that is not
/// revoked is forgotten: its tokens are gone from this machine.
async fn replace_login(
    api: &mut Api,
    path: &Path,
    login: Login,
    terminal: &dyn Terminal,
) -> anyhow::Result<()> {
    let previous = {
        let locked = credentials::lock(path).await?;
        let previous = locked.get(&api.base)?;
        locked.set(&api.base, Some(login.clone()))?;
        previous
    };
    if let Some(previous) = previous
        && !may_share_a_session(&previous, &login)
        && let Err(e) = end_login(api, &previous).await
    {
        terminal.show(&format!(
            "warning: the previous login was not revoked: {e:#}"
        ));
    }
    Ok(())
}

/// How people sign in at the server. One that predates the question takes a password.
pub async fn auth_config(api: &Api) -> anyhow::Result<AuthConfig> {
    let response = api
        .req(Method::GET, "/auth/config")
        .send()
        .await
        .context("request failed")?;
    match response.status() {
        StatusCode::NOT_FOUND => Ok(AuthConfig {
            oidc: false,
            providers: Vec::new(),
        }),
        status if status.is_success() => response
            .json()
            .await
            .context("the server's answer is not an authentication configuration"),
        status => bail!("{status}: cannot ask the server how to sign in"),
    }
}

pub async fn log_in(
    api: &mut Api,
    path: &Path,
    args: LoginArgs,
    terminal: &dyn Terminal,
) -> anyhow::Result<String> {
    // Fails on an unreadable file before a token is issued that could not be stored.
    credentials::get(path, &api.base)?;
    api.auth = Auth::None;
    let config = auth_config(api).await?;
    if config.oidc {
        if args.username.is_some() {
            bail!(
                "{} signs people in through an identity provider: leave out --username; scripts use an API token",
                api.base
            );
        }
        oidc_login(api, path, &config.providers, &args, terminal).await
    } else {
        if args.provider.is_some() || args.device || args.no_browser {
            bail!(
                "{} does not use OIDC: sign in with a username and password, without --provider, --device or --no-browser",
                api.base
            );
        }
        password_login(api, path, args, terminal).await
    }
}

async fn password_login(
    api: &mut Api,
    path: &Path,
    args: LoginArgs,
    terminal: &dyn Terminal,
) -> anyhow::Result<String> {
    let username = match args.username {
        Some(u) => u,
        None => terminal
            .ask("Username: ")?
            .context("no username given, and no terminal to ask on: pass --username")?,
    };
    let password = password(terminal)?;
    let body = json!({"username": username, "password": password});
    let request = api.req(Method::POST, "/login/token").json(&body);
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
    let login = PasswordLogin {
        username: username.clone(),
        token: field("token")?,
        expires_at: field("expires_at")?,
    };
    let expires_at = login.expires_at.clone();
    replace_login(api, path, Login::Password(login), terminal).await?;
    Ok(format!(
        "logged in to {} as {username} until {expires_at}",
        api.base
    ))
}

/// The password: typed on a terminal, otherwise what is piped in.
pub fn password(terminal: &dyn Terminal) -> anyhow::Result<String> {
    if let Some(input) = terminal.piped_input()? {
        // Without the line ending that `echo` or a file adds.
        let line = input.strip_suffix('\n').unwrap_or(&input);
        let password = line.strip_suffix('\r').unwrap_or(line);
        if password.is_empty() {
            bail!("no password on standard input");
        }
        return Ok(password.to_owned());
    }
    terminal
        .ask_secret("Password: ")?
        .context("no terminal to ask for the password on: pipe it in")
}

/// The provider to sign in with: the one asked for, the only one, or the person's choice.
fn choose<'a>(
    providers: &'a [CliProvider],
    wanted: Option<&str>,
    terminal: &dyn Terminal,
) -> anyhow::Result<&'a CliProvider> {
    let ids = || {
        providers
            .iter()
            .map(|p| p.id.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let find = |id: &str| {
        providers
            .iter()
            .find(|p| p.id.as_str() == id)
            .with_context(|| {
                format!(
                    "unknown provider {:?} (available: {})",
                    printable(id),
                    ids()
                )
            })
    };
    match (wanted, providers) {
        (_, []) => bail!(
            "this server has no provider for `ferroacs login`; use an API token (--token or FERROACS_TOKEN)"
        ),
        (Some(id), _) => find(id),
        (None, [only]) => Ok(only),
        (None, _) => {
            let list: Vec<String> = providers
                .iter()
                .map(|p| format!("  {}  {}", p.id, printable(&p.display_name)))
                .collect();
            terminal.show(&format!("Identity providers:\n{}", list.join("\n")));
            match terminal.ask("Provider: ")? {
                Some(answer) => find(&answer),
                None => bail!("pass --provider with one of: {}", ids()),
            }
        }
    }
}

/// The authorization code flow with the redirect to this machine; `None` if that cannot be
/// done and the device grant should be used instead.
async fn loopback_flow(
    http: &reqwest::Client,
    metadata: &Metadata,
    provider: &CliProvider,
    no_browser: bool,
    terminal: &dyn Terminal,
) -> anyhow::Result<Option<Tokens>> {
    let device = metadata.device_authorization_endpoint.is_some();
    if metadata.authorization_endpoint.is_none() && device {
        return Ok(None);
    }
    let listener = match loopback::bind().await {
        Ok(listener) => listener,
        Err(e) if device => {
            terminal.show(&format!("cannot listen on 127.0.0.1: {e}"));
            return Ok(None);
        }
        Err(e) => return Err(e).context("cannot listen on 127.0.0.1"),
    };
    let (state, verifier) = (idp::random_value(), idp::random_value());
    let redirect_uri = listener.redirect_uri.clone();
    let url = idp::authorization_url(metadata, provider, &redirect_uri, &state, &verifier)?;
    if no_browser {
        terminal.show(&format!("To sign in, open:\n{url}"));
    } else if terminal.open_browser(&url) {
        terminal.show(&format!(
            "Waiting for the sign-in in your browser. If it did not open, go to:\n{url}"
        ));
    } else if device {
        return Ok(None);
    } else {
        terminal.show(&format!(
            "No browser could be opened. To sign in, open on this machine:\n{url}"
        ));
    }
    let expected = Expected {
        state,
        issuer: provider.issuer.clone(),
        issuer_required: metadata.authorization_response_iss_parameter_supported,
    };
    let code = listener.code(&expected).await?;
    idp::exchange_code(http, metadata, provider, &code, &redirect_uri, &verifier)
        .await
        .map(Some)
}

async fn device_flow(
    http: &reqwest::Client,
    metadata: &Metadata,
    provider: &CliProvider,
    terminal: &dyn Terminal,
) -> anyhow::Result<Tokens> {
    let device = idp::start_device(http, metadata, provider).await?;
    let mut message = format!(
        "To sign in, open {} and enter the code {}",
        printable(&device.verification_uri),
        printable(&device.user_code)
    );
    if let Some(complete) = &device.verification_uri_complete {
        message.push_str("\nor open ");
        message.push_str(&printable(complete));
    }
    terminal.show(&message);
    idp::poll_device(http, metadata, provider, &device).await
}

/// When an access token with this lifetime expires.
fn expiry(tokens: &Tokens) -> anyhow::Result<String> {
    let lifetime = time::Duration::try_from(tokens.lifetime())?;
    Ok((OffsetDateTime::now_utc() + lifetime).format(&Rfc3339)?)
}

/// The ferroacs user the access token signs in as.
async fn signed_in_user(api: &mut Api, access_token: &str) -> anyhow::Result<String> {
    api.auth = Auth::Given(access_token.to_owned());
    let user = api.get("/whoami").await?;
    user["username"]
        .as_str()
        .map(printable)
        .context("the server sent no username")
}

async fn oidc_login(
    api: &mut Api,
    path: &Path,
    providers: &[CliProvider],
    args: &LoginArgs,
    terminal: &dyn Terminal,
) -> anyhow::Result<String> {
    let provider = choose(providers, args.provider.as_deref(), terminal)?;
    let http = idp::client()?;
    let metadata = idp::discover(&http, provider).await?;
    let tokens = if args.device {
        None
    } else {
        loopback_flow(&http, &metadata, provider, args.no_browser, terminal).await?
    };
    let tokens = match tokens {
        Some(tokens) => tokens,
        None => device_flow(&http, &metadata, provider, terminal).await?,
    };
    let mut login = OidcLogin {
        provider_id: provider.id.to_string(),
        username: String::new(),
        client_id: provider.cli.client_id.clone(),
        token_endpoint: metadata.token_endpoint.clone(),
        revocation_endpoint: metadata.revocation_endpoint.clone(),
        expires_at: expiry(&tokens)?,
        access_token: tokens.access_token,
        refresh_token: tokens.refresh_token,
    };
    // Signing in at the provider does not mean ferroacs lets the person in. A refused login
    // is not revoked: that could end one that is in use (see `may_share_a_session`).
    login.username = signed_in_user(api, &login.access_token)
        .await
        .with_context(|| format!("{} did not accept the login", api.base))?;
    let mut out = format!(
        "logged in to {} as {} through {}",
        api.base,
        login.username,
        printable(&provider.display_name)
    );
    if login.refresh_token.is_none() {
        out = format!(
            "{out} until {} (the provider gave no refresh token; its scopes usually need offline_access)",
            login.expires_at
        );
    }
    replace_login(api, path, Login::Oidc(login), terminal).await?;
    Ok(out)
}

/// Whether the access token still has `margin` left.
fn lasts(login: &OidcLogin, margin: time::Duration) -> bool {
    OffsetDateTime::parse(&login.expires_at, &Rfc3339)
        .is_ok_and(|end| end - OffsetDateTime::now_utc() > margin)
}

/// The token to send with a stored login, refreshed first if it is about to expire.
pub async fn stored_token(path: &Path, url: &str) -> anyhow::Result<Option<String>> {
    match credentials::get(path, url)? {
        None => return Ok(None),
        Some(Login::Password(login)) => return Ok(Some(login.token)),
        Some(Login::Oidc(login)) if lasts(&login, REFRESH_MARGIN) => {
            return Ok(Some(login.access_token));
        }
        Some(Login::Oidc(_)) => {}
    }
    let locked = credentials::lock(path).await?;
    // Read again: another command may have refreshed while this one waited.
    let mut login = match locked.get(url)? {
        None => return Ok(None),
        Some(Login::Password(login)) => return Ok(Some(login.token)),
        Some(Login::Oidc(login)) => login,
    };
    if lasts(&login, REFRESH_MARGIN) {
        return Ok(Some(login.access_token));
    }
    let again = "run `ferroacs login` again";
    let Some(refresh_token) = &login.refresh_token else {
        if lasts(&login, time::Duration::ZERO) {
            return Ok(Some(login.access_token));
        }
        bail!("the login to {url} has expired; {again}");
    };
    let tokens = idp::refresh(
        &idp::client()?,
        &login.token_endpoint,
        &login.client_id,
        refresh_token,
    )
    .await
    .with_context(|| format!("cannot refresh the login to {url}; {again}"))?;
    login.expires_at = expiry(&tokens)?;
    login.access_token = tokens.access_token;
    // Without a new one, the old one stays good.
    if tokens.refresh_token.is_some() {
        login.refresh_token = tokens.refresh_token;
    }
    let access_token = login.access_token.clone();
    locked.set(url, Some(Login::Oidc(login)))?;
    Ok(Some(access_token))
}

pub async fn log_out(api: &mut Api, path: &Path) -> anyhow::Result<String> {
    // Forgotten here whatever happens to the revocation.
    let login = {
        let locked = credentials::lock(path).await?;
        let Some(login) = locked.get(&api.base)? else {
            return Ok(format!("not logged in to {}", api.base));
        };
        locked.set(&api.base, None)?;
        login
    };
    let revoked = end_login(api, &login).await.with_context(|| {
        let until = match &login {
            Login::Password(p) => format!("; it expires at {}", p.expires_at),
            Login::Oidc(_) => String::new(),
        };
        format!("the stored login was removed, but it was not revoked{until}")
    })?;
    Ok(if revoked {
        format!("logged out of {}", api.base)
    } else {
        format!(
            "logged out of {}: the stored login was removed, but the provider offers no way to revoke it",
            api.base
        )
    })
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use ferroacs_model::api::PublicClient;

    use super::*;

    /// Answers every question with `answer`.
    struct Scripted {
        answer: Option<&'static str>,
        piped: Option<&'static str>,
        shown: Mutex<String>,
    }

    impl Terminal for Scripted {
        fn show(&self, message: &str) {
            self.shown.lock().expect("lock").push_str(message);
        }
        fn ask(&self, _: &str) -> std::io::Result<Option<String>> {
            Ok(self.answer.map(str::to_owned))
        }
        fn ask_secret(&self, prompt: &str) -> std::io::Result<Option<String>> {
            self.ask(prompt)
        }
        fn piped_input(&self) -> std::io::Result<Option<String>> {
            Ok(self.piped.map(str::to_owned))
        }
        fn open_browser(&self, _: &str) -> bool {
            false
        }
    }

    #[test]
    fn the_password_is_piped_in_or_typed() {
        let read = |piped, typed| {
            let terminal = Scripted {
                answer: typed,
                piped,
                shown: Mutex::default(),
            };
            password(&terminal).map_err(|e| e.to_string())
        };
        // Piped input loses only its line ending.
        for (input, expected) in [
            ("secret", "secret"),
            ("secret\n", "secret"),
            ("secret\r\n", "secret"),
            (" two words \n", " two words "),
            ("ends in a newline\n\n", "ends in a newline\n"),
        ] {
            let password = read(Some(input), None);
            assert_eq!(password.as_deref(), Ok(expected), "{input:?}");
        }
        for empty in ["", "\n", "\r\n"] {
            let error = read(Some(empty), Some("typed")).expect_err("empty");
            assert!(error.contains("no password"), "{error}");
        }
        assert_eq!(read(None, Some("typed")).as_deref(), Ok("typed"));
        let error = read(None, None).expect_err("nobody to ask");
        assert!(error.contains("pipe it in"), "{error}");
    }

    fn provider(id: &str) -> CliProvider {
        CliProvider {
            id: id.parse().expect("id"),
            display_name: format!("{id} login"),
            issuer: format!("https://{id}.example.com"),
            cli: PublicClient {
                client_id: "cli".into(),
                scopes: vec!["openid".into()],
            },
            audience: None,
        }
    }

    #[test]
    fn the_provider_is_given_obvious_or_asked_for() {
        let both = [provider("staff"), provider("partners")];
        let pick = |providers: &[CliProvider], wanted, answer| {
            let terminal = Scripted {
                answer,
                piped: None,
                shown: Mutex::default(),
            };
            choose(providers, wanted, &terminal)
                .map(|p| p.id.to_string())
                .map_err(|e| e.to_string())
        };
        assert_eq!(pick(&both[..1], None, None).as_deref(), Ok("staff"));
        assert_eq!(
            pick(&both, Some("partners"), None).as_deref(),
            Ok("partners")
        );
        assert_eq!(
            pick(&both, None, Some("partners")).as_deref(),
            Ok("partners")
        );
        let nobody = pick(&both, None, None).expect_err("nobody to ask");
        assert!(nobody.contains("--provider") && nobody.contains("staff, partners"));
        for unknown in [
            pick(&both, Some("other"), None),
            pick(&both, None, Some("x")),
            pick(&both[..1], Some("partners"), None),
        ] {
            assert!(unknown.expect_err("unknown").contains("unknown provider"));
        }
        let none = pick(&[], Some("staff"), None).expect_err("none");
        assert!(none.contains("API token"), "{none}");
    }
}
