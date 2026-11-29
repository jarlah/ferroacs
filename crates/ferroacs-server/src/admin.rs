//! `ferroacs-server user …` and `token …`: administration straight against the database, for
//! bootstrap and recovery (design/OIDC.md §3). Needs access to the host, not a login.

use std::fmt::Write as _;

use clap::Subcommand;
use ferroacs_model::ids::{OidcSubject, ProviderId, UserId, Username};
use ferroacs_storage::users::{self, Authority, NewUser, OidcIdentity, Revoked, Role, User};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::api::MAX_TOKEN_DAYS;
use crate::config::Config;

#[derive(Debug, Subcommand)]
pub enum AdminCommand {
    /// Manage users directly in the database.
    #[command(subcommand)]
    User(UserCommand),
    /// Manage API tokens directly in the database.
    #[command(subcommand)]
    Token(TokenCommand),
}

#[derive(Debug, Subcommand)]
pub enum UserCommand {
    /// Create a user without a password. Until OIDC login is active, such a user cannot sign
    /// in to the UI.
    Create {
        #[arg(long)]
        username: Username,
        /// admin, operator or read_only.
        #[arg(long)]
        role: Role,
        #[arg(long, default_value = "")]
        full_name: String,
        /// OIDC provider of `--oidc-subject`; optional when only one is configured.
        #[arg(long, requires = "oidc_subject")]
        provider: Option<ProviderId>,
        /// Link the user to this subject at the provider.
        #[arg(long)]
        oidc_subject: Option<OidcSubject>,
    },
    /// Change a user's role.
    SetRole {
        #[arg(long)]
        username: Username,
        /// admin, operator or read_only.
        #[arg(long)]
        role: Role,
    },
    /// Link or relink a user to an IdP subject. Relinking deletes the user's sessions and API
    /// tokens.
    SetSubject {
        #[arg(long)]
        username: Username,
        /// OIDC provider of the subject; optional when only one is configured.
        #[arg(long)]
        provider: Option<ProviderId>,
        #[arg(long)]
        oidc_subject: OidcSubject,
    },
    /// List users.
    List,
}

#[derive(Debug, Subcommand)]
pub enum TokenCommand {
    /// Create an API token for a user and print it.
    Create {
        #[arg(long)]
        username: Username,
        #[arg(long, default_value = "recovery")]
        name: String,
        /// Lifetime such as `1d`, `12h` or `30m`; at most `oidc.api_token_max_days`.
        #[arg(long, value_parser = parse_lifetime)]
        expires: time::Duration,
    },
}

/// A positive `<n>d`, `<n>h` or `<n>m`.
fn parse_lifetime(s: &str) -> Result<time::Duration, String> {
    let error = || format!("{s:?} is not a lifetime such as 1d, 12h or 30m");
    let (unit_at, unit) = s.char_indices().last().ok_or_else(error)?;
    let seconds: i64 = match unit {
        'd' => 86_400,
        'h' => 3_600,
        'm' => 60,
        _ => return Err(error()),
    };
    s[..unit_at]
        .parse::<u32>()
        .ok()
        .filter(|n| *n > 0)
        .and_then(|n| i64::from(n).checked_mul(seconds))
        .map(time::Duration::seconds)
        .ok_or_else(error)
}

/// The identity for `subject` in the configured providers.
fn identity(
    config: &Config,
    provider: Option<&ProviderId>,
    subject: OidcSubject,
) -> anyhow::Result<OidcIdentity> {
    let Some(oidc) = &config.oidc else {
        anyhow::bail!("--oidc-subject needs OIDC providers in the configuration ([oidc])");
    };
    oidc.identity(provider, subject)
        .map_err(|e| anyhow::anyhow!("--provider: {e}"))
}

async fn find(pool: &PgPool, username: &Username) -> anyhow::Result<User> {
    users::by_username(pool, username.as_str())
        .await?
        .map(|(user, _)| user)
        .ok_or_else(|| anyhow::anyhow!("user {username} not found"))
}

/// Runs a subcommand and returns what to print.
pub async fn run(config: &Config, pool: &PgPool, command: AdminCommand) -> anyhow::Result<String> {
    match command {
        AdminCommand::User(c) => user(config, pool, c).await,
        AdminCommand::Token(TokenCommand::Create {
            username,
            name,
            expires,
        }) => {
            let max_days = config
                .oidc
                .as_ref()
                .map_or(MAX_TOKEN_DAYS, |o| o.api_token_max_days);
            anyhow::ensure!(
                expires <= time::Duration::days(i64::from(max_days)),
                "--expires must be at most {max_days}d"
            );
            let user = find(pool, &username).await?;
            let secret = crate::api::new_token_secret();
            let expires_at = OffsetDateTime::now_utc() + expires;
            users::create_token(
                pool,
                user.id,
                &name,
                &secret,
                Some(expires_at),
                &Authority::Standing,
            )
            .await?;
            tracing::info!(user = %username, token = %name, %expires_at, "API token created");
            Ok(secret)
        }
    }
}

async fn user(config: &Config, pool: &PgPool, command: UserCommand) -> anyhow::Result<String> {
    match command {
        UserCommand::Create {
            username,
            role,
            full_name,
            provider,
            oidc_subject,
        } => {
            let identity = oidc_subject
                .map(|s| identity(config, provider.as_ref(), s))
                .transpose()?;
            let first_user = users::count(pool).await? == 0;
            let id = users::insert(
                pool,
                NewUser {
                    username: &username,
                    full_name: &full_name,
                    password_hash: None,
                    role,
                    identity: identity.as_ref(),
                },
            )
            .await?;
            let has_admin = users::list(pool)
                .await?
                .iter()
                .any(|u| u.role == Role::Admin);
            warn_no_password(id, &username, &full_name, role, has_admin);
            if first_user {
                tracing::warn!(
                    "the database now has a user, so FERROACS_ADMIN_PASSWORD will no longer create `admin`"
                );
            }
            Ok(format!("created user {username} ({})", role.as_str()))
        }
        UserCommand::SetRole { username, role } => {
            let user = find(pool, &username).await?;
            users::update(pool, user.id, &user.full_name, role, None).await?;
            Ok(format!("{username} is now {}", role.as_str()))
        }
        UserCommand::SetSubject {
            username,
            provider,
            oidc_subject,
        } => {
            let identity = identity(config, provider.as_ref(), oidc_subject)?;
            let user = find(pool, &username).await?;
            let revoked = users::set_identity(pool, user.id, Some(&identity)).await?;
            let mut out = format!(
                "linked {username} to subject {} at {}",
                identity.subject, identity.issuer
            );
            if revoked != Revoked::default() {
                let _ = write!(
                    out,
                    "; revoked {} sessions and {} API tokens",
                    revoked.sessions, revoked.api_tokens
                );
            }
            Ok(out)
        }
        UserCommand::List => list(config, pool).await,
    }
}

/// Only while OIDC login does not exist yet (design/OIDC.md §11): phase 2 removes this.
fn warn_no_password(id: UserId, username: &Username, full_name: &str, role: Role, has_admin: bool) {
    tracing::warn!(
        "{username} has no password and OIDC login is not active yet, so they cannot sign in to the UI. {}",
        password_advice(id, username, full_name, role, has_admin)
    );
}

/// How to give a new user a password through the API, which takes an admin.
fn password_advice(
    id: UserId,
    username: &Username,
    full_name: &str,
    role: Role,
    has_admin: bool,
) -> String {
    // Without any admin, the new user has to become one: nobody else can set the password.
    let (first, admin, role) = if has_admin {
        (String::new(), "<admin>".to_owned(), role)
    } else {
        (
            format!(
                "there is no admin yet, so first make one: `ferroacs-server user set-role --username {username} --role admin`. Then "
            ),
            username.to_string(),
            Role::Admin,
        )
    };
    // The update replaces the name and role, so it repeats the ones to keep.
    let body = serde_json::json!({
        "username": username,
        "full_name": full_name,
        "role": role,
        "password": "<at least 8 characters>",
    });
    format!(
        "To set a password, {first}get an admin's token (`ferroacs-server token create --username {admin} --expires 1d`) and send {body} to PUT /api/v1/users/{id}."
    )
}

async fn list(config: &Config, pool: &PgPool) -> anyhow::Result<String> {
    let providers = config
        .oidc
        .as_ref()
        .map(crate::oidc::OidcConfig::provider_infos)
        .unwrap_or_default();
    let header = ["ID", "USERNAME", "ROLE", "PROVIDER", "SUBJECT", "FULL NAME"].map(String::from);
    let mut rows = vec![header];
    for (user, identity) in users::list_with_identities(pool).await? {
        // An issuer no provider is configured for is shown as it is.
        let (provider, subject) = identity.map_or_else(
            || ("-".to_owned(), "-".to_owned()),
            |i| {
                let provider = providers
                    .iter()
                    .find(|p| p.issuer == i.issuer)
                    .map_or(i.issuer, |p| p.id.to_string());
                (provider, i.subject.to_string())
            },
        );
        rows.push([
            user.id.to_string(),
            user.username.to_string(),
            user.role.as_str().to_owned(),
            provider,
            subject,
            user.full_name,
        ]);
    }
    let mut widths = [0; 6];
    for row in &rows {
        for (w, cell) in widths.iter_mut().zip(row) {
            *w = (*w).max(cell.chars().count());
        }
    }
    let mut out = String::new();
    for row in rows {
        let mut line = String::new();
        for (cell, width) in row.iter().zip(widths) {
            let _ = write!(line, "{cell:<width$}  ");
        }
        let _ = writeln!(out, "{}", line.trim_end());
    }
    Ok(out.trim_end().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lifetimes() {
        assert_eq!(parse_lifetime("1d"), Ok(time::Duration::days(1)));
        assert_eq!(parse_lifetime("12h"), Ok(time::Duration::hours(12)));
        assert_eq!(parse_lifetime("30m"), Ok(time::Duration::minutes(30)));
        for bad in ["", "d", "1", "0d", "-1d", "1w", "1.5h", "1dd", "1 d", "1æ"] {
            assert!(parse_lifetime(bad).is_err(), "{bad}");
        }
    }

    fn advice(role: Role, has_admin: bool) -> String {
        let bob = Username::try_from("bob").expect("username");
        password_advice(UserId(7), &bob, "Bob B", role, has_admin)
    }

    #[test]
    fn password_advice_uses_an_existing_admin() {
        let advice = advice(Role::Operator, true);
        assert!(!advice.contains("set-role"), "{advice}");
        assert!(advice.contains("--username <admin>"), "{advice}");
        assert!(advice.contains("PUT /api/v1/users/7."), "{advice}");
        // The body keeps what the update would otherwise replace.
        for part in [
            r#""username":"bob""#,
            r#""full_name":"Bob B""#,
            r#""role":"operator""#,
        ] {
            assert!(advice.contains(part), "{advice}");
        }
    }

    #[test]
    fn password_advice_makes_an_admin_first_when_there_is_none() {
        let advice = advice(Role::Operator, false);
        assert!(
            advice.contains("user set-role --username bob --role admin"),
            "{advice}"
        );
        assert!(advice.contains("token create --username bob "), "{advice}");
        assert!(advice.contains(r#""role":"admin""#), "{advice}");
    }
}
