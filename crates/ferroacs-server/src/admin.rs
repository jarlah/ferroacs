//! `ferroacs-server user …` and `token …`: administration straight against the database, for
//! bootstrap and recovery (design/OIDC.md §3). Needs access to the host, not a login.

use std::fmt::Write as _;

use clap::Subcommand;
use ferroacs_model::ids::{OidcSubject, ProviderId, Username};
use ferroacs_storage::users::{self, NewUser, OidcIdentity, Role, User};
use sqlx::PgPool;
use time::OffsetDateTime;

use crate::config::Config;

/// Longest token lifetime when `[oidc]` sets no limit.
const MAX_TOKEN_DAYS: u32 = 36_500;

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
    /// Create a user without a password.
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
    /// Link or relink a user to an IdP subject.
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

/// The identity for `subject`; the provider may be omitted when there is only one.
fn identity(
    config: &Config,
    provider: Option<ProviderId>,
    subject: OidcSubject,
) -> anyhow::Result<OidcIdentity> {
    let Some(oidc) = &config.oidc else {
        anyhow::bail!("--oidc-subject needs OIDC providers in the configuration ([oidc])");
    };
    let configured = || {
        oidc.providers
            .keys()
            .map(ProviderId::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let only = oidc
        .providers
        .keys()
        .next()
        .filter(|_| oidc.providers.len() == 1);
    let Some(id) = provider.or_else(|| only.cloned()) else {
        anyhow::bail!(
            "several providers are configured, choose one with --provider ({})",
            configured()
        );
    };
    oidc.identity(&id, subject)
        .ok_or_else(|| anyhow::anyhow!("unknown provider {id} (configured: {})", configured()))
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
            users::create_token(pool, user.id, &name, &secret, Some(expires_at)).await?;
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
                .map(|s| identity(config, provider, s))
                .transpose()?;
            users::insert(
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
            let identity = identity(config, provider, oidc_subject)?;
            let user = find(pool, &username).await?;
            users::set_identity(pool, user.id, Some(&identity)).await?;
            Ok(format!(
                "linked {username} to subject {} at {}",
                identity.subject, identity.issuer
            ))
        }
        UserCommand::List => list(config, pool).await,
    }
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
}
