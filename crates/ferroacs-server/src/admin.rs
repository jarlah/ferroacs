//! `ferroacs-server user …` and `token …`: administration straight against the database, for
//! bootstrap and recovery (design/OIDC.md §3). Needs access to the host, not a login.

use std::fmt::Write as _;

use clap::Subcommand;
use ferroacs_model::ids::{OidcSubject, ProviderId, Username};
use ferroacs_storage::users::{self, Authority, NewUser, OidcIdentity, Revoked, Role, User};
use sqlx::PgPool;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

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
    /// Create a user without a password, who signs in through OIDC (`[oidc]`).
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
    /// List a user's UI sessions, or end them all.
    Sessions {
        #[arg(long)]
        username: Username,
        /// End every one of them. API tokens are left alone.
        #[arg(long)]
        revoke_all: bool,
    },
    /// List a user's API tokens, or delete them all.
    Tokens {
        #[arg(long)]
        username: Username,
        /// Delete every one of them. UI sessions are left alone.
        #[arg(long)]
        revoke_all: bool,
    },
    /// End all of a user's UI sessions and delete all their API tokens, at once. They can
    /// still sign in again.
    RevokeAccess {
        #[arg(long)]
        username: Username,
    },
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
            if config.oidc.is_none() {
                warn_cannot_sign_in(&username, first_user);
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
        UserCommand::Sessions {
            username,
            revoke_all,
        } => {
            let user = find(pool, &username).await?;
            if revoke_all {
                let revoked = users::revoke_sessions(pool, user.id).await?;
                tracing::info!(user = %username, revoked, "UI sessions revoked");
                Ok(format!("revoked {revoked} sessions of {username}"))
            } else {
                sessions(pool, &user).await
            }
        }
        UserCommand::Tokens {
            username,
            revoke_all,
        } => {
            let user = find(pool, &username).await?;
            if revoke_all {
                let revoked = users::revoke_tokens(pool, user.id).await?;
                tracing::info!(user = %username, revoked, "API tokens revoked");
                Ok(format!("revoked {revoked} API tokens of {username}"))
            } else {
                tokens(pool, &user).await
            }
        }
        UserCommand::RevokeAccess { username } => {
            let user = find(pool, &username).await?;
            let revoked = users::revoke_access(pool, user.id).await?;
            tracing::info!(
                user = %username,
                sessions_revoked = revoked.sessions,
                tokens_revoked = revoked.api_tokens,
                "access revoked"
            );
            Ok(format!(
                "revoked {} sessions and {} API tokens of {username}",
                revoked.sessions, revoked.api_tokens
            ))
        }
    }
}

/// Without OIDC, a user without a password has no way to sign in.
fn warn_cannot_sign_in(username: &Username, first_user: bool) {
    tracing::warn!(
        "{username} has no password and [oidc] is not configured, so they cannot sign in. Configure [oidc], or set a password with PUT /api/v1/users/{{id}} using an admin's token (`ferroacs-server token create`)."
    );
    if first_user {
        tracing::warn!(
            "the database now has a user, so FERROACS_ADMIN_PASSWORD will no longer create `admin`"
        );
    }
}

async fn list(config: &Config, pool: &PgPool) -> anyhow::Result<String> {
    let providers = config
        .oidc
        .as_ref()
        .map(crate::oidc::OidcConfig::provider_infos)
        .unwrap_or_default();
    let mut rows = Vec::new();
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
    Ok(table(
        ["ID", "USERNAME", "ROLE", "PROVIDER", "SUBJECT", "FULL NAME"],
        rows,
    ))
}

async fn sessions(pool: &PgPool, user: &User) -> anyhow::Result<String> {
    let mut rows = Vec::new();
    for s in users::sessions(pool, user.id).await? {
        rows.push([
            timestamp(s.created_at)?,
            s.last_seen_at
                .map(timestamp)
                .transpose()?
                .unwrap_or_else(|| "-".into()),
            timestamp(s.expires_at)?,
            s.oidc_sid.unwrap_or_else(|| "-".into()),
        ]);
    }
    if rows.is_empty() {
        return Ok(format!("{} has no UI sessions", user.username));
    }
    Ok(table(
        ["CREATED", "LAST SEEN", "EXPIRES", "IDP SESSION"],
        rows,
    ))
}

async fn tokens(pool: &PgPool, user: &User) -> anyhow::Result<String> {
    let optional = |t: Option<OffsetDateTime>, none: &str| {
        t.map(timestamp)
            .transpose()
            .map(|t| t.unwrap_or_else(|| none.into()))
    };
    let mut rows = Vec::new();
    for t in users::tokens(pool, user.id).await? {
        let kind = if t.password_login {
            "password login"
        } else {
            "API token"
        };
        rows.push([
            t.id.to_string(),
            t.name,
            kind.into(),
            timestamp(t.created_at)?,
            optional(t.last_used_at, "-")?,
            optional(t.expires_at, "never")?,
        ]);
    }
    if rows.is_empty() {
        return Ok(format!("{} has no API tokens", user.username));
    }
    Ok(table(
        ["ID", "NAME", "KIND", "CREATED", "LAST USED", "EXPIRES"],
        rows,
    ))
}

/// RFC 3339, to the second.
fn timestamp(t: OffsetDateTime) -> anyhow::Result<String> {
    Ok(t.replace_nanosecond(0)?.format(&Rfc3339)?)
}

/// Columns as wide as their widest cell, under `header`.
fn table<const N: usize>(header: [&str; N], rows: Vec<[String; N]>) -> String {
    let rows: Vec<[String; N]> = std::iter::once(header.map(String::from))
        .chain(rows)
        .collect();
    let mut widths = [0; N];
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
    out.trim_end().to_owned()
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
