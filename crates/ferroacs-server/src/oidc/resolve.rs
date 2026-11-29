//! From a verified token to a ferroacs user (design/OIDC.md §3). An ID token at UI login
//! matches, links or creates the user; a bearer access token only finds a linked one. Both
//! apply the role the IdP gives them, and with a `scope_map` the scopes.

use ferroacs_model::api::{LoginFailure, OidcIdentity};
use ferroacs_model::ids::{ProfileName, Username};
use ferroacs_storage::StorageError;
use ferroacs_storage::oidc as storage;
use ferroacs_storage::users::{self, Role, Scope, User};
use serde_json::{Map, Value};
use sqlx::PgPool;

use super::config::{ProviderConfig, RoleMap, ScopeMapping};
use super::token::{Provider, VerifiedToken};

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    /// The IdP knows them, ferroacs does not let them in.
    #[error("{}", .0.message())]
    Denied(LoginFailure),
    #[error(transparent)]
    Storage(#[from] StorageError),
}

/// A claim that is a non-empty string.
fn text<'a>(claims: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    claims
        .get(name)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
}

/// The values of a claim that is a string or a list of them.
fn held(claim: Option<&Value>) -> Vec<&str> {
    match claim {
        Some(Value::String(s)) => vec![s],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    }
}

/// Whether one of `groups` is among the values `held`.
fn holds_any(held: &[&str], groups: &[String]) -> bool {
    groups.iter().any(|g| held.contains(&g.as_str()))
}

/// The highest role one of whose groups is in the role claim.
fn mapped_role(map: &RoleMap, claim: Option<&Value>) -> Option<Role> {
    let held = held(claim);
    [
        (Role::Admin, &map.admin),
        (Role::Operator, &map.operator),
        (Role::ReadOnly, &map.read_only),
    ]
    .into_iter()
    .find(|(_, groups)| holds_any(&held, groups))
    .map(|(role, _)| role)
}

/// The entries of a `scope_map` that apply to whoever has this scopes claim.
fn matching<'a>(map: &'a [ScopeMapping], claim: Option<&Value>) -> Vec<&'a ScopeMapping> {
    let held = held(claim);
    map.iter().filter(|m| holds_any(&held, &m.groups)).collect()
}

/// A `scope_map` entry as scopes are stored, or what it names that does not exist.
pub async fn named_scopes<'a>(
    pool: &PgPool,
    entries: &[&'a ScopeMapping],
) -> Result<(Vec<Scope>, Vec<&'a ScopeMapping>), StorageError> {
    let names: Vec<_> = entries
        .iter()
        .map(|m| (&m.unit_type, m.profile.as_ref()))
        .collect();
    let (mut scopes, mut unknown) = (Vec::new(), Vec::new());
    for (entry, found) in entries.iter().zip(storage::scope_ids(pool, &names).await?) {
        match found {
            Some(scope) if !scopes.contains(&scope) => scopes.push(scope),
            Some(_) => {}
            None => unknown.push(*entry),
        }
    }
    Ok((scopes, unknown))
}

/// With a `scope_map`, makes the user's scopes those the claims give and returns them.
/// Entries naming something unknown are left out, so that they never fail a login.
async fn apply_scopes(
    pool: &PgPool,
    provider: &Provider,
    identity: &OidcIdentity,
    user: &User,
    claim: Option<&Value>,
    at_login: bool,
) -> Result<Option<Vec<Scope>>, StorageError> {
    let Some(map) = &provider.config.scope_map else {
        return Ok(None);
    };
    let (scopes, unknown) = named_scopes(pool, &matching(map, claim)).await?;
    for entry in unknown {
        let profile = entry.profile.as_ref().map(ProfileName::as_str);
        // Access tokens arrive with every request: a warning each time would be noise.
        if at_login {
            tracing::warn!(provider = %provider.id, unit_type = %entry.unit_type, ?profile, "scope_map names an unknown unit type or profile");
        } else {
            tracing::debug!(provider = %provider.id, unit_type = %entry.unit_type, ?profile, "scope_map names an unknown unit type or profile");
        }
    }
    if storage::set_scopes(pool, user.id, identity, &scopes).await? {
        tracing::info!(provider = %provider.id, user = %user.username, scopes = scopes.len(), "scopes changed by the identity provider");
    }
    Ok(Some(scopes))
}

/// The ferroacs username the claims stand for, if they give a valid one.
fn username(config: &ProviderConfig, claims: &Map<String, Value>) -> Option<Username> {
    let name = text(claims, &config.claims.username)?;
    Username::try_from(format!("{}{name}", config.username_prefix)).ok()
}

/// Whether the username claim may bind an existing user. An e-mail address anyone can enter
/// proves nothing until the IdP has verified it.
fn username_is_trusted(config: &ProviderConfig, claims: &Map<String, Value>) -> bool {
    config.claims.username != "email" || claims.get("email_verified") == Some(&Value::Bool(true))
}

/// The role the claims give, or `None` when roles are managed locally. With a `role_map`,
/// claims without a matching group let nobody in.
fn claimed_role(
    config: &ProviderConfig,
    claims: &Map<String, Value>,
) -> Result<Option<Role>, ResolveError> {
    config
        .role_map
        .as_ref()
        .map(|map| {
            mapped_role(map, claims.get(&config.claims.roles))
                .ok_or(ResolveError::Denied(LoginFailure::NoRole))
        })
        .transpose()
}

/// Gives `user` the role the IdP does, writing only when it differs.
async fn apply_role(
    pool: &PgPool,
    provider: &Provider,
    identity: &OidcIdentity,
    user: &User,
    role: Role,
) -> Result<(), StorageError> {
    if role != user.role && storage::set_role(pool, user.id, identity, role).await? {
        tracing::info!(
            provider = %provider.id,
            user = %user.username,
            from = user.role.as_str(),
            to = role.as_str(),
            "role changed by the identity provider"
        );
    }
    Ok(())
}

/// Who a verified bearer access token stands for.
#[derive(Debug)]
pub struct Bearer {
    pub user: User,
    /// The scopes the token gives; `None` when the stored ones apply.
    pub scopes: Option<Vec<Scope>>,
}

/// The user of a verified bearer access token. Access tokens often lack profile claims and
/// arrive with every request, so nobody is linked, created or renamed from one: the user
/// must be linked already. Role and scopes follow the token only where it has the claim.
pub async fn resolve_bearer(
    pool: &PgPool,
    provider: &Provider,
    token: &VerifiedToken,
) -> Result<Bearer, ResolveError> {
    let role = claimed_role(&provider.config, &token.claims)?;
    let identity = token.identity();
    let mut user = storage::user_by_identity(pool, &identity)
        .await?
        .ok_or(ResolveError::Denied(LoginFailure::NotProvisioned))?;
    if let Some(role) = role {
        apply_role(pool, provider, &identity, &user, role).await?;
        // What this request is allowed to do follows its own token.
        user.role = role;
    }
    let scopes = match token.claims.get(provider.config.scopes_claim()) {
        Some(claim) => apply_scopes(pool, provider, &identity, &user, Some(claim), false).await?,
        None => None,
    };
    Ok(Bearer { user, scopes })
}

/// The user to sign in for `identity`, which `claims` of a verified ID token describe.
pub async fn resolve_login(
    pool: &PgPool,
    provider: &Provider,
    identity: &OidcIdentity,
    claims: &Map<String, Value>,
) -> Result<User, ResolveError> {
    let config = &provider.config;
    // Without a matching group nobody is let in, so nothing is linked or created either.
    let role = claimed_role(config, claims)?;
    let candidate = username(config, claims);
    let full_name = text(claims, &config.claims.name);

    let mut user = storage::user_by_identity(pool, identity).await?;
    if user.is_none()
        && config.provisioning.link_by_username
        && username_is_trusted(config, claims)
        && let Some(name) = &candidate
        && storage::link_by_username(pool, name, identity).await?
    {
        tracing::info!(provider = %provider.id, user = %name, "linked an existing user by username");
        user = storage::user_by_identity(pool, identity).await?;
    }
    if user.is_none() && config.provisioning.jit {
        let Some(name) = &candidate else {
            tracing::warn!(
                provider = %provider.id,
                claim = %config.claims.username,
                value = ?claims.get(&config.claims.username),
                "cannot create a user: the username claim does not give a valid username"
            );
            return Err(ResolveError::Denied(LoginFailure::InvalidUsername));
        };
        let role = role
            .or(config.provisioning.default_role)
            .unwrap_or(Role::ReadOnly);
        let created =
            storage::insert_if_absent(pool, name, full_name.unwrap_or_default(), role, identity)
                .await?;
        if let Some(id) = created {
            tracing::info!(provider = %provider.id, user = %name, role = role.as_str(), "created a user at first login");
            let user = users::get(pool, id).await?;
            let claim = claims.get(config.scopes_claim());
            apply_scopes(pool, provider, identity, &user, claim, true).await?;
            return Ok(user);
        }
    }
    // Also after a failed link or insert: a concurrent first login may have done it.
    if user.is_none() {
        user = storage::user_by_identity(pool, identity).await?;
    }
    let Some(user) = user else {
        if !config.provisioning.jit {
            return Err(ResolveError::Denied(LoginFailure::NotProvisioned));
        }
        tracing::warn!(
            provider = %provider.id,
            user = ?candidate.as_ref().map(Username::as_str),
            "cannot create a user: the username belongs to someone else; consider setting username_prefix"
        );
        return Err(ResolveError::Denied(LoginFailure::UsernameTaken));
    };
    refresh(pool, provider, identity, &user, role, full_name, candidate).await?;
    // The ID token of a login says all there is: without the claim there are no scopes.
    let claim = claims.get(config.scopes_claim());
    apply_scopes(pool, provider, identity, &user, claim, true).await?;
    Ok(users::get(pool, user.id).await?)
}

/// Brings an existing user up to date with what the IdP says now.
async fn refresh(
    pool: &PgPool,
    provider: &Provider,
    identity: &OidcIdentity,
    user: &User,
    role: Option<Role>,
    full_name: Option<&str>,
    username: Option<Username>,
) -> Result<(), StorageError> {
    if let Some(role) = role {
        apply_role(pool, provider, identity, user, role).await?;
    }
    if let Some(full_name) = full_name
        && full_name != user.full_name
    {
        storage::set_full_name(pool, user.id, identity, full_name).await?;
    }
    match username {
        Some(name) if name != user.username => {
            match storage::set_username(pool, user.id, identity, &name).await {
                Ok(()) => {
                    tracing::info!(provider = %provider.id, from = %user.username, to = %name, "user renamed by the identity provider");
                }
                Err(StorageError::Conflict(_)) => {
                    tracing::warn!(provider = %provider.id, user = %user.username, new = %name, "keeping the old username: the new one is taken");
                }
                Err(e) => return Err(e),
            }
        }
        Some(_) => {}
        None => {
            tracing::warn!(provider = %provider.id, user = %user.username, "keeping the old username: the username claim does not give a valid one");
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn map() -> RoleMap {
        toml::from_str(
            "admin = [\"admins\"]\noperator = [\"ops\", \"noc\"]\nread_only = [\"readers\"]",
        )
        .expect("role map")
    }

    fn provider(extra: &str) -> ProviderConfig {
        toml::from_str(&format!(
            "display_name = \"S\"\nissuer = \"https://idp.example.com\"\n{extra}"
        ))
        .expect("provider")
    }

    fn claims(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(m) => m,
            _ => unreachable!("an object"),
        }
    }

    #[test]
    fn the_highest_matching_role_wins() {
        for (claim, role) in [
            (json!(["readers", "ops", "admins"]), Some(Role::Admin)),
            (json!(["readers", "noc"]), Some(Role::Operator)),
            (json!(["readers", "other"]), Some(Role::ReadOnly)),
            (json!("ops"), Some(Role::Operator)),
            (json!([1, "readers"]), Some(Role::ReadOnly)),
            (json!(["other"]), None),
            (json!([]), None),
            (json!("admins readers"), None),
            (json!({"admins": true}), None),
        ] {
            assert_eq!(mapped_role(&map(), Some(&claim)), role, "{claim}");
        }
        assert_eq!(mapped_role(&map(), None), None);
    }

    #[test]
    fn every_matching_scope_entry_applies() {
        let provider = provider(
            "[[scope_map]]\ngroups = [\"a\", \"b\"]\nunit_type = \"One\"\n\
             [[scope_map]]\ngroups = [\"b\"]\nunit_type = \"Two\"\nprofile = \"p\"\n\
             [[scope_map]]\ngroups = [\"c\"]\nunit_type = \"Three\"",
        );
        let map = provider.scope_map.as_deref().expect("a scope map");
        let matched = |claim: Option<Value>| {
            matching(map, claim.as_ref())
                .iter()
                .map(|m| m.unit_type.to_string())
                .collect::<Vec<_>>()
        };
        assert_eq!(matched(Some(json!(["b"]))), ["One", "Two"]);
        assert_eq!(matched(Some(json!(["c", "a", "x"]))), ["One", "Three"]);
        assert_eq!(matched(Some(json!("a"))), ["One"]);
        for nothing in [
            None,
            Some(json!([])),
            Some(json!(["x"])),
            Some(json!({"a": 1})),
        ] {
            assert_eq!(
                matched(nothing.clone()),
                Vec::<String>::new(),
                "{nothing:?}"
            );
        }
    }

    #[test]
    fn usernames_get_the_prefix_and_must_be_valid() {
        let p = provider("username_prefix = \"partner-\"");
        let name = |v: Value| {
            username(&p, &claims(json!({ "preferred_username": v }))).map(|u| u.to_string())
        };
        assert_eq!(name(json!("alice")).as_deref(), Some("partner-alice"));
        assert_eq!(name(json!("alice_x.com#EXT#@t.example")), None);
        assert_eq!(
            name(json!("a".repeat(60))),
            None,
            "too long with the prefix"
        );
        assert_eq!(name(json!("")), None, "the prefix alone is nobody");
        assert_eq!(name(json!(7)), None);
        assert_eq!(username(&p, &claims(json!({}))), None);
    }

    #[test]
    fn an_email_username_must_be_verified_to_bind_a_user() {
        let email = provider("[claims]\nusername = \"email\"");
        let trusted = |v: Value| username_is_trusted(&email, &claims(v));
        assert!(trusted(json!({"email_verified": true})));
        for no in [
            json!({}),
            json!({"email_verified": false}),
            json!({"email_verified": "true"}),
        ] {
            assert!(!trusted(no.clone()), "{no}");
        }
        assert!(username_is_trusted(&provider(""), &claims(json!({}))));
    }
}
