//! `[oidc]` configuration and its startup validation (design/OIDC.md §2).

use std::collections::HashSet;
use std::fmt;

use ferroacs_model::api::{CliProvider, OidcIdentity, ProviderInfo, PublicClient, Role};
use ferroacs_model::ids::{OidcSubject, ProfileName, ProviderId, UnitTypeName, Username};
use indexmap::IndexMap;
use reqwest::Url;
use serde::Deserialize;

use super::jws::Alg;

/// Upper bound for `session_hours` (one year).
const MAX_SESSION_HOURS: u32 = 24 * 365;
/// Upper bound for `api_token_max_days` (a century).
const MAX_API_TOKEN_DAYS: u32 = 36_500;

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// Browser-facing base URL for redirect URIs; defaults to the top-level `public_url`.
    pub public_url: Option<String>,
    /// UI session lifetime, all providers.
    #[serde(default = "default_session_hours")]
    pub session_hours: u32,
    /// Maximum lifetime of personal API tokens while OIDC is on.
    #[serde(default = "default_api_token_max_days")]
    pub api_token_max_days: u32,
    /// One table per IdP, in file order.
    #[serde(default)]
    pub providers: IndexMap<ProviderId, ProviderConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// "Sign in with <display_name>".
    pub display_name: String,
    /// Must equal the `iss` claim; unique across providers.
    pub issuer: String,
    /// Where to fetch discovery when the issuer URL is not reachable from the server.
    pub discovery_url: Option<String>,
    /// Prepended to the username claim for this provider.
    #[serde(default)]
    pub username_prefix: String,
    /// Absent: this provider is not offered for UI login.
    pub ui: Option<UiClient>,
    /// Absent: `ferroacs login` cannot use this provider.
    pub cli: Option<CliClient>,
    /// Absent: bearer JWTs from this issuer are rejected.
    pub api: Option<ApiResource>,
    #[serde(default)]
    pub claims: Claims,
    #[serde(default)]
    pub provisioning: Provisioning,
    /// Absent: roles are managed locally.
    pub role_map: Option<RoleMap>,
    /// Absent: unit type and profile scopes are managed locally. Present: the IdP decides them.
    pub scope_map: Option<Vec<ScopeMapping>>,
}

/// One entry of a `scope_map`: whoever holds one of `groups` gets this scope.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeMapping {
    /// Values of the scopes claim.
    pub groups: Vec<String>,
    pub unit_type: UnitTypeName,
    /// Absent: the whole unit type.
    pub profile: Option<ProfileName>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UiClient {
    pub client_id: String,
    #[serde(default = "default_ui_scopes")]
    pub scopes: Vec<String>,
    /// Allowed ID token signature algorithms. `none` and HS* cannot be configured.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<Alg>,
    /// From `FERROACS_OIDC_<ID>_CLIENT_SECRET`, never from the file.
    #[serde(skip)]
    pub client_secret: Option<Secret>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CliClient {
    pub client_id: String,
    #[serde(default = "default_cli_scopes")]
    pub scopes: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiResource {
    /// Required `aud` on bearer access tokens.
    pub audience: String,
    /// Allowed signature algorithms. `none` and HS* cannot be configured.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<Alg>,
}

/// Names of the claims ferroacs reads.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Claims {
    pub subject: String,
    pub username: String,
    pub name: String,
    pub roles: String,
    /// Claim read by `scope_map`; defaults to `roles`.
    pub scopes: Option<String>,
}

impl Default for Claims {
    fn default() -> Self {
        Self {
            subject: "sub".into(),
            username: "preferred_username".into(),
            name: "name".into(),
            roles: "groups".into(),
            scopes: None,
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Provisioning {
    /// Create unknown users on first login.
    pub jit: bool,
    /// Bind an unlinked existing user by username claim.
    pub link_by_username: bool,
    /// Role of JIT users (`read_only` when unset); only valid without `role_map`.
    pub default_role: Option<Role>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RoleMap {
    pub admin: Vec<String>,
    pub operator: Vec<String>,
    pub read_only: Vec<String>,
}

/// A provider named, or not named, in a way that picks none.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProviderError {
    #[error("unknown provider {0} (configured: {1})")]
    Unknown(ProviderId, String),
    #[error("several providers are configured, name one of: {0}")]
    Ambiguous(String),
}

/// A secret whose `Debug` output never contains it.
#[derive(Clone)]
pub struct Secret(String);

impl Secret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[redacted]")
    }
}

fn default_session_hours() -> u32 {
    12
}

fn default_api_token_max_days() -> u32 {
    90
}

fn default_ui_scopes() -> Vec<String> {
    ["openid", "profile", "email"].map(String::from).to_vec()
}

fn default_cli_scopes() -> Vec<String> {
    ["openid", "offline_access", "profile"]
        .map(String::from)
        .to_vec()
}

fn default_algorithms() -> Vec<Alg> {
    vec![Alg::Rs256, Alg::Es256]
}

/// The env var holding a provider's UI client secret.
pub fn client_secret_var(id: &ProviderId) -> String {
    format!(
        "FERROACS_OIDC_{}_CLIENT_SECRET",
        id.as_str().to_ascii_uppercase().replace('-', "_")
    )
}

fn is_loopback(url: &Url) -> bool {
    url.host_str().is_some_and(|h| {
        h.eq_ignore_ascii_case("localhost")
            || h.trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_loopback())
    })
}

/// HTTPS, or plain HTTP to this machine.
pub(super) fn is_secure_transport(url: &Url) -> bool {
    url.scheme() == "https" || (url.scheme() == "http" && is_loopback(url))
}

fn http_url(what: &str, value: &str) -> anyhow::Result<Url> {
    let url = Url::parse(value).map_err(|e| anyhow::anyhow!("{what}: invalid URL: {e}"))?;
    anyhow::ensure!(
        matches!(url.scheme(), "http" | "https") && url.host_str().is_some(),
        "{what}: must be an http(s) URL"
    );
    Ok(url)
}

impl ProviderConfig {
    /// The claim the `scope_map` reads.
    pub fn scopes_claim(&self) -> &str {
        self.claims.scopes.as_deref().unwrap_or(&self.claims.roles)
    }

    /// Where the discovery document is fetched from.
    pub fn discovery_endpoint(&self) -> String {
        self.discovery_url.clone().unwrap_or_else(|| {
            format!(
                "{}/.well-known/openid-configuration",
                self.issuer.trim_end_matches('/')
            )
        })
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.display_name.trim().is_empty(),
            "display_name must not be empty"
        );
        let issuer = http_url("issuer", &self.issuer)?;
        anyhow::ensure!(
            issuer.query().is_none() && issuer.fragment().is_none(),
            "issuer must not have a query or fragment"
        );
        anyhow::ensure!(
            is_secure_transport(&issuer),
            "issuer must use https (http is only allowed for loopback hosts)"
        );
        if let Some(d) = &self.discovery_url {
            http_url("discovery_url", d)?;
        }
        // A prefix is valid if a username starting with it can still be valid.
        if !self.username_prefix.is_empty()
            && Username::try_from(format!("{}x", self.username_prefix)).is_err()
        {
            anyhow::bail!(
                "username_prefix may only contain [A-Za-z0-9._-@] and must be shorter than 64 characters"
            );
        }
        anyhow::ensure!(
            self.ui.is_some() || self.cli.is_some() || self.api.is_some(),
            "at least one of the ui, cli and api tables is required"
        );
        if let Some(ui) = &self.ui {
            anyhow::ensure!(!ui.client_id.is_empty(), "ui.client_id must not be empty");
            anyhow::ensure!(
                ui.scopes.iter().any(|s| s == "openid"),
                "ui.scopes must include openid"
            );
            anyhow::ensure!(!ui.algorithms.is_empty(), "ui.algorithms must not be empty");
        }
        if let Some(cli) = &self.cli {
            anyhow::ensure!(!cli.client_id.is_empty(), "cli.client_id must not be empty");
        }
        if let Some(api) = &self.api {
            anyhow::ensure!(!api.audience.is_empty(), "api.audience must not be empty");
            anyhow::ensure!(
                !api.algorithms.is_empty(),
                "api.algorithms must not be empty"
            );
        }
        for (claim, value) in [
            ("subject", &self.claims.subject),
            ("username", &self.claims.username),
            ("name", &self.claims.name),
            ("roles", &self.claims.roles),
        ] {
            anyhow::ensure!(!value.is_empty(), "claims.{claim} must not be empty");
        }
        anyhow::ensure!(
            self.provisioning.default_role.is_none() || self.role_map.is_none(),
            "provisioning.default_role cannot be combined with role_map (no match means deny)"
        );
        anyhow::ensure!(
            self.claims.scopes.as_deref() != Some(""),
            "claims.scopes must not be empty"
        );
        if let Some(map) = &self.scope_map {
            // An empty list would quietly take every scope from everyone.
            anyhow::ensure!(
                !map.is_empty(),
                "scope_map must not be empty; omit it to manage scopes in ferroacs"
            );
            anyhow::ensure!(
                map.iter()
                    .all(|m| !m.groups.is_empty() && m.groups.iter().all(|g| !g.is_empty())),
                "every scope_map entry needs groups, none of them empty"
            );
        }
        Ok(())
    }
}

impl OidcConfig {
    /// Checks everything that does not depend on secrets. Errors name the provider.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.providers.is_empty(),
            "oidc: at least one [oidc.providers.<id>] table is required"
        );
        anyhow::ensure!(
            (1..=MAX_SESSION_HOURS).contains(&self.session_hours),
            "oidc.session_hours must be between 1 and {MAX_SESSION_HOURS}"
        );
        anyhow::ensure!(
            (1..=MAX_API_TOKEN_DAYS).contains(&self.api_token_max_days),
            "oidc.api_token_max_days must be between 1 and {MAX_API_TOKEN_DAYS}"
        );
        if let Some(u) = &self.public_url {
            http_url("oidc.public_url", u)?;
        }
        let mut issuers = HashSet::new();
        let mut linking = Vec::new();
        for (id, p) in &self.providers {
            p.validate()
                .map_err(|e| anyhow::anyhow!("oidc.providers.{id}: {e}"))?;
            anyhow::ensure!(
                issuers.insert(p.issuer.as_str()),
                "oidc.providers.{id}: issuer {} is used by another provider",
                p.issuer
            );
            if p.provisioning.link_by_username {
                linking.push(id.as_str());
            }
        }
        anyhow::ensure!(
            linking.len() <= 1,
            "oidc: link_by_username may be enabled on at most one provider (enabled on {})",
            linking.join(", ")
        );
        // An ID token must never carry an accepted API audience.
        for (id, p) in &self.providers {
            let Some(api) = &p.api else { continue };
            if let Some((other, _)) = self
                .providers
                .iter()
                .find(|(_, o)| o.ui.as_ref().is_some_and(|ui| ui.client_id == api.audience))
            {
                anyhow::bail!(
                    "oidc.providers.{id}: api.audience must differ from every ui.client_id (it equals that of {other})"
                );
            }
        }
        Ok(())
    }

    /// Reads UI client secrets through `var` (normally the process environment).
    pub fn load_secrets(&mut self, var: impl Fn(&str) -> Option<String>) {
        for (id, p) in &mut self.providers {
            if let Some(ui) = &mut p.ui {
                ui.client_secret = var(&client_secret_var(id))
                    .filter(|s| !s.is_empty())
                    .map(Secret);
            }
        }
    }

    /// The server (unlike the admin subcommands) needs every UI client secret.
    pub fn require_secrets(&self) -> anyhow::Result<()> {
        for (id, p) in &self.providers {
            if p.ui.as_ref().is_some_and(|ui| ui.client_secret.is_none()) {
                anyhow::bail!(
                    "oidc.providers.{id}: {} must be set to the UI client secret",
                    client_secret_var(id)
                );
            }
        }
        Ok(())
    }

    /// The providers as user management sees them, in file order.
    pub fn provider_infos(&self) -> Vec<ProviderInfo> {
        self.providers
            .iter()
            .map(|(id, p)| ProviderInfo {
                id: id.clone(),
                display_name: p.display_name.clone(),
                issuer: p.issuer.clone(),
                manages_scopes: p.scope_map.is_some(),
            })
            .collect()
    }

    /// The issuers whose `scope_map` decides the scopes of their users.
    pub fn scope_managing_issuers(&self) -> Vec<String> {
        self.providers
            .values()
            .filter(|p| p.scope_map.is_some())
            .map(|p| p.issuer.clone())
            .collect()
    }

    /// Every `scope_map` entry, with its provider.
    pub fn scope_mappings(&self) -> impl Iterator<Item = (&ProviderId, &ScopeMapping)> {
        self.providers
            .iter()
            .flat_map(|(id, p)| p.scope_map.iter().flatten().map(move |m| (id, m)))
    }

    /// The providers `ferroacs login` can use, in file order.
    pub fn cli_providers(&self) -> Vec<CliProvider> {
        self.providers
            .iter()
            .filter_map(|(id, p)| {
                let cli = p.cli.as_ref()?;
                Some(CliProvider {
                    id: id.clone(),
                    display_name: p.display_name.clone(),
                    issuer: p.issuer.clone(),
                    cli: PublicClient {
                        client_id: cli.client_id.clone(),
                        scopes: cli.scopes.clone(),
                    },
                    audience: p.api.as_ref().map(|api| api.audience.clone()),
                })
            })
            .collect()
    }

    /// The identity a user gets when linked to `subject`. The provider may be left out when
    /// exactly one is configured.
    pub fn identity(
        &self,
        provider: Option<&ProviderId>,
        subject: OidcSubject,
    ) -> Result<OidcIdentity, ProviderError> {
        let configured = || {
            self.providers
                .keys()
                .map(ProviderId::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let config = match provider {
            Some(id) => self
                .providers
                .get(id)
                .ok_or_else(|| ProviderError::Unknown(id.clone(), configured()))?,
            None => self
                .providers
                .values()
                .next()
                .filter(|_| self.providers.len() == 1)
                .ok_or_else(|| ProviderError::Ambiguous(configured()))?,
        };
        Ok(OidcIdentity {
            issuer: config.issuer.clone(),
            subject,
        })
    }

    /// Startup warnings: settings that lock people out, and insecure ones.
    pub fn log_warnings(&self) {
        if self.providers.values().all(|p| p.ui.is_none()) {
            tracing::warn!(
                "no OIDC provider has a ui table, and password login is disabled: nobody can sign in to the UI"
            );
        }
        for (id, p) in &self.providers {
            if p.cli.is_some() && p.api.is_none() {
                tracing::warn!(
                    provider = %id,
                    "cli without api: `ferroacs login` gets access tokens from this provider that the server rejects"
                );
            }
            if p.discovery_url
                .as_deref()
                .and_then(|u| Url::parse(u).ok())
                .is_some_and(|u| !is_secure_transport(&u))
            {
                tracing::warn!(
                    provider = %id,
                    "INSECURE: discovery_url uses plain HTTP; signing keys can be tampered with in transit (development only)"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STAFF: &str = r#"
        [providers.staff]
        display_name = "Contoso"
        issuer = "https://idp.example.com/realms/ferroacs"
        [providers.staff.ui]
        client_id = "ferroacs-ui"
        [providers.staff.api]
        audience = "ferroacs-api"
    "#;

    const PARTNERS: &str = r#"
        [providers.partners]
        display_name = "Partner login"
        issuer = "https://partners.eu.auth0.com/"
        username_prefix = "partner-"
        [providers.partners.cli]
        client_id = "cli"
    "#;

    fn parse(toml: &str) -> anyhow::Result<OidcConfig> {
        let c: OidcConfig = toml::from_str(toml)?;
        c.validate()?;
        Ok(c)
    }

    fn error(toml: &str) -> String {
        format!("{:#}", parse(toml).unwrap_err())
    }

    /// `STAFF` with one line replaced.
    fn staff_with(from: &str, to: &str) -> String {
        assert!(STAFF.contains(from), "{from}");
        STAFF.replace(from, to)
    }

    #[test]
    fn defaults() {
        let c = parse(&format!("{STAFF}{PARTNERS}")).unwrap();
        assert_eq!((c.session_hours, c.api_token_max_days), (12, 90));
        let p = &c.providers[0];
        assert_eq!(p.claims.subject, "sub");
        assert_eq!(p.claims.username, "preferred_username");
        assert_eq!(p.claims.roles, "groups");
        assert!(!p.provisioning.jit && !p.provisioning.link_by_username);
        assert_eq!(p.api.as_ref().unwrap().algorithms, [Alg::Rs256, Alg::Es256]);
        assert_eq!(
            p.ui.as_ref().unwrap().scopes,
            ["openid", "profile", "email"]
        );
        assert_eq!(
            p.discovery_endpoint(),
            "https://idp.example.com/realms/ferroacs/.well-known/openid-configuration"
        );
        assert_eq!(
            c.providers[1].discovery_endpoint(),
            "https://partners.eu.auth0.com/.well-known/openid-configuration"
        );
    }

    #[test]
    fn full_example_from_the_design() {
        let c = parse(
            r#"
            public_url = "https://acs.example.com"
            session_hours = 8
            api_token_max_days = 30
            [providers.staff]
            display_name = "Contoso"
            issuer = "http://localhost:8081/realms/ferroacs"
            discovery_url = "http://keycloak:8080/realms/ferroacs/.well-known/openid-configuration"
            [providers.staff.ui]
            client_id = "ferroacs-ui"
            scopes = ["openid"]
            [providers.staff.cli]
            client_id = "ferroacs-cli"
            [providers.staff.api]
            audience = "ferroacs-api"
            algorithms = ["RS256", "PS512", "ES384", "EdDSA"]
            [providers.staff.claims]
            subject = "oid"
            roles = "roles"
            scopes = "groups"
            [providers.staff.provisioning]
            jit = true
            link_by_username = true
            [providers.staff.role_map]
            admin = ["ferroacs-admins"]
            operator = ["ferroacs-operators"]
            "#,
        )
        .unwrap();
        let p = &c.providers[0];
        assert_eq!(p.claims.subject, "oid");
        assert_eq!(p.role_map.as_ref().unwrap().admin, ["ferroacs-admins"]);
        assert_eq!(p.role_map.as_ref().unwrap().read_only, Vec::<String>::new());
    }

    #[test]
    fn file_order_is_kept() {
        let ids = |c: OidcConfig| -> Vec<String> {
            c.provider_infos()
                .into_iter()
                .map(|p| p.id.to_string())
                .collect()
        };
        assert_eq!(
            ids(parse(&format!("{STAFF}{PARTNERS}")).unwrap()),
            ["staff", "partners"]
        );
        assert_eq!(
            ids(parse(&format!("{PARTNERS}{STAFF}")).unwrap()),
            ["partners", "staff"]
        );
    }

    #[test]
    fn needs_a_provider() {
        assert!(error("").contains("at least one"));
        assert!(error("session_hours = 1").contains("at least one"));
    }

    #[test]
    fn rejects_bad_ids_and_duplicate_tables() {
        for id in ["Staff", "sta_ff", &"a".repeat(33)] {
            let e = error(&STAFF.replace("providers.staff", &format!("providers.{id}")));
            assert!(e.contains("provider id"), "{id}: {e}");
        }
        assert!(parse(&format!("{STAFF}{STAFF}")).is_err());
    }

    #[test]
    fn rejects_duplicate_issuer() {
        let other = PARTNERS.replace(
            "https://partners.eu.auth0.com/",
            "https://idp.example.com/realms/ferroacs",
        );
        assert!(error(&format!("{STAFF}{other}")).contains("used by another provider"));
    }

    #[test]
    fn rejects_provider_without_clients() {
        let e = error("[providers.x]\ndisplay_name = \"X\"\nissuer = \"https://x.example\"\n");
        assert!(e.contains("at least one of the ui, cli and api"), "{e}");
    }

    #[test]
    fn rejects_default_role_with_role_map() {
        let extra = "[providers.staff.provisioning]\ndefault_role = \"operator\"\n";
        assert!(parse(&format!("{STAFF}{extra}")).is_ok());
        let e = error(&format!(
            "{STAFF}{extra}[providers.staff.role_map]\nadmin = [\"a\"]\n"
        ));
        assert!(e.contains("default_role"), "{e}");
    }

    #[test]
    fn link_by_username_on_one_provider_only() {
        let link = |id: &str| format!("[providers.{id}.provisioning]\nlink_by_username = true\n");
        let one = format!("{STAFF}{PARTNERS}{}", link("staff"));
        assert!(parse(&one).is_ok());
        let e = error(&format!("{one}{}", link("partners")));
        assert!(e.contains("staff, partners"), "{e}");
    }

    #[test]
    fn username_prefix_must_be_a_username_fragment() {
        for bad in ["a b", "x#", &"a".repeat(64)] {
            let toml = PARTNERS.replace("\"partner-\"", &format!("\"{bad}\""));
            assert!(error(&toml).contains("username_prefix"), "{bad}");
        }
        let ok = PARTNERS.replace("\"partner-\"", &format!("\"{}\"", "a".repeat(63)));
        assert!(parse(&ok).is_ok());
    }

    #[test]
    fn api_audience_must_differ_from_every_ui_client() {
        // Its own provider's UI client.
        let e = error(&staff_with("\"ferroacs-api\"", "\"ferroacs-ui\""));
        assert!(e.contains("ui.client_id"), "{e}");
        // Another provider's.
        let other = format!("{PARTNERS}[providers.partners.api]\naudience = \"ferroacs-ui\"\n");
        assert!(error(&format!("{STAFF}{other}")).contains("that of staff"));
    }

    #[test]
    fn rejects_unsafe_algorithms() {
        for alg in ["none", "HS256", "HS512", "ES512"] {
            let toml = staff_with(
                "audience = \"ferroacs-api\"",
                &format!("audience = \"a\"\nalgorithms = [\"{alg}\"]"),
            );
            assert!(error(&toml).contains("HS*"), "{alg}");
        }
        let toml = staff_with(
            "audience = \"ferroacs-api\"",
            "audience = \"a\"\nalgorithms = []",
        );
        assert!(error(&toml).contains("algorithms"));
    }

    #[test]
    fn issuer_needs_https_unless_loopback() {
        let issuer = |u: &str| staff_with("https://idp.example.com/realms/ferroacs", u);
        for ok in [
            "http://localhost:8081/r",
            "http://127.0.0.1/r",
            "http://[::1]:1/r",
        ] {
            assert!(parse(&issuer(ok)).is_ok(), "{ok}");
        }
        for bad in [
            "http://idp.example.com/r",
            "http://localhost.example.com/r",
            "ftp://idp.example.com",
            "not a url",
            "https://idp.example.com/r?x=1",
        ] {
            assert!(parse(&issuer(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_scope_map_names_groups_and_unit_types() {
        let entry = "[[providers.staff.scope_map]]\ngroups = [\"g\"]\nunit_type = \"HGW-1000\"\n";
        let narrowed = "[[providers.staff.scope_map]]\ngroups = [\"a\", \"b\"]\n\
                        unit_type = \"HGW-1000\"\nprofile = \"default\"\n";
        let c = parse(&format!("{STAFF}{entry}{narrowed}{PARTNERS}")).unwrap();
        let mappings: Vec<_> = c
            .scope_mappings()
            .map(|(id, m)| (id.as_str(), m.profile.as_ref().map(ProfileName::as_str)))
            .collect();
        assert_eq!(mappings, [("staff", None), ("staff", Some("default"))]);
        let managed = c.scope_managing_issuers();
        assert_eq!(managed, [c.providers[0].issuer.clone()]);
        let infos = c.provider_infos();
        assert_eq!(
            (infos[0].manages_scopes, infos[1].manages_scopes),
            (true, false)
        );
        // The scopes claim is the roles claim unless it is named.
        assert_eq!(c.providers[0].scopes_claim(), "groups");
        let claim = "[providers.staff.claims]\nroles = \"r\"\nscopes = \"s\"\n";
        let c = parse(&format!("{STAFF}{claim}")).unwrap();
        assert_eq!(c.providers[0].scopes_claim(), "s");
        let claim = "[providers.staff.claims]\nroles = \"r\"\n";
        let c = parse(&format!("{STAFF}{claim}")).unwrap();
        assert_eq!(c.providers[0].scopes_claim(), "r");
    }

    #[test]
    fn a_scope_map_that_would_grant_nothing_is_refused() {
        let empty = staff_with(
            "display_name = \"Contoso\"",
            "display_name = \"Contoso\"\nscope_map = []",
        );
        assert!(error(&empty).contains("scope_map must not be empty"));
        for (entry, expected) in [
            ("groups = []\nunit_type = \"HGW\"", "needs groups"),
            ("groups = [\"\"]\nunit_type = \"HGW\"", "none of them empty"),
            ("groups = [\"g\"]", "unit_type"),
            ("unit_type = \"HGW\"", "groups"),
            ("groups = [\"g\"]\nunit_type = \"\"", "unit_type"),
            (
                "groups = [\"g\"]\nunit_type = \"HGW\"\nprofiles = \"x\"",
                "profiles",
            ),
        ] {
            let toml = format!("{STAFF}[[providers.staff.scope_map]]\n{entry}\n");
            let error = error(&toml);
            assert!(error.contains(expected), "{entry}: {error}");
        }
        let claim = "[providers.staff.claims]\nscopes = \"\"\n";
        assert!(error(&format!("{STAFF}{claim}")).contains("claims.scopes"));
    }

    #[test]
    fn rejects_unknown_keys_and_secrets_in_the_file() {
        let secret = staff_with(
            "client_id = \"ferroacs-ui\"",
            "client_id = \"ferroacs-ui\"\nclient_secret = \"s\"",
        );
        assert!(error(&secret).contains("client_secret"));
        assert!(error(&format!("typo = 1\n{STAFF}")).contains("typo"));
    }

    #[test]
    fn rejects_out_of_range_lifetimes() {
        for line in [
            "session_hours = 0",
            "session_hours = 100000",
            "api_token_max_days = 0",
            "api_token_max_days = 100000",
        ] {
            assert!(parse(&format!("{line}\n{STAFF}")).is_err(), "{line}");
        }
    }

    #[test]
    fn the_provider_may_be_implied_only_when_there_is_one() {
        let subject = || OidcSubject::try_from("s").unwrap();
        let staff: ProviderId = "staff".parse().unwrap();
        let ghost: ProviderId = "ghost".parse().unwrap();
        let one = parse(STAFF).unwrap();
        assert_eq!(
            one.identity(None, subject()).unwrap(),
            one.identity(Some(&staff), subject()).unwrap()
        );
        let two = parse(&format!("{STAFF}{PARTNERS}")).unwrap();
        assert_eq!(
            two.identity(None, subject()),
            Err(ProviderError::Ambiguous("staff, partners".into()))
        );
        assert_eq!(
            two.identity(Some(&ghost), subject()),
            Err(ProviderError::Unknown(ghost, "staff, partners".into()))
        );
    }

    #[test]
    fn ui_client_secret_comes_from_the_environment() {
        let toml = STAFF.replace("providers.staff", "providers.ext-idp");
        let mut c = parse(&format!("{toml}{PARTNERS}")).unwrap();
        c.load_secrets(|_| None);
        let e = c.require_secrets().unwrap_err().to_string();
        assert!(e.contains("FERROACS_OIDC_EXT_IDP_CLIENT_SECRET"), "{e}");
        c.load_secrets(|_| Some(String::new()));
        assert!(c.require_secrets().is_err(), "an empty secret is missing");
        c.load_secrets(|n| (n == "FERROACS_OIDC_EXT_IDP_CLIENT_SECRET").then(|| "hush".into()));
        // The second provider has no UI client, so it needs no secret.
        c.require_secrets().unwrap();
        assert_eq!(
            c.providers[0]
                .ui
                .as_ref()
                .and_then(|u| u.client_secret.as_ref())
                .map(Secret::expose),
            Some("hush")
        );
        assert!(!format!("{c:?}").contains("hush"));
    }
}
