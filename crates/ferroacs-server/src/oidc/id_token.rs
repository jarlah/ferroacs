//! ID tokens from the authorization code flow (OpenID Connect Core §3.1.3.7).

use ferroacs_model::api::OidcIdentity;
use ferroacs_model::ids::OidcSubject;
use ferroacs_storage::users::sha256_hex;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::config::ProviderConfig;
use super::jws::{self, Alg};
use super::token::{
    Provider, Rejection, TokenError, audiences, check_validity_period, numeric_date,
};

/// An ID token that passed every check of the provider the login was started with.
#[derive(Debug, Clone)]
pub struct VerifiedIdToken {
    /// The issuer and the value of the provider's `claims.subject`.
    pub identity: OidcIdentity,
    /// The raw `sub`, which back-channel logout names sessions by.
    pub sub: String,
    /// The IdP session id.
    pub sid: Option<String>,
    /// `iat`.
    pub issued_at: OffsetDateTime,
    pub claims: Map<String, Value>,
}

impl Provider {
    /// Validates the ID token of a login. `nonce_hash` is the hash of the nonce that the
    /// authorization request carried.
    pub async fn verify_id_token(
        &self,
        token: &str,
        algorithms: &[Alg],
        client_id: &str,
        nonce_hash: &str,
    ) -> Result<VerifiedIdToken, TokenError> {
        let jwt = jws::parse(token).map_err(Rejection::from)?;
        let claims = self.verify_signature(&jwt, algorithms).await?;
        Ok(check_id_claims(
            claims,
            &self.config,
            client_id,
            nonce_hash,
            OffsetDateTime::now_utc(),
        )?)
    }
}

/// Everything but the signature, which the caller has checked.
fn check_id_claims(
    claims: Map<String, Value>,
    provider: &ProviderConfig,
    client_id: &str,
    nonce_hash: &str,
    now: OffsetDateTime,
) -> Result<VerifiedIdToken, Rejection> {
    let text = |name: &str| {
        claims
            .get(name)
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    if text("iss") != Some(provider.issuer.as_str()) {
        return Err(Rejection::Issuer);
    }
    let audience = audiences(&claims).ok_or(Rejection::Audience)?;
    if !audience.contains(&client_id) {
        return Err(Rejection::Audience);
    }
    // With several audiences, `azp` must say that this client asked for the token. When it
    // is there at all, it must name this client.
    match claims.get("azp") {
        None if audience.len() == 1 => {}
        Some(Value::String(azp)) if azp == client_id => {}
        _ => return Err(Rejection::AuthorizedParty),
    }
    check_validity_period(&claims, now)?;
    let issued_at = numeric_date(&claims, "iat").ok_or(Rejection::IssuedAt)?;
    if text("nonce").is_none_or(|n| sha256_hex(n) != nonce_hash) {
        return Err(Rejection::Nonce);
    }
    let sub = text("sub").ok_or(Rejection::Subject)?.to_owned();
    let subject = text(&provider.claims.subject)
        .and_then(|s| OidcSubject::try_from(s).ok())
        .ok_or(Rejection::Subject)?;
    Ok(VerifiedIdToken {
        identity: OidcIdentity {
            issuer: provider.issuer.clone(),
            subject,
        },
        sub,
        sid: text("sid").map(str::to_owned),
        issued_at,
        claims,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    const ISSUER: &str = "https://idp.example.com";

    fn provider(subject_claim: &str) -> ProviderConfig {
        toml::from_str(&format!(
            "display_name = \"S\"\nissuer = \"{ISSUER}\"\n[claims]\nsubject = \"{subject_claim}\""
        ))
        .expect("provider")
    }

    /// Checks a good token with `changes` applied; a `null` change removes the claim.
    fn check(provider: &ProviderConfig, changes: Value) -> Result<VerifiedIdToken, Rejection> {
        let now = OffsetDateTime::now_utc();
        let t = now.unix_timestamp();
        let mut claims = json!({
            "iss": ISSUER, "sub": "user-1", "aud": "ui", "nonce": "n-1",
            "iat": t, "exp": t + 300, "sid": "s-1",
        });
        let (Value::Object(map), Value::Object(changes)) = (&mut claims, changes) else {
            unreachable!("both are objects");
        };
        for (k, v) in changes {
            if v.is_null() {
                map.remove(&k);
            } else {
                map.insert(k, v);
            }
        }
        check_id_claims(map.clone(), provider, "ui", &sha256_hex("n-1"), now)
    }

    #[test]
    fn accepts_a_good_token() {
        let token = check(&provider("sub"), json!({})).expect("valid");
        assert_eq!(token.identity.issuer, ISSUER);
        assert_eq!(token.identity.subject.as_str(), "user-1");
        assert_eq!(token.sub, "user-1");
        assert_eq!(token.sid.as_deref(), Some("s-1"));
        for ok in [
            json!({"aud": ["ui"]}),
            json!({"aud": ["ui", "other"], "azp": "ui"}),
            json!({"azp": "ui"}),
            json!({"sid": null}),
        ] {
            assert!(check(&provider("sub"), ok.clone()).is_ok(), "{ok}");
        }
    }

    #[test]
    fn rejects_bad_claims() {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        for (changes, expected) in [
            (
                json!({"iss": "https://other.example.com"}),
                Rejection::Issuer,
            ),
            (json!({"iss": null}), Rejection::Issuer),
            (json!({"aud": "other"}), Rejection::Audience),
            (json!({"aud": null}), Rejection::Audience),
            (json!({"aud": ["ui", "other"]}), Rejection::AuthorizedParty),
            (
                json!({"aud": ["ui", "other"], "azp": "other"}),
                Rejection::AuthorizedParty,
            ),
            (json!({"azp": "other"}), Rejection::AuthorizedParty),
            (json!({"azp": 1}), Rejection::AuthorizedParty),
            (json!({"exp": now - 120}), Rejection::Expired),
            (json!({"exp": null}), Rejection::Expiry),
            (json!({"nbf": now + 120}), Rejection::NotYetValid),
            (json!({"iat": null}), Rejection::IssuedAt),
            (json!({"iat": "now"}), Rejection::IssuedAt),
            (json!({"nonce": "n-2"}), Rejection::Nonce),
            (json!({"nonce": null}), Rejection::Nonce),
            (json!({"sub": null}), Rejection::Subject),
            (json!({"sub": ""}), Rejection::Subject),
        ] {
            let result = check(&provider("sub"), changes.clone()).map(|t| t.sub);
            assert_eq!(result, Err(expected), "{changes}");
        }
    }

    /// Entra: users are identified by `oid`, but logout tokens still name the `sub`.
    #[test]
    fn the_subject_claim_is_configurable() {
        let p = provider("oid");
        let token = check(&p, json!({"oid": "object-7"})).expect("valid");
        assert_eq!(token.identity.subject.as_str(), "object-7");
        assert_eq!(token.sub, "user-1");
        assert_eq!(check(&p, json!({})).map(|t| t.sub), Err(Rejection::Subject));
    }
}
