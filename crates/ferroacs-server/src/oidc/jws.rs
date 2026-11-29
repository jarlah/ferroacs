//! JWT parsing and signature verification (RFC 7515, 7517) on `jsonwebtoken`.
//!
//! Only asymmetric algorithms and keys get through: [`Alg`] cannot express `none` or HMAC,
//! and symmetric or undersized keys in a JWKS are ignored. Claims are not checked here; that
//! is up to the caller, so nothing is left to the library's defaults.

use std::collections::HashMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, PublicKeyUse};
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Longest token that is parsed at all.
const MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Smallest RSA modulus accepted (the library alone would take 1024 bits).
const MIN_RSA_BYTES: usize = 2048 / 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Ps384,
    Ps512,
    Es256,
    Es384,
    EdDsa,
}

impl Alg {
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RS256" => Self::Rs256,
            "RS384" => Self::Rs384,
            "RS512" => Self::Rs512,
            "PS256" => Self::Ps256,
            "PS384" => Self::Ps384,
            "PS512" => Self::Ps512,
            "ES256" => Self::Es256,
            "ES384" => Self::Es384,
            "EdDSA" => Self::EdDsa,
            _ => return None,
        })
    }

    fn from_library(alg: Algorithm) -> Option<Self> {
        Some(match alg {
            Algorithm::RS256 => Self::Rs256,
            Algorithm::RS384 => Self::Rs384,
            Algorithm::RS512 => Self::Rs512,
            Algorithm::PS256 => Self::Ps256,
            Algorithm::PS384 => Self::Ps384,
            Algorithm::PS512 => Self::Ps512,
            Algorithm::ES256 => Self::Es256,
            Algorithm::ES384 => Self::Es384,
            Algorithm::EdDSA => Self::EdDsa,
            // HMAC, and whatever the library adds later.
            _ => return None,
        })
    }

    fn to_library(self) -> Algorithm {
        match self {
            Self::Rs256 => Algorithm::RS256,
            Self::Rs384 => Algorithm::RS384,
            Self::Rs512 => Algorithm::RS512,
            Self::Ps256 => Algorithm::PS256,
            Self::Ps384 => Algorithm::PS384,
            Self::Ps512 => Algorithm::PS512,
            Self::Es256 => Algorithm::ES256,
            Self::Es384 => Algorithm::ES384,
            Self::EdDsa => Algorithm::EdDSA,
        }
    }
}

impl TryFrom<String> for Alg {
    type Error = String;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s).ok_or_else(|| {
            format!(
                "unsupported algorithm {s:?}: use RS256/384/512, PS256/384/512, ES256/384 or EdDSA (none and HS* are always rejected)"
            )
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum JwsError {
    #[error("not a compact JWS with a known algorithm")]
    Malformed,
    #[error("unsupported or disallowed algorithm")]
    Algorithm,
    #[error("unsupported critical header")]
    Critical,
    #[error("signature verification failed")]
    Signature,
}

/// A parsed token whose signature has not been checked. Its contents are only good for
/// picking the key to check it with.
#[derive(Debug)]
pub struct Unverified<'a> {
    token: &'a str,
    /// `None` for HMAC.
    pub alg: Option<Alg>,
    pub kid: Option<String>,
    pub typ: Option<String>,
    pub claims: Map<String, Value>,
}

pub fn parse(token: &str) -> Result<Unverified<'_>, JwsError> {
    if token.len() > MAX_TOKEN_BYTES || token.split('.').count() != 3 {
        return Err(JwsError::Malformed);
    }
    let data = jsonwebtoken::dangerous::insecure_decode::<Map<String, Value>>(token)
        .map_err(|_| JwsError::Malformed)?;
    // No extensions are understood, so any critical one fails (RFC 7515 §4.1.11).
    if data.header.crit.is_some() {
        return Err(JwsError::Critical);
    }
    Ok(Unverified {
        token,
        alg: Alg::from_library(data.header.alg),
        kid: data.header.kid,
        typ: data.header.typ,
        claims: data.claims,
    })
}

impl Unverified<'_> {
    /// Checks the signature with `key` and returns the claims it covers. `alg` must be the
    /// token's algorithm, already allowed by the caller.
    pub fn verify(&self, alg: Alg, key: &Key) -> Result<Map<String, Value>, JwsError> {
        let mut signature_only = Validation::new(alg.to_library());
        signature_only.required_spec_claims.clear();
        signature_only.validate_exp = false;
        signature_only.validate_nbf = false;
        signature_only.validate_aud = false;
        let mut error = JwsError::Algorithm;
        for candidate in key.0.iter().filter(|c| c.algorithms.contains(&alg)) {
            let decoded = jsonwebtoken::decode::<Map<String, Value>>(
                self.token,
                &candidate.decoding,
                &signature_only,
            );
            match decoded {
                Ok(data) => return Ok(data.claims),
                Err(_) => error = JwsError::Signature,
            }
        }
        Err(error)
    }
}

/// The public signing keys a JWKS lists under one `kid`: normally exactly one.
#[derive(Debug, Clone)]
pub struct Key(Vec<PublicKey>);

#[derive(Debug, Clone)]
struct PublicKey {
    /// What the key type allows, narrowed by the JWK's own `alg`.
    algorithms: Vec<Alg>,
    decoding: DecodingKey,
}

fn public_key(jwk: &Jwk) -> Option<PublicKey> {
    if jwk
        .common
        .public_key_use
        .as_ref()
        .is_some_and(|u| *u != PublicKeyUse::Signature)
    {
        return None;
    }
    let mut algorithms = match &jwk.algorithm {
        AlgorithmParameters::RSA(rsa) => {
            let n = URL_SAFE_NO_PAD.decode(&rsa.n).ok()?;
            let leading_zeros = n.iter().take_while(|b| **b == 0).count();
            if n.len() - leading_zeros < MIN_RSA_BYTES {
                return None;
            }
            vec![
                Alg::Rs256,
                Alg::Rs384,
                Alg::Rs512,
                Alg::Ps256,
                Alg::Ps384,
                Alg::Ps512,
            ]
        }
        AlgorithmParameters::EllipticCurve(ec) => match ec.curve {
            EllipticCurve::P256 => vec![Alg::Es256],
            EllipticCurve::P384 => vec![Alg::Es384],
            _ => return None,
        },
        AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519 => {
            vec![Alg::EdDsa]
        }
        // Symmetric keys above all.
        _ => return None,
    };
    if let Some(own) = jwk.common.key_algorithm {
        // A key meant for an algorithm that is not supported is unusable.
        let own = Alg::parse(serde_json::to_value(own).ok()?.as_str()?)?;
        algorithms.retain(|a| *a == own);
    }
    Some(PublicKey {
        algorithms,
        decoding: DecodingKey::from_jwk(jwk).ok()?,
    })
}

/// The usable signing keys of a JWKS, by `kid`.
#[derive(Debug, Default)]
pub struct KeySet(HashMap<String, Key>);

impl KeySet {
    /// Parses a JWKS document. Keys that cannot be used (no `kid`, encryption keys, unknown
    /// types) are skipped, so one exotic key does not break the rest.
    pub fn from_json(jwks: &Value) -> Option<Self> {
        let keys = jwks.get("keys")?.as_array()?;
        let mut set = HashMap::<String, Key>::new();
        for k in keys {
            let Ok(jwk) = Jwk::deserialize(k) else {
                continue;
            };
            let Some(key) = public_key(&jwk) else {
                continue;
            };
            if let Some(kid) = jwk.common.key_id {
                set.entry(kid)
                    .or_insert_with(|| Key(Vec::new()))
                    .0
                    .push(key);
            }
        }
        Some(Self(set))
    }

    pub fn get(&self, kid: &str) -> Option<&Key> {
        self.0.get(kid)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
