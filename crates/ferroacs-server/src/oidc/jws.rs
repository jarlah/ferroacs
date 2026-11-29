//! Compact JWS parsing and signature verification (RFC 7515, 7517, 7518) on top of `ring`.
//!
//! Only asymmetric signatures exist here: there is no code path for `none` or HMAC, so
//! algorithm confusion has nothing to confuse.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use serde::Deserialize;
use serde_json::{Map, Value};

/// Longest token that is parsed at all.
const MAX_TOKEN_BYTES: usize = 64 * 1024;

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
    #[error("not a compact JWS")]
    Malformed,
    #[error("unsupported or disallowed algorithm")]
    Algorithm,
    #[error("unsupported critical header")]
    Critical,
    #[error("signature verification failed")]
    Signature,
}

#[derive(Debug, Deserialize)]
pub struct Header {
    pub alg: String,
    pub kid: Option<String>,
    pub typ: Option<String>,
    crit: Option<Value>,
}

/// A parsed token whose signature has not been checked. Its contents are only good for
/// picking the key to check it with.
#[derive(Debug)]
pub struct Unverified<'a> {
    pub header: Header,
    pub claims: Map<String, Value>,
    signed: &'a str,
    signature: Vec<u8>,
}

fn decode(part: &str) -> Result<Vec<u8>, JwsError> {
    URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| JwsError::Malformed)
}

pub fn parse(token: &str) -> Result<Unverified<'_>, JwsError> {
    if token.len() > MAX_TOKEN_BYTES {
        return Err(JwsError::Malformed);
    }
    let (signed, sig) = token.rsplit_once('.').ok_or(JwsError::Malformed)?;
    let (header, claims) = signed.split_once('.').ok_or(JwsError::Malformed)?;
    let header: Header =
        serde_json::from_slice(&decode(header)?).map_err(|_| JwsError::Malformed)?;
    // No extensions are understood, so any critical one fails (RFC 7515 §4.1.11).
    if header.crit.is_some() {
        return Err(JwsError::Critical);
    }
    Ok(Unverified {
        header,
        claims: serde_json::from_slice(&decode(claims)?).map_err(|_| JwsError::Malformed)?,
        signed,
        signature: decode(sig)?,
    })
}

impl Unverified<'_> {
    /// Checks the signature with `key`. `alg` must already be allowed by the caller.
    pub fn verify(&self, alg: Alg, key: &Key) -> Result<(), JwsError> {
        if key.alg.is_some_and(|a| a != alg) {
            return Err(JwsError::Algorithm);
        }
        let msg = self.signed.as_bytes();
        let sig = self.signature.as_slice();
        let ok = match (&key.material, alg) {
            (Material::Rsa { n, e }, _) => {
                let params = match alg {
                    Alg::Rs256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    Alg::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    Alg::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    Alg::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    Alg::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    Alg::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    Alg::Es256 | Alg::Es384 | Alg::EdDsa => return Err(JwsError::Algorithm),
                };
                RsaPublicKeyComponents { n, e }.verify(params, msg, sig)
            }
            (Material::P256(point), Alg::Es256) => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point).verify(msg, sig)
            }
            (Material::P384(point), Alg::Es384) => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point).verify(msg, sig)
            }
            (Material::Ed25519(x), Alg::EdDsa) => {
                UnparsedPublicKey::new(&signature::ED25519, x).verify(msg, sig)
            }
            _ => return Err(JwsError::Algorithm),
        };
        ok.map_err(|_| JwsError::Signature)
    }
}

#[derive(Debug, Clone)]
enum Material {
    Rsa {
        n: Vec<u8>,
        e: Vec<u8>,
    },
    /// Uncompressed point `04 || x || y`.
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519(Vec<u8>),
}

/// A public signing key from a JWKS.
#[derive(Debug, Clone)]
pub struct Key {
    /// Set when the JWK restricts itself to one algorithm.
    alg: Option<Alg>,
    material: Material,
}

#[derive(Debug, Deserialize)]
struct Jwk {
    kty: String,
    kid: Option<String>,
    #[serde(rename = "use")]
    usage: Option<String>,
    alg: Option<String>,
    crv: Option<String>,
    n: Option<String>,
    e: Option<String>,
    x: Option<String>,
    y: Option<String>,
}

impl Jwk {
    fn key(&self) -> Option<Key> {
        if self.usage.as_deref().is_some_and(|u| u != "sig") {
            return None;
        }
        // A key meant for an algorithm that is not supported is unusable.
        let alg = match &self.alg {
            Some(a) => Some(Alg::parse(a)?),
            None => None,
        };
        let part = |v: &Option<String>| decode(v.as_deref()?).ok();
        let point = |len: usize| {
            let (x, y) = (part(&self.x)?, part(&self.y)?);
            (x.len() == len && y.len() == len).then(|| [vec![4], x, y].concat())
        };
        // ring wants big-endian integers without leading zeros.
        let integer = |v: &Option<String>| {
            let bytes = part(v)?;
            let start = bytes.iter().position(|b| *b != 0)?;
            Some(bytes[start..].to_vec())
        };
        let material = match (self.kty.as_str(), self.crv.as_deref()) {
            ("RSA", _) => Material::Rsa {
                n: integer(&self.n)?,
                e: integer(&self.e)?,
            },
            ("EC", Some("P-256")) => Material::P256(point(32)?),
            ("EC", Some("P-384")) => Material::P384(point(48)?),
            ("OKP", Some("Ed25519")) => Material::Ed25519(part(&self.x)?),
            _ => return None,
        };
        Some(Key { alg, material })
    }
}

/// The usable signing keys of a JWKS, by `kid`.
#[derive(Debug, Default)]
pub struct KeySet(std::collections::HashMap<String, Key>);

impl KeySet {
    /// Parses a JWKS document. Keys that cannot be used (no `kid`, encryption keys, unknown
    /// types) are skipped, so one exotic key does not break the rest.
    pub fn from_json(jwks: &Value) -> Option<Self> {
        let keys = jwks.get("keys")?.as_array()?;
        Some(Self(
            keys.iter()
                .filter_map(|k| {
                    let jwk = Jwk::deserialize(k).ok()?;
                    let key = jwk.key()?;
                    Some((jwk.kid?, key))
                })
                .collect(),
        ))
    }

    pub fn get(&self, kid: &str) -> Option<&Key> {
        self.0.get(kid)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}
