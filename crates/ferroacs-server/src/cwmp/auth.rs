//! CPE → ACS HTTP authentication (P-18, SD-16).
//!
//! Digest (RFC 7616, `qop=auth`, MD5 for CPE compatibility) with a stateless nonce
//! `base64(ts ‖ HMAC-SHA256(secret, ts))`, valid for [`NONCE_TTL_SECS`] on every node.
//! Basic is supported for CPEs that cannot do digest (use it only over TLS).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use md5::{Digest as _, Md5};
use sha2::Sha256;

pub const NONCE_TTL_SECS: i64 = 300;

/// Credentials to check a request against.
#[derive(Debug, Clone)]
pub enum Secret {
    /// Clear-text password (shared ACS credentials from the config).
    Password(String),
    /// Precomputed digest HA1 = MD5(user:realm:password) (per-device credentials).
    Ha1(String),
}

fn md5_hex(s: &str) -> String {
    hex::encode(Md5::digest(s.as_bytes()))
}

pub fn ha1(user: &str, realm: &str, password: &str) -> String {
    md5_hex(&format!("{user}:{realm}:{password}"))
}

/// HMAC-SHA256 of the timestamp. HMAC accepts keys of any length, so construction cannot fail;
/// if it ever did, the empty MAC makes every nonce invalid (fail closed).
fn mac(secret: &[u8], ts: i64) -> Vec<u8> {
    <Hmac<Sha256> as KeyInit>::new_from_slice(secret)
        .map(|mut m| {
            m.update(&ts.to_be_bytes());
            m.finalize().into_bytes().to_vec()
        })
        .unwrap_or_default()
}

pub fn make_nonce(secret: &[u8], now: i64) -> String {
    let mut raw = now.to_be_bytes().to_vec();
    raw.extend(mac(secret, now));
    B64.encode(raw)
}

fn nonce_valid(secret: &[u8], nonce: &str, now: i64) -> bool {
    let Ok(raw) = B64.decode(nonce) else {
        return false;
    };
    if raw.len() != 8 + 32 {
        return false;
    }
    let mut tsb = [0u8; 8];
    tsb.copy_from_slice(&raw[..8]);
    let ts = i64::from_be_bytes(tsb);
    let expected = mac(secret, ts);
    let same = expected.len() == 32 && constant_eq(&expected, &raw[8..]);
    same && (0..=NONCE_TTL_SECS).contains(&(now - ts))
}

/// `WWW-Authenticate` value for a digest challenge.
pub fn digest_challenge(realm: &str, secret: &[u8], now: i64) -> String {
    format!(
        "Digest realm=\"{realm}\", qop=\"auth\", algorithm=MD5, nonce=\"{}\"",
        make_nonce(secret, now)
    )
}

pub fn basic_challenge(realm: &str) -> String {
    format!("Basic realm=\"{realm}\"")
}

/// Parsed `Authorization` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    Basic { user: String, password: String },
    Digest(DigestResponse),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DigestResponse {
    pub username: String,
    pub realm: String,
    pub nonce: String,
    pub uri: String,
    pub response: String,
    pub qop: Option<String>,
    pub nc: Option<String>,
    pub cnonce: Option<String>,
}

impl Credentials {
    pub fn username(&self) -> &str {
        match self {
            Self::Basic { user, .. } => user,
            Self::Digest(d) => &d.username,
        }
    }
}

/// Splits `k=v, k="v, w"` pairs.
fn auth_params(s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = s.trim();
    while !rest.is_empty() {
        let Some(eq) = rest.find('=') else { break };
        let key = rest[..eq]
            .trim()
            .trim_start_matches(',')
            .trim()
            .to_ascii_lowercase();
        rest = rest[eq + 1..].trim_start();
        let value;
        if let Some(r) = rest.strip_prefix('"') {
            let mut v = String::new();
            let mut chars = r.char_indices();
            let mut end = r.len();
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        if let Some((_, n)) = chars.next() {
                            v.push(n);
                        }
                    }
                    '"' => {
                        end = i + 1;
                        break;
                    }
                    c => v.push(c),
                }
            }
            value = v;
            rest = r[end.min(r.len())..]
                .trim_start()
                .trim_start_matches(',')
                .trim_start();
        } else {
            let end = rest.find(',').unwrap_or(rest.len());
            value = rest[..end].trim().to_owned();
            rest = rest[end..].trim_start_matches(',').trim_start();
        }
        out.push((key, value));
    }
    out
}

pub fn parse_authorization(header: &str) -> Option<Credentials> {
    let (scheme, rest) = header.trim().split_once(' ')?;
    if scheme.eq_ignore_ascii_case("basic") {
        let decoded = String::from_utf8(B64.decode(rest.trim()).ok()?).ok()?;
        let (user, password) = decoded.split_once(':')?;
        return Some(Credentials::Basic {
            user: user.to_owned(),
            password: password.to_owned(),
        });
    }
    if !scheme.eq_ignore_ascii_case("digest") {
        return None;
    }
    let params = auth_params(rest);
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    Some(Credentials::Digest(DigestResponse {
        username: get("username")?,
        realm: get("realm")?,
        nonce: get("nonce")?,
        uri: get("uri")?,
        response: get("response")?,
        qop: get("qop"),
        nc: get("nc"),
        cnonce: get("cnonce"),
    }))
}

/// Result of verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Ok,
    /// Correct credentials but an expired nonce: challenge again with `stale=true`.
    Stale,
    Denied,
}

/// Verifies credentials for an HTTP `method` against `secret`.
pub fn verify(
    creds: &Credentials,
    secret: &Secret,
    realm: &str,
    method: &str,
    server_key: &[u8],
    now: i64,
) -> Verdict {
    match creds {
        Credentials::Basic { password, .. } => match secret {
            Secret::Password(p) if constant_eq(p.as_bytes(), password.as_bytes()) => Verdict::Ok,
            Secret::Ha1(h)
                if constant_eq(
                    h.as_bytes(),
                    ha1(creds.username(), realm, password).as_bytes(),
                ) =>
            {
                Verdict::Ok
            }
            Secret::Password(_) | Secret::Ha1(_) => Verdict::Denied,
        },
        Credentials::Digest(d) => {
            if d.realm != realm {
                return Verdict::Denied;
            }
            let h1 = match secret {
                Secret::Password(p) => ha1(&d.username, realm, p),
                Secret::Ha1(h) => h.clone(),
            };
            let h2 = md5_hex(&format!("{method}:{}", d.uri));
            let expected = match (&d.qop, &d.nc, &d.cnonce) {
                (Some(qop), Some(nc), Some(cnonce)) => {
                    md5_hex(&format!("{h1}:{}:{nc}:{cnonce}:{qop}:{h2}", d.nonce))
                }
                // RFC 2069 compatibility (no qop).
                _ => md5_hex(&format!("{h1}:{}:{h2}", d.nonce)),
            };
            if !constant_eq(
                expected.as_bytes(),
                d.response.to_ascii_lowercase().as_bytes(),
            ) {
                return Verdict::Denied;
            }
            if nonce_valid(server_key, &d.nonce, now) {
                Verdict::Ok
            } else {
                Verdict::Stale
            }
        }
    }
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Client side (simulator, connection requests): builds a digest `Authorization` header for a
/// challenge.
pub fn client_digest(
    challenge: &str,
    user: &str,
    password: &str,
    method: &str,
    uri: &str,
    cnonce: &str,
    nc: u32,
) -> Option<String> {
    let (_, rest) = challenge.trim().split_once(' ')?;
    let params = auth_params(rest);
    let get = |k: &str| params.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let realm = get("realm")?;
    let nonce = get("nonce")?;
    let qop_auth = get("qop").is_some_and(|q| q.split(',').any(|q| q.trim() == "auth"));
    let h1 = ha1(user, &realm, password);
    let h2 = md5_hex(&format!("{method}:{uri}"));
    let nc = format!("{nc:08x}");
    Some(if qop_auth {
        let resp = md5_hex(&format!("{h1}:{nonce}:{nc}:{cnonce}:auth:{h2}"));
        format!(
            "Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", qop=auth, nc={nc}, cnonce=\"{cnonce}\", response=\"{resp}\", algorithm=MD5"
        )
    } else {
        let resp = md5_hex(&format!("{h1}:{nonce}:{h2}"));
        format!(
            "Digest username=\"{user}\", realm=\"{realm}\", nonce=\"{nonce}\", uri=\"{uri}\", response=\"{resp}\""
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc2617_example() {
        // RFC 2617 §3.5 example.
        let h1 = ha1("Mufasa", "testrealm@host.com", "Circle Of Life");
        let h2 = md5_hex("GET:/dir/index.html");
        let resp = md5_hex(&format!(
            "{h1}:dcd98b7102dd2f0e8b11d0f600bfb0c093:00000001:0a4f113b:auth:{h2}"
        ));
        assert_eq!(resp, "6629fae49393a05397450978507c4ef1");
    }

    #[test]
    fn digest_roundtrip_and_stale() {
        let key = b"0123456789abcdef";
        let ch = digest_challenge("ferroacs", key, 1000);
        let hdr = client_digest(&ch, "cpe", "pw", "POST", "/cwmp", "abc", 1).unwrap();
        let creds = parse_authorization(&hdr).unwrap();
        let secret = Secret::Password("pw".into());
        assert_eq!(
            verify(&creds, &secret, "ferroacs", "POST", key, 1010),
            Verdict::Ok
        );
        assert_eq!(
            verify(
                &creds,
                &Secret::Ha1(ha1("cpe", "ferroacs", "pw")),
                "ferroacs",
                "POST",
                key,
                1010
            ),
            Verdict::Ok
        );
        assert_eq!(
            verify(&creds, &secret, "ferroacs", "POST", key, 1000 + 301),
            Verdict::Stale
        );
        assert_eq!(
            verify(
                &creds,
                &Secret::Password("bad".into()),
                "ferroacs",
                "POST",
                key,
                1010
            ),
            Verdict::Denied
        );
        // Forged nonce.
        let forged = hdr.replace(
            &make_nonce(key, 1000),
            &make_nonce(b"otherkey12345678", 1000),
        );
        let creds = parse_authorization(&forged).unwrap();
        assert_ne!(
            verify(&creds, &secret, "ferroacs", "POST", key, 1010),
            Verdict::Ok
        );
    }

    #[test]
    fn basic() {
        let creds = parse_authorization("Basic Y3BlOnB3").unwrap();
        assert_eq!(
            verify(&creds, &Secret::Password("pw".into()), "r", "POST", b"k", 0),
            Verdict::Ok
        );
    }
}
