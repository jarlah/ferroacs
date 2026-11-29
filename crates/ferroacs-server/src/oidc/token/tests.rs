//! Token validation, key caching and bearer routing against an in-process IdP whose keys are
//! generated here.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Json;
use axum::Router;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::get;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ring::rand::SystemRandom;
use ring::signature::{self, EcdsaKeyPair, Ed25519KeyPair, KeyPair as _, RsaKeyPair};
use serde_json::{Value, json};

use super::*;

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

// ---- keys ---------------------------------------------------------------------------------

enum Signer {
    Es256(EcdsaKeyPair),
    Es384(EcdsaKeyPair),
    Ed(Ed25519KeyPair),
    Rsa(Box<RsaKeyPair>, &'static str),
}

struct TestKey {
    kid: &'static str,
    signer: Signer,
}

impl TestKey {
    fn ecdsa(kid: &'static str, alg: &'static signature::EcdsaSigningAlgorithm) -> EcdsaKeyPair {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).expect(kid);
        EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).expect(kid)
    }

    fn es256(kid: &'static str) -> Self {
        let pair = Self::ecdsa(kid, &signature::ECDSA_P256_SHA256_FIXED_SIGNING);
        Self {
            kid,
            signer: Signer::Es256(pair),
        }
    }

    fn es384(kid: &'static str) -> Self {
        let pair = Self::ecdsa(kid, &signature::ECDSA_P384_SHA384_FIXED_SIGNING);
        Self {
            kid,
            signer: Signer::Es384(pair),
        }
    }

    fn ed25519(kid: &'static str) -> Self {
        let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect(kid);
        let pair = Ed25519KeyPair::from_pkcs8(doc.as_ref()).expect(kid);
        Self {
            kid,
            signer: Signer::Ed(pair),
        }
    }

    /// ring cannot generate RSA keys, so `openssl` does.
    fn rsa(kid: &'static str, alg: &'static str) -> Self {
        let out = std::process::Command::new("openssl")
            .args(["genpkey", "-algorithm", "RSA", "-outform", "DER"])
            .args(["-pkeyopt", "rsa_keygen_bits:2048"])
            .output()
            .expect("openssl from nix shell");
        assert!(out.status.success(), "openssl genpkey failed");
        // OpenSSL 3 writes PKCS#8 or PKCS#1 depending on the version.
        let pair = RsaKeyPair::from_pkcs8(&out.stdout)
            .or_else(|_| RsaKeyPair::from_der(&out.stdout))
            .expect("RSA key");
        Self {
            kid,
            signer: Signer::Rsa(Box::new(pair), alg),
        }
    }

    fn alg(&self) -> &'static str {
        match &self.signer {
            Signer::Es256(_) => "ES256",
            Signer::Es384(_) => "ES384",
            Signer::Ed(_) => "EdDSA",
            Signer::Rsa(_, alg) => alg,
        }
    }

    fn jwk(&self) -> Value {
        let mut jwk = match &self.signer {
            Signer::Es256(k) => {
                let p = &k.public_key().as_ref()[1..];
                json!({"kty": "EC", "crv": "P-256", "x": b64(&p[..32]), "y": b64(&p[32..])})
            }
            Signer::Es384(k) => {
                let p = &k.public_key().as_ref()[1..];
                json!({"kty": "EC", "crv": "P-384", "x": b64(&p[..48]), "y": b64(&p[48..])})
            }
            Signer::Ed(k) => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": b64(k.public_key())})
            }
            Signer::Rsa(k, _) => {
                let public: signature::RsaPublicKeyComponents<Vec<u8>> = k.public().into();
                json!({"kty": "RSA", "n": b64(public.n), "e": b64(public.e)})
            }
        };
        jwk["kid"] = json!(self.kid);
        jwk["use"] = json!("sig");
        jwk
    }

    fn sign_bytes(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match &self.signer {
            Signer::Es256(k) | Signer::Es384(k) => {
                k.sign(&rng, msg).expect("sign").as_ref().to_vec()
            }
            Signer::Ed(k) => k.sign(msg).as_ref().to_vec(),
            Signer::Rsa(k, alg) => {
                let padding: &dyn signature::RsaEncoding = match *alg {
                    "RS256" => &signature::RSA_PKCS1_SHA256,
                    "RS384" => &signature::RSA_PKCS1_SHA384,
                    "RS512" => &signature::RSA_PKCS1_SHA512,
                    "PS256" => &signature::RSA_PSS_SHA256,
                    "PS384" => &signature::RSA_PSS_SHA384,
                    _ => &signature::RSA_PSS_SHA512,
                };
                let mut sig = vec![0; k.public().modulus_len()];
                k.sign(padding, &rng, msg, &mut sig).expect("sign");
                sig
            }
        }
    }

    fn token_with(&self, header: &Value, claims: &Value) -> String {
        let signed = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let sig = b64(self.sign_bytes(signed.as_bytes()));
        format!("{signed}.{sig}")
    }

    fn token(&self, claims: &Value) -> String {
        self.token_with(
            &json!({"alg": self.alg(), "kid": self.kid, "typ": "JWT"}),
            claims,
        )
    }
}

// ---- IdP ----------------------------------------------------------------------------------

#[derive(Default)]
struct IdpState {
    jwks: Vec<Value>,
    down: bool,
    /// Accepts requests and never answers them.
    hang: bool,
    jwks_hits: usize,
    /// Overrides parts of the discovery document.
    discovery: Option<Value>,
}

#[derive(Clone)]
struct Idp {
    base: String,
    state: Arc<Mutex<IdpState>>,
}

impl Idp {
    async fn start(keys: &[&TestKey]) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let idp = Self {
            base: format!("http://{}", listener.local_addr().expect("addr")),
            state: Arc::default(),
        };
        idp.set_keys(keys);
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        idp
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, IdpState> {
        self.state.lock().expect("idp state")
    }

    fn set_keys(&self, keys: &[&TestKey]) {
        self.lock().jwks = keys.iter().map(|k| k.jwk()).collect();
    }

    fn set_down(&self, down: bool) {
        self.lock().down = down;
    }

    fn set_hang(&self) {
        self.lock().hang = true;
    }

    fn hits(&self) -> usize {
        self.lock().jwks_hits
    }

    /// Claims of a good access token from this IdP.
    fn claims(&self) -> Value {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        json!({
            "iss": self.base,
            "sub": "user-1",
            "aud": "ferroacs-api",
            "scope": "openid profile",
            "iat": now,
            "exp": now + 300,
        })
    }

    /// Claims with `changes` applied; a `null` change removes the claim.
    fn claims_with(&self, changes: &Value) -> Value {
        let mut claims = self.claims();
        let map = claims.as_object_mut().expect("object");
        for (k, v) in changes.as_object().expect("object") {
            if v.is_null() {
                map.remove(k);
            } else {
                map.insert(k.clone(), v.clone());
            }
        }
        claims
    }
}

async fn discovery(State(idp): State<Idp>) -> Result<Json<Value>, StatusCode> {
    let hang = idp.lock().hang;
    if hang {
        std::future::pending::<()>().await;
    }
    let s = idp.lock();
    if s.down {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let mut doc = json!({
        "issuer": idp.base,
        "jwks_uri": format!("{}/jwks", idp.base),
        "authorization_endpoint": format!("{}/authorize", idp.base),
        "token_endpoint": format!("{}/token", idp.base),
    });
    if let Some(Value::Object(o)) = &s.discovery {
        for (k, v) in o {
            doc[k] = v.clone();
        }
    }
    Ok(Json(doc))
}

async fn jwks(State(idp): State<Idp>) -> Result<Json<Value>, StatusCode> {
    let mut s = idp.lock();
    s.jwks_hits += 1;
    if s.down {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    Ok(Json(json!({ "keys": s.jwks })))
}

// ---- setup --------------------------------------------------------------------------------

fn provider_toml(id: &str, issuer: &str, extra: &str) -> String {
    format!(
        r#"
        [providers.{id}]
        display_name = "{id}"
        issuer = "{issuer}"
        [providers.{id}.ui]
        client_id = "ferroacs-ui"
        {extra}
        "#
    )
}

fn api_toml(id: &str, issuer: &str) -> String {
    provider_toml(
        id,
        issuer,
        &format!(
            "[providers.{id}.api]\naudience = \"ferroacs-api\"\nalgorithms = [\"RS256\", \"PS256\", \"ES256\", \"ES384\", \"EdDSA\"]"
        ),
    )
}

fn providers_from(toml: &str, policy: CachePolicy) -> Providers {
    let config: OidcConfig = toml::from_str(toml).expect("config");
    config.validate().expect("valid config");
    Providers::new(&config, policy).expect("providers")
}

fn providers(idp: &Idp, policy: CachePolicy) -> Providers {
    providers_from(&api_toml("staff", &idp.base), policy)
}

/// Nothing is refetched or retried unless a test asks for it.
fn patient() -> CachePolicy {
    CachePolicy {
        max_age: Duration::from_secs(3600),
        unknown_kid_interval: Duration::from_secs(3600),
        backoff_min: Duration::from_secs(3600),
        backoff_max: Duration::from_secs(3600),
    }
}

/// Every unknown `kid` and every failure is retried at once.
fn eager() -> CachePolicy {
    CachePolicy {
        unknown_kid_interval: Duration::ZERO,
        backoff_min: Duration::ZERO,
        ..patient()
    }
}

/// Polls until `check` returns something.
async fn eventually<T>(check: impl Fn() -> Option<T>) -> T {
    for _ in 0..500 {
        if let Some(found) = check() {
            return found;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached");
}

async fn rejection(providers: &Providers, token: &str) -> Rejection {
    match providers.verify_access_token(token).await {
        Err(TokenError::Invalid(r)) => r,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

// ---- tests --------------------------------------------------------------------------------

#[tokio::test]
async fn accepts_a_valid_access_token() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers(&idp, patient());
    let token = key.token(&idp.claims());
    assert!(looks_like_jwt(&token));
    let v = p.verify_access_token(&token).await.expect("valid");
    assert_eq!(v.provider.as_str(), "staff");
    assert_eq!(v.issuer, idp.base);
    assert_eq!(v.subject.as_str(), "user-1");
    assert_eq!(v.claims["scope"], "openid profile");
}

#[tokio::test]
async fn accepts_every_supported_key_type() {
    let keys = [
        TestKey::es256("es256"),
        TestKey::es384("es384"),
        TestKey::ed25519("ed"),
        TestKey::rsa("rs256", "RS256"),
        TestKey::rsa("ps256", "PS256"),
    ];
    let idp = Idp::start(&keys.iter().collect::<Vec<_>>()).await;
    let p = providers(&idp, patient());
    for key in &keys {
        let token = key.token(&idp.claims());
        p.verify_access_token(&token).await.expect(key.kid);
    }
}

#[tokio::test]
async fn configurable_subject_claim() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let toml = format!(
        "{}[providers.staff.claims]\nsubject = \"oid\"\n",
        api_toml("staff", &idp.base)
    );
    let p = providers_from(&toml, patient());
    let token = key.token(&idp.claims_with(&json!({"oid": "object-7"})));
    let v = p.verify_access_token(&token).await.expect("valid");
    assert_eq!(v.subject.as_str(), "object-7");
    let without = key.token(&idp.claims());
    assert_eq!(rejection(&p, &without).await, Rejection::Subject);
}

#[tokio::test]
async fn rejects_bad_claims() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers(&idp, patient());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    let cases = [
        (json!({"iss": null}), Rejection::NoIssuer),
        (json!({"iss": 7}), Rejection::NoIssuer),
        (
            json!({"iss": "https://evil.example"}),
            Rejection::UnknownIssuer,
        ),
        (
            json!({"iss": format!("{}/", idp.base)}),
            Rejection::UnknownIssuer,
        ),
        (json!({"aud": null}), Rejection::Audience),
        (json!({"aud": "other-api"}), Rejection::Audience),
        (json!({"aud": ["ferroacs-api", 1]}), Rejection::Audience),
        (json!({"exp": null}), Rejection::Expiry),
        (json!({"exp": "9999999999"}), Rejection::Expiry),
        (json!({"exp": now - 120}), Rejection::Expired),
        (json!({"nbf": now + 120}), Rejection::NotYetValid),
        (json!({"nbf": "0"}), Rejection::NotYetValid),
        (json!({"sub": null}), Rejection::Subject),
        (json!({"sub": 5}), Rejection::Subject),
        (json!({"sub": ""}), Rejection::Subject),
        (json!({"sub": "x".repeat(256)}), Rejection::Subject),
    ];
    for (change, expected) in cases {
        let token = key.token(&idp.claims_with(&change));
        assert_eq!(rejection(&p, &token).await, expected, "{change}");
    }
}

#[tokio::test]
async fn allows_a_minute_of_clock_skew_and_audience_lists() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers(&idp, patient());
    let now = OffsetDateTime::now_utc().unix_timestamp();
    for change in [
        json!({"exp": now - 30}),
        json!({"nbf": now + 30}),
        json!({"nbf": now - 30}),
        json!({"aud": ["account", "ferroacs-api"]}),
        // Entra puts `scp` where others put `scope`.
        json!({"scope": null, "scp": "access"}),
    ] {
        let token = key.token(&idp.claims_with(&change));
        p.verify_access_token(&token)
            .await
            .unwrap_or_else(|e| panic!("{change}: {e}"));
    }
}

#[tokio::test]
async fn rejects_id_tokens_as_bearer_tokens() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers(&idp, patient());
    for change in [
        json!({"nonce": "n-0S6"}),
        json!({"aud": ["ferroacs-api", "ferroacs-ui"]}),
        json!({"scope": null}),
    ] {
        let token = key.token(&idp.claims_with(&change));
        assert!(
            matches!(rejection(&p, &token).await, Rejection::NotAccessToken(_)),
            "{change}"
        );
    }
    // A real ID token: UI audience only.
    let id_token =
        key.token(&idp.claims_with(&json!({"aud": "ferroacs-ui", "scope": null, "nonce": "n"})));
    assert_eq!(rejection(&p, &id_token).await, Rejection::Audience);

    let typed = |typ: Option<&str>| {
        let mut header = json!({"alg": "ES256", "kid": "k1"});
        if let Some(t) = typ {
            header["typ"] = json!(t);
        }
        key.token_with(&header, &idp.claims())
    };
    for typ in [
        None,
        Some("at+jwt"),
        Some("AT+JWT"),
        Some("application/at+jwt"),
        Some("JWT"),
    ] {
        p.verify_access_token(&typed(typ))
            .await
            .unwrap_or_else(|e| panic!("{typ:?}: {e}"));
    }
    for typ in ["id+jwt", "logout+jwt", "application/jwt", ""] {
        assert!(
            matches!(
                rejection(&p, &typed(Some(typ))).await,
                Rejection::NotAccessToken(_)
            ),
            "{typ}"
        );
    }
}

#[tokio::test]
async fn rejects_forged_signatures_and_algorithms() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers(&idp, patient());
    let claims = idp.claims();
    let good = key.token(&claims);
    let payload = b64(claims.to_string());

    let none = format!(
        "{}.{payload}.",
        b64(json!({"alg": "none", "kid": "k1"}).to_string())
    );
    assert_eq!(rejection(&p, &none).await, JwsError::Malformed.into());

    // HS256 keyed with the public key.
    let signed = format!(
        "{}.{payload}",
        b64(json!({"alg": "HS256", "kid": "k1"}).to_string())
    );
    let secret = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key.jwk().to_string().as_bytes());
    let hs = format!(
        "{signed}.{}",
        b64(ring::hmac::sign(&secret, signed.as_bytes()))
    );
    assert_eq!(rejection(&p, &hs).await, JwsError::Algorithm.into());

    // An allowed algorithm that does not fit the key.
    let mismatched = key.token_with(&json!({"alg": "RS256", "kid": "k1"}), &claims);
    assert_eq!(rejection(&p, &mismatched).await, JwsError::Algorithm.into());

    let critical = key.token_with(
        &json!({"alg": "ES256", "kid": "k1", "crit": ["exp"]}),
        &claims,
    );
    assert_eq!(rejection(&p, &critical).await, JwsError::Critical.into());

    // Another key claiming the same kid.
    let imposter = TestKey::es256("k1").token(&claims);
    assert_eq!(rejection(&p, &imposter).await, JwsError::Signature.into());

    // A changed payload under the old signature.
    let signature = good.rsplit('.').next().expect("signature");
    let header = good.split('.').next().expect("header");
    let other = b64(idp.claims_with(&json!({"sub": "admin"})).to_string());
    let tampered = format!("{header}.{other}.{signature}");
    assert_eq!(rejection(&p, &tampered).await, JwsError::Signature.into());

    let no_kid = key.token_with(&json!({"alg": "ES256"}), &claims);
    assert_eq!(rejection(&p, &no_kid).await, Rejection::UnknownKid);

    for junk in ["", "a.b", "a.b.c", "!!.!!.!!", &format!("{good}.x")] {
        assert_eq!(
            rejection(&p, junk).await,
            JwsError::Malformed.into(),
            "{junk}"
        );
    }
}

#[tokio::test]
async fn ignores_symmetric_and_undersized_keys() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    // A 1024-bit modulus, an HMAC secret and an encryption key next to a good key.
    let modulus = b64([[0x80].as_slice(), &[1; 127]].concat());
    idp.lock().jwks.extend([
        json!({"kty": "RSA", "kid": "weak", "n": modulus, "e": "AQAB"}),
        json!({"kty": "oct", "kid": "hmac", "k": b64([7; 32])}),
        json!({"kty": "RSA", "kid": "enc", "use": "enc", "n": modulus, "e": "AQAB"}),
    ]);
    let p = providers(&idp, patient());
    p.verify_access_token(&key.token(&idp.claims()))
        .await
        .expect("the good key");
    for kid in ["weak", "hmac", "enc"] {
        let token = key.token_with(&json!({"alg": "RS256", "kid": kid}), &idp.claims());
        assert_eq!(rejection(&p, &token).await, Rejection::UnknownKid, "{kid}");
    }
}

#[tokio::test]
async fn only_configured_algorithms_are_accepted() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = providers_from(
        &provider_toml(
            "staff",
            &idp.base,
            "[providers.staff.api]\naudience = \"ferroacs-api\"\nalgorithms = [\"RS256\"]",
        ),
        patient(),
    );
    let token = key.token(&idp.claims());
    assert_eq!(rejection(&p, &token).await, JwsError::Algorithm.into());
    assert_eq!(idp.hits(), 0, "rejected before fetching keys");
}

#[tokio::test]
async fn unknown_kid_refetches_the_jwks() {
    let (old, new) = (TestKey::es256("old"), TestKey::es256("new"));
    let idp = Idp::start(&[&old]).await;
    let p = providers(&idp, eager());
    p.verify_access_token(&old.token(&idp.claims()))
        .await
        .expect("old key");
    p.verify_access_token(&old.token(&idp.claims()))
        .await
        .expect("cached");
    assert_eq!(idp.hits(), 1);

    idp.set_keys(&[&new]);
    p.verify_access_token(&new.token(&idp.claims()))
        .await
        .expect("rotated key");
    assert_eq!(idp.hits(), 2);
    // The withdrawn key went with the refresh.
    assert_eq!(
        rejection(&p, &old.token(&idp.claims())).await,
        Rejection::UnknownKid
    );
}

#[tokio::test]
async fn unknown_kid_refetches_are_rate_limited() {
    let (old, new) = (TestKey::es256("old"), TestKey::es256("new"));
    let idp = Idp::start(&[&old]).await;
    let p = providers(&idp, patient());
    p.verify_access_token(&old.token(&idp.claims()))
        .await
        .expect("old key");
    idp.set_keys(&[&old, &new]);
    for _ in 0..3 {
        assert_eq!(
            rejection(&p, &new.token(&idp.claims())).await,
            Rejection::UnknownKid
        );
    }
    assert_eq!(idp.hits(), 1);
}

#[tokio::test]
async fn concurrent_requests_share_one_fetch() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let p = Arc::new(providers(&idp, patient()));
    let token = key.token(&idp.claims());
    let tasks: Vec<_> = (0..20)
        .map(|_| {
            let (p, token) = (Arc::clone(&p), token.clone());
            tokio::spawn(async move { p.verify_access_token(&token).await.map(|_| ()) })
        })
        .collect();
    for t in tasks {
        t.await.expect("task").expect("valid");
    }
    assert_eq!(idp.hits(), 1);
}

#[tokio::test]
async fn old_keys_survive_an_outage() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let policy = CachePolicy {
        max_age: Duration::ZERO,
        ..eager()
    };
    let p = providers(&idp, policy);
    let token = key.token(&idp.claims());
    p.verify_access_token(&token).await.expect("first");
    idp.set_down(true);
    p.verify_access_token(&token).await.expect("stale keys");
    // The refresh runs in the background.
    let status = eventually(|| {
        let (_, status) = p.status().next().expect("status");
        status.last_error.is_some().then_some(status)
    })
    .await;
    assert!(status.up);
    assert!(status.last_jwks_refresh.is_some());
}

#[tokio::test]
async fn a_hanging_idp_does_not_delay_requests_that_old_keys_can_serve() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let policy = CachePolicy {
        max_age: Duration::ZERO,
        ..eager()
    };
    let p = providers(&idp, policy);
    let token = key.token(&idp.claims());
    p.verify_access_token(&token).await.expect("first");
    idp.set_hang();
    // Well below the client's request timeout: the first request starts the refresh, the
    // second finds it running.
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_secs(2), p.verify_access_token(&token))
            .await
            .expect("not delayed")
            .expect("stale keys");
    }
}

#[tokio::test]
async fn old_keys_are_refreshed_in_the_background() {
    let (old, new) = (TestKey::es256("k1"), TestKey::es256("k1"));
    let idp = Idp::start(&[&old]).await;
    let policy = CachePolicy {
        max_age: Duration::ZERO,
        ..eager()
    };
    let p = providers(&idp, policy);
    p.verify_access_token(&old.token(&idp.claims()))
        .await
        .expect("first");
    // Same `kid`, so only the age can cause the refresh.
    idp.set_keys(&[&new]);
    let token = new.token(&idp.claims());
    for _ in 0..500 {
        if p.verify_access_token(&token).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the keys were not refreshed");
}

#[tokio::test]
async fn every_key_of_a_duplicated_kid_is_usable() {
    let keys = [
        TestKey::es256("k1"),
        TestKey::es256("k1"),
        TestKey::ed25519("k1"),
        TestKey::rsa("k1", "RS256"),
        TestKey::rsa("k1", "PS256"),
    ];
    let idp = Idp::start(&[]).await;
    // The RSA keys are each restricted to their own algorithm.
    idp.lock().jwks = keys
        .iter()
        .map(|k| {
            let mut jwk = k.jwk();
            jwk["alg"] = json!(k.alg());
            jwk
        })
        .collect();
    let p = providers(&idp, patient());
    for key in &keys {
        let token = key.token(&idp.claims());
        let verified = p.verify_access_token(&token).await;
        assert!(verified.is_ok(), "{}: {verified:?}", key.alg());
    }
    // Sharing a `kid` does not make a stranger's signature good.
    let stranger = TestKey::es256("k1").token(&idp.claims());
    assert_eq!(rejection(&p, &stranger).await, JwsError::Signature.into());
    let wrong_alg = TestKey::es384("k1").token(&idp.claims());
    assert_eq!(rejection(&p, &wrong_alg).await, JwsError::Algorithm.into());
}

#[tokio::test]
async fn an_unreachable_provider_is_unavailable_until_retried() {
    let (staff_key, partner_key) = (TestKey::es256("s"), TestKey::es256("p"));
    let staff = Idp::start(&[&staff_key]).await;
    let partners = Idp::start(&[&partner_key]).await;
    partners.set_down(true);
    let toml = format!(
        "{}{}",
        api_toml("staff", &staff.base),
        api_toml("partners", &partners.base)
    );
    let token = partner_key.token(&partners.claims());

    let p = providers_from(&toml, eager());
    assert_eq!(
        p.verify_access_token(&token).await.expect_err("down"),
        TokenError::Unavailable("partners".parse().expect("id"))
    );
    // The other provider is unaffected.
    p.verify_access_token(&staff_key.token(&staff.claims()))
        .await
        .expect("staff");
    let up: Vec<bool> = p.status().map(|(_, s)| s.up).collect();
    assert_eq!(up, [true, false]);

    partners.set_down(false);
    p.verify_access_token(&token).await.expect("recovered");
    assert!(p.status().all(|(_, s)| s.up && s.last_error.is_none()));

    // With backoff, the retry waits.
    partners.set_down(true);
    let p = providers_from(&toml, patient());
    assert!(p.verify_access_token(&token).await.is_err());
    partners.set_down(false);
    assert!(matches!(
        p.verify_access_token(&token).await,
        Err(TokenError::Unavailable(_))
    ));
}

#[tokio::test]
async fn discovery_must_name_the_configured_issuer_and_https_keys() {
    let key = TestKey::es256("k1");
    for (doc, expected) in [
        (json!({"issuer": "https://evil.example"}), "expected"),
        (
            json!({"jwks_uri": "http://idp.example.com/jwks"}),
            "does not use https",
        ),
    ] {
        let idp = Idp::start(&[&key]).await;
        idp.lock().discovery = Some(doc);
        let p = providers(&idp, patient());
        assert!(matches!(
            p.verify_access_token(&key.token(&idp.claims())).await,
            Err(TokenError::Unavailable(_))
        ));
        let (_, status) = p.status().next().expect("status");
        let error = status.last_error.expect("error");
        assert!(error.contains(expected), "{error}");
        assert_eq!(idp.hits(), 0);
    }
}

#[tokio::test]
async fn discovery_url_overrides_where_discovery_is_fetched() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    // The issuer is the browser-facing URL, which the server cannot reach.
    let issuer = "http://localhost:1/realms/ferroacs";
    idp.lock().discovery = Some(json!({ "issuer": issuer }));
    let toml = provider_toml(
        "staff",
        issuer,
        "[providers.staff.api]\naudience = \"ferroacs-api\"\nalgorithms = [\"ES256\"]\n",
    )
    .replace(
        "display_name = \"staff\"",
        &format!(
            "display_name = \"staff\"\ndiscovery_url = \"{}/.well-known/openid-configuration\"",
            idp.base
        ),
    );
    let p = providers_from(&toml, patient());
    let token = key.token(&idp.claims_with(&json!({ "iss": issuer })));
    p.verify_access_token(&token).await.expect("valid");
}

#[tokio::test]
async fn ui_login_needs_secure_endpoints() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    for (changes, expected) in [
        (json!({"token_endpoint": null}), "no token_endpoint"),
        (
            json!({"authorization_endpoint": null}),
            "no authorization_endpoint",
        ),
        (
            json!({"token_endpoint": "http://idp.example.com/token"}),
            "does not use https",
        ),
        (
            json!({"authorization_endpoint": "http://idp.example.com/auth"}),
            "does not use https",
        ),
        (
            json!({"end_session_endpoint": "http://idp.example.com/logout"}),
            "does not use https",
        ),
    ] {
        idp.lock().discovery = Some(changes.clone());
        let p = providers(&idp, patient());
        let cache = &p.all[0].cache;
        assert!(cache.metadata().await.is_none(), "{changes}");
        let error = cache.status().last_error.expect("error");
        assert!(error.contains(expected), "{changes}: {error}");
        // A provider without UI login does not use these endpoints.
        let toml = api_toml("staff", &idp.base).replace(
            "[providers.staff.ui]\n        client_id = \"ferroacs-ui\"\n",
            "",
        );
        let api_only = providers_from(&toml, patient());
        assert!(api_only.all[0].config.ui.is_none());
        assert!(
            api_only.all[0].cache.metadata().await.is_some(),
            "{changes}"
        );
    }
}

/// No request is needed for a provider to be discovered, or to come back.
#[tokio::test]
async fn providers_are_discovered_and_retried_in_the_background() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    idp.set_down(true);
    let p = Arc::new(providers(&idp, eager()));
    p.spawn_refresh();
    let status = || p.all[0].cache.status();
    eventually(|| status().last_error).await;
    assert!(!status().up);
    idp.set_down(false);
    eventually(|| status().up.then_some(())).await;
    assert_eq!(status().last_error, None);
    // The tasks keep no handle that would keep the providers, and so themselves, alive.
    let alive = Arc::downgrade(&p);
    drop(p);
    assert!(alive.upgrade().is_none());
}

/// Old data is refreshed without a request, too.
#[tokio::test]
async fn old_discovery_is_refreshed_without_a_request() {
    let key = TestKey::es256("k1");
    let idp = Idp::start(&[&key]).await;
    let policy = CachePolicy {
        max_age: Duration::from_millis(50),
        ..eager()
    };
    let p = Arc::new(providers(&idp, policy));
    p.spawn_refresh();
    eventually(|| (idp.hits() >= 3).then_some(())).await;
}

#[tokio::test]
async fn routes_by_exact_issuer() {
    let (staff_key, partner_key) = (TestKey::es256("k1"), TestKey::es256("k2"));
    let staff = Idp::start(&[&staff_key]).await;
    let partners = Idp::start(&[&partner_key]).await;
    let ui_only = Idp::start(&[&staff_key]).await;
    let toml = format!(
        "{}{}{}",
        api_toml("staff", &staff.base),
        api_toml("partners", &partners.base),
        provider_toml("ui-only", &ui_only.base, "")
    );
    let p = providers_from(&toml, patient());
    for (idp, key, id) in [
        (&staff, &staff_key, "staff"),
        (&partners, &partner_key, "partners"),
    ] {
        let v = p
            .verify_access_token(&key.token(&idp.claims()))
            .await
            .expect(id);
        assert_eq!(v.provider.as_str(), id);
    }
    let before = (staff.hits(), partners.hits());
    // Signed by one provider's key but naming the other: only the named one is consulted.
    let crossed = staff_key.token(&partners.claims());
    assert_eq!(rejection(&p, &crossed).await, Rejection::UnknownKid);
    assert_eq!(staff.hits(), before.0);

    let unknown = staff_key.token(&staff.claims_with(&json!({"iss": "https://other.example"})));
    assert_eq!(rejection(&p, &unknown).await, Rejection::UnknownIssuer);

    let no_api = staff_key.token(&ui_only.claims());
    assert_eq!(rejection(&p, &no_api).await, Rejection::NoApi);
    assert_eq!(ui_only.hits(), 0);
    assert_eq!((staff.hits(), partners.hits()), before);
}

#[test]
fn jwt_shape() {
    assert!(looks_like_jwt("aGVhZA.Ym9keQ.c2ln-_"));
    for no in [
        "fa_0123456789abcdef",
        "a.b",
        "a.b.c.d",
        "a..c",
        "a.b.",
        "a.b.c=",
        "a b.c.d",
    ] {
        assert!(!looks_like_jwt(no), "{no}");
    }
}
