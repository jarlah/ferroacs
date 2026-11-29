//! A small in-process IdP: discovery, keys, and a token endpoint that is strict with both a
//! confidential UI client and a public CLI client (authorization code, device and refresh
//! grants, and revocation).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::routing::{get, post};
use axum::{Form, Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use reqwest::Url;
use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// The UI client's secret, with characters that `client_secret_basic` has to form-encode.
pub const SECRET: &str = "s3cret +&:%/=";
pub const CLI_CLIENT: &str = "ferroacs-cli";
pub const AUDIENCE: &str = "ferroacs-api";

struct Signer(EcdsaKeyPair);

impl Signer {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let alg = &ECDSA_P256_SHA256_FIXED_SIGNING;
        let doc = EcdsaKeyPair::generate_pkcs8(alg, &rng).unwrap();
        Self(EcdsaKeyPair::from_pkcs8(alg, doc.as_ref(), &rng).unwrap())
    }

    fn jwk(&self) -> Value {
        let point = &self.0.public_key().as_ref()[1..];
        json!({"kty": "EC", "crv": "P-256", "kid": "k1", "use": "sig",
               "x": URL_SAFE_NO_PAD.encode(&point[..32]),
               "y": URL_SAFE_NO_PAD.encode(&point[32..])})
    }

    fn sign(&self, claims: &Value) -> String {
        let b64 = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = json!({"alg": "ES256", "kid": "k1", "typ": "JWT"});
        let signed = format!("{}.{}", b64(&header), b64(claims));
        let signature = self
            .0
            .sign(&SystemRandom::new(), signed.as_bytes())
            .unwrap();
        format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
    }
}

/// An authorization code waiting to be exchanged.
struct Code {
    client_id: String,
    challenge: String,
    redirect_uri: String,
    claims: Value,
    /// Signed when the code is made, with the key of whoever made it.
    id_token: String,
}

/// A device authorization waiting to be approved.
struct Device {
    user_code: String,
    challenge: String,
    /// `Some(Err)` once refused.
    answer: Option<Result<Value, ()>>,
}

#[derive(Default)]
pub struct IdpState {
    codes: HashMap<String, Code>,
    devices: HashMap<String, Device>,
    /// Live refresh tokens and whom they are for; each is good for one use.
    pub refresh_tokens: HashMap<String, Value>,
    issued: u32,
    /// Lifetime of access tokens in seconds.
    pub access_lifetime: i64,
    pub refreshes: u32,
    pub revoked: Vec<String>,
    /// The `audience` and `scope` of the latest request to sign in with the CLI client.
    pub asked: Option<(Option<String>, Option<String>)>,
}

#[derive(Clone)]
pub struct Idp {
    pub base: String,
    key: Arc<Signer>,
    state: Arc<Mutex<IdpState>>,
}

/// `claims` over `defaults`; `null` removes one.
fn overlay(mut defaults: Value, claims: &Value) -> Value {
    let map = defaults.as_object_mut().unwrap();
    for (k, v) in claims.as_object().unwrap() {
        if v.is_null() {
            map.remove(k);
        } else {
            map.insert(k.clone(), v.clone());
        }
    }
    defaults
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

impl Idp {
    pub async fn start() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let idp = Self {
            base: format!("http://{}", listener.local_addr().unwrap()),
            key: Arc::new(Signer::new()),
            state: Arc::default(),
        };
        idp.state().access_lifetime = 300;
        let app = Router::new()
            .route("/.well-known/openid-configuration", get(discovery))
            .route("/jwks", get(jwks))
            .route("/device", post(device))
            .route("/token", post(token))
            .route("/revoke", post(revoke))
            .with_state(idp.clone());
        tokio::spawn(async move { axum::serve(listener, app).await });
        idp
    }

    /// The same IdP signing with a key it does not publish.
    pub fn with_another_key(&self) -> Self {
        Self {
            key: Arc::new(Signer::new()),
            ..self.clone()
        }
    }

    pub fn state(&self) -> MutexGuard<'_, IdpState> {
        self.state.lock().unwrap()
    }

    /// An access token for this API, with `claims` over the defaults.
    pub fn access_token(&self, claims: &Value) -> String {
        let lifetime = self.state().access_lifetime;
        let defaults = json!({
            "iss": self.base, "aud": AUDIENCE, "sub": "sub-1", "scope": "openid",
            "iat": now(), "exp": now() + lifetime,
        });
        self.key.sign(&overlay(defaults, claims))
    }

    fn id_token(&self, client_id: &str, nonce: Option<&str>, claims: &Value) -> String {
        let defaults = json!({
            "iss": self.base, "aud": client_id, "nonce": nonce,
            "iat": now(), "exp": now() + 300, "sub": "sub-1", "sid": "sid-1",
        });
        self.key.sign(&overlay(defaults, claims))
    }

    /// A back-channel logout token for the UI client, with `claims` over the defaults.
    pub fn logout_token(&self, claims: &Value) -> String {
        let jti = {
            let mut s = self.state();
            s.issued += 1;
            format!("logout-{}", s.issued)
        };
        let defaults = json!({
            "iss": self.base, "aud": "ferroacs-ui", "iat": now(), "exp": now() + 120,
            "jti": jti, "events": {"http://schemas.openid.net/event/backchannel-logout": {}},
        });
        self.key.sign(&overlay(defaults, claims))
    }

    /// What the IdP does once the person has signed in: takes the authorization request and
    /// returns a code. The tokens it is good for hold `claims` over the defaults.
    pub fn authorize(&self, request: &Url, claims: &Value) -> String {
        let query: HashMap<_, _> = request.query_pairs().into_owned().collect();
        assert_eq!(query["code_challenge_method"], "S256");
        let nonce = query.get("nonce").map(String::as_str);
        let id_token = self.id_token(&query["client_id"], nonce, claims);
        let mut s = self.state();
        s.issued += 1;
        let code = format!("code-{}", s.issued);
        if query["client_id"] == CLI_CLIENT {
            s.asked = Some((query.get("audience").cloned(), query.get("scope").cloned()));
        }
        s.codes.insert(
            code.clone(),
            Code {
                client_id: query["client_id"].clone(),
                challenge: query["code_challenge"].clone(),
                redirect_uri: query["redirect_uri"].clone(),
                claims: claims.clone(),
                id_token,
            },
        );
        code
    }

    /// The person enters `user_code` and approves (`Some`) or refuses the device.
    pub fn decide(&self, user_code: &str, claims: Option<Value>) {
        let mut s = self.state();
        let device = s
            .devices
            .values_mut()
            .find(|d| d.user_code == user_code)
            .expect("a pending device");
        device.answer = Some(claims.ok_or(()));
    }

    /// The tokens of a CLI sign-in.
    fn grant(&self, claims: Value) -> Json<Value> {
        let access_token = self.access_token(&claims);
        let mut s = self.state();
        s.issued += 1;
        let refresh_token = format!("refresh-{}", s.issued);
        s.refresh_tokens.insert(refresh_token.clone(), claims);
        Json(json!({
            "access_token": access_token, "token_type": "Bearer",
            "refresh_token": refresh_token, "expires_in": s.access_lifetime,
        }))
    }
}

async fn discovery(State(idp): State<Idp>) -> Json<Value> {
    let base = &idp.base;
    Json(json!({
        "issuer": base,
        "jwks_uri": format!("{base}/jwks"),
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "device_authorization_endpoint": format!("{base}/device"),
        "revocation_endpoint": format!("{base}/revoke"),
        "end_session_endpoint": format!("{base}/logout"),
        "authorization_response_iss_parameter_supported": true,
    }))
}

async fn jwks(State(idp): State<Idp>) -> Json<Value> {
    Json(json!({ "keys": [idp.key.jwk()] }))
}

type Refused = (StatusCode, Json<Value>);

fn refuse(error: &str) -> Refused {
    (StatusCode::BAD_REQUEST, Json(json!({ "error": error })))
}

/// The public client names itself and sends no secret.
fn public_client(headers: &HeaderMap, form: &HashMap<String, String>) -> Result<(), Refused> {
    let named = form.get("client_id").map(String::as_str) == Some(CLI_CLIENT);
    if named && !headers.contains_key("authorization") && !form.contains_key("client_secret") {
        Ok(())
    } else {
        Err(refuse("invalid_client"))
    }
}

async fn device(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, Refused> {
    public_client(&headers, &form)?;
    if form.get("code_challenge_method").map(String::as_str) != Some("S256") {
        return Err(refuse("invalid_request"));
    }
    let mut s = idp.state();
    s.issued += 1;
    s.asked = Some((form.get("audience").cloned(), form.get("scope").cloned()));
    let (device_code, user_code) = (format!("device-{}", s.issued), format!("CODE-{}", s.issued));
    s.devices.insert(
        device_code.clone(),
        Device {
            user_code: user_code.clone(),
            challenge: form["code_challenge"].clone(),
            answer: None,
        },
    );
    Ok(Json(json!({
        "device_code": device_code, "user_code": user_code,
        "verification_uri": format!("{}/activate", idp.base),
        "expires_in": 60, "interval": 1,
    })))
}

fn pkce_matches(form: &HashMap<String, String>, challenge: &str) -> bool {
    let verifier = form.get("code_verifier").map_or("", String::as_str);
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier)) == challenge
}

/// Checks clients like a strict IdP: the UI's Basic authentication, a code used once, its
/// redirect URI and PKCE.
async fn token(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<Json<Value>, Refused> {
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    match field("grant_type") {
        "authorization_code" => {
            let code = idp
                .state()
                .codes
                .remove(field("code"))
                .ok_or_else(|| refuse("invalid_grant"))?;
            if code.client_id == CLI_CLIENT {
                public_client(&headers, &form)?;
            } else {
                let encode =
                    |v: &str| -> String { form_urlencoded::byte_serialize(v.as_bytes()).collect() };
                let pair = format!("{}:{}", encode(&code.client_id), encode(SECRET));
                let expected = format!("Basic {}", STANDARD.encode(pair));
                if headers.get("authorization").and_then(|v| v.to_str().ok())
                    != Some(expected.as_str())
                {
                    return Err(refuse("invalid_client"));
                }
            }
            if !pkce_matches(&form, &code.challenge) || field("redirect_uri") != code.redirect_uri {
                return Err(refuse("invalid_grant"));
            }
            if code.client_id == CLI_CLIENT {
                return Ok(idp.grant(code.claims));
            }
            Ok(Json(json!({
                "access_token": "unused", "token_type": "Bearer", "id_token": code.id_token,
            })))
        }
        "urn:ietf:params:oauth:grant-type:device_code" => {
            public_client(&headers, &form)?;
            let claims = {
                let mut s = idp.state();
                let device = s
                    .devices
                    .get(field("device_code"))
                    .ok_or_else(|| refuse("invalid_grant"))?;
                if !pkce_matches(&form, &device.challenge) {
                    return Err(refuse("invalid_grant"));
                }
                if device.answer.is_none() {
                    return Err(refuse("authorization_pending"));
                }
                let answer = s.devices.remove(field("device_code")).unwrap().answer;
                answer.unwrap().map_err(|()| refuse("access_denied"))?
            };
            Ok(idp.grant(claims))
        }
        "refresh_token" => {
            public_client(&headers, &form)?;
            let claims = {
                let mut s = idp.state();
                let claims = s
                    .refresh_tokens
                    .remove(field("refresh_token"))
                    .ok_or_else(|| refuse("invalid_grant"))?;
                s.refreshes += 1;
                claims
            };
            Ok(idp.grant(claims))
        }
        _ => Err(refuse("unsupported_grant_type")),
    }
}

async fn revoke(
    State(idp): State<Idp>,
    headers: HeaderMap,
    Form(form): Form<HashMap<String, String>>,
) -> Result<(), Refused> {
    public_client(&headers, &form)?;
    let token = form.get("token").ok_or_else(|| refuse("invalid_request"))?;
    let mut s = idp.state();
    s.refresh_tokens.remove(token);
    s.revoked.push(token.clone());
    Ok(())
}
