# OIDC login for the UI, CLI and API

Status: proposed (ADR-0018) · Tracks issue #2

ferroacs does not become an identity provider. An operator points it at the IdP their
organisation already runs (Keycloak, Microsoft Entra ID, Auth0, Okta, …) by configuring an
issuer URL and client IDs. When OIDC is enabled it **replaces** local password login: the IdP
authenticates people, ferroacs authorises them (role from IdP claims, unit-type/profile scopes
from its own database).

## 1. Decisions at a glance

| Topic | Decision |
|---|---|
| IdPs | One OIDC issuer per deployment, discovered via `/.well-known/openid-configuration`. |
| UI | Backend-for-frontend: confidential client, authorization code + PKCE, server-side. Browser only ever holds the existing `ferroacs` session cookie. |
| CLI | `ferroacs login`: loopback redirect + PKCE (RFC 8252), falls back to device authorization grant (RFC 8628). Public client. Tokens cached and refreshed locally. |
| API | Accepts the IdP's **access token** (JWT) as `Bearer`, validated against the issuer's JWKS. Personal API tokens keep working. |
| Local login | Disabled entirely when `[oidc]` is configured: no password form, no HTTP Basic, `FERROACS_ADMIN_PASSWORD` ignored. |
| Bootstrap / recovery | `ferroacs-server user …` subcommands that write to the database directly (needs host access). |
| Provisioning | Users must exist in ferroacs by default. `jit = true` creates them on first login. |
| Roles | `admin`/`operator`/`read_only` mapped from a claim (`groups`, `roles`, …) on every login/request when `role_map` is set; otherwise the locally stored role applies. Scopes always stay local. |
| Logout | Local session removed + RP-initiated logout at the IdP + OIDC back-channel logout endpoint. |
| Dev / test IdP | Keycloak in docker compose (profile `oidc`) with an imported realm; e2e tests drive real login/logout against it. |

## 2. Configuration

```toml
[oidc]
issuer       = "https://idp.example.com/realms/ferroacs"   # must equal the `iss` claim
# Optional: where to fetch discovery/JWKS when the issuer URL isn't reachable from the server
# (docker compose: browser sees localhost:8081, the container sees keycloak:8080).
# discovery_url = "http://keycloak:8080/realms/ferroacs/.well-known/openid-configuration"
display_name = "Keycloak"            # "Sign in with <display_name>"
public_url   = "https://acs.example.com"   # used to build redirect URIs; required

[oidc.ui]
client_id     = "ferroacs-ui"
# client_secret is read from FERROACS_OIDC_CLIENT_SECRET (never from the file)
scopes        = ["openid", "profile", "email"]
session_hours = 12

[oidc.cli]
client_id = "ferroacs-cli"           # public client, no secret
scopes    = ["openid", "offline_access", "profile"]   # + provider-specific API scope

[oidc.api]
audience = "ferroacs-api"            # required `aud` on bearer access tokens
algorithms = ["RS256", "ES256"]      # allowlist; `none` and HS* are always rejected

[oidc.claims]
subject  = "sub"                     # Entra: "oid" (sub is pairwise per application)
username = "preferred_username"      # matched against users.username
name     = "name"
roles    = "groups"                  # Entra app roles: "roles"; Auth0: "https://ferroacs/roles"

[oidc.provisioning]
jit = false                          # create unknown users on first login

[oidc.role_map]                      # omit entirely => roles are managed locally
admin     = ["ferroacs-admins"]
operator  = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]
```

`GET /api/v1/auth/config` (unauthenticated) exposes the non-secret parts (`issuer`, CLI
`client_id`, CLI scopes, `audience`, `display_name`) so the CLI needs only the server URL.

Startup fails fast if `[oidc]` is present but discovery cannot be fetched, the UI secret is
missing, or `public_url` is not set. A running server re-fetches JWKS on an unknown `kid`
(rate-limited, at most once per 30 s) and refreshes discovery/JWKS hourly.

## 3. Identity, provisioning and roles

### Schema changes (migration `0008_oidc.sql`)

```sql
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users ADD COLUMN oidc_subject TEXT UNIQUE;          -- value of claims.subject

ALTER TABLE ui_sessions
    ADD COLUMN oidc_sid      TEXT,          -- IdP session id, for back-channel logout
    ADD COLUMN oidc_subject  TEXT,
    ADD COLUMN id_token      TEXT;          -- for id_token_hint on RP-initiated logout
CREATE INDEX ON ui_sessions (oidc_sid) WHERE oidc_sid IS NOT NULL;

-- Pending authorization requests. Nodes are stateless (ADR-0001), so the callback may hit
-- another node than the one that started the login.
CREATE TABLE oidc_login_states (
    state_hash    TEXT PRIMARY KEY,
    browser_hash  TEXT NOT NULL,            -- binds the flow to the browser that started it
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,            -- relative path only
    expires_at    TIMESTAMPTZ NOT NULL
);

-- Replay protection for back-channel logout tokens.
CREATE TABLE oidc_seen_jti (jti TEXT PRIMARY KEY, expires_at TIMESTAMPTZ NOT NULL);
```

Expired rows are swept by the existing maintenance task.

### Resolving a verified token to a ferroacs user

Same function for the UI callback (ID token) and API bearer tokens (access token):

1. Look up `users.oidc_subject = <subject claim>`. Found → that user.
2. Else look up `users.username = <username claim>` **with `oidc_subject IS NULL`**. Found →
   bind it (set `oidc_subject`). This is how pre-provisioned users and users from before OIDC
   was switched on get linked. If the username claim is `email`, require `email_verified = true`.
3. Else if `jit = true` → create the user (`password_hash = NULL`, role from step 4, no
   scopes). Else → `403 "not provisioned in ferroacs; ask an administrator"`.
4. Role: if `role_map` is set, take the **highest** role whose list intersects the role
   claim; no match → `403` (even for an existing user). Write the role to the DB only when it
   changed. If `role_map` is absent, keep the stored role.
5. Load scopes as today (`users::principal`).

Notes:
- A JIT-created operator/read-only user has no scopes, so they see nothing until an admin
  grants scopes. That is intended: scopes are a ferroacs concept the IdP cannot express.
- With `role_map` set, the IdP is authoritative: a `user set-role` from the CLI is overwritten
  at that user's next login. Recovery from a broken mapping means fixing the IdP group or
  removing `role_map`.
- The username/full name are refreshed from claims on every login.

### Bootstrap and recovery (`ferroacs-server` subcommands)

`ferroacs-server` gains subcommands (today it only has `--config`); the default remains `serve`:

```
ferroacs-server user create --username alice --role admin [--full-name "…"] [--oidc-subject …]
ferroacs-server user set-role --username alice --role admin
ferroacs-server user list
```

They connect with `FERROACS_DATABASE_URL`, run migrations if needed, and never start the
listeners. In docker: `docker compose exec ferroacs ferroacs-server user create …`. This is
the only way to log in when the IdP is down or misconfigured: create an API token for an existing
user (`ferroacs-server token create --username alice`), then use the CLI/API with it.

## 4. UI (Leptos)

The UI stays SSR + hydration with server functions. Tokens never reach the browser or the
WASM bundle; every `/ui-fn/*` function keeps authenticating via the `ferroacs` session cookie,
so **no server function changes**.

New axum routes in `ferroacs-server` (plain routes, not server functions, because they must do
full-page redirects):

| Route | Behaviour |
|---|---|
| `GET /auth/oidc/login?return_to=/devices` | Create `state`, `nonce`, PKCE S256 verifier and a random browser binding; store hashes in `oidc_login_states` (10 min TTL); set short-lived `ferroacs_oidc` cookie (HttpOnly, SameSite=Lax, Path=/auth/oidc) with the binding; 302 to `authorization_endpoint`. |
| `GET /auth/oidc/callback?code&state` | Require matching `state` **and** browser binding (prevents login CSRF), delete the row (single use), exchange the code (client secret + verifier), validate the ID token (sig, `iss`, `aud`=ui client, `exp`, `nonce`, `azp`), resolve the user (§3), create the `ui_sessions` row with `sid`/`sub`/`id_token`, set the `ferroacs` cookie as today, 302 to `return_to` (relative paths only — no open redirect). |
| `POST /auth/oidc/backchannel-logout` | See §6. |

Leptos changes:
- Login page: when OIDC is enabled (exposed through the existing UI context), the password
  form is replaced by a **plain `<a href="/auth/oidc/login?return_to=…">`** "Sign in with
  <display_name>" link. It must be a normal anchor, not a `leptos_router` `<A>`, so the
  browser does a full navigation.
- Callback errors (IdP `error=access_denied`, not provisioned, no role) redirect to
  `/login?error=<code>` and the page renders a human message.
- `login(username, password)` server fn returns an error when OIDC is enabled.
- `logout()` server fn deletes the session and returns the IdP logout URL
  (`end_session_endpoint?id_token_hint=…&post_logout_redirect_uri=<public_url>/login`) or
  `None`; the client then sets `window.location` to it.

Session lifetime is `session_hours`, independent of IdP token lifetimes. ferroacs does not
store refresh tokens for the UI. Back-channel logout and role re-evaluation at the next login
cover revocation.

## 5. CLI

```
ferroacs login [--device] [--no-browser]   # stores credentials for --url
ferroacs logout                            # drops cached tokens, revokes refresh token if supported
ferroacs whoami                            # GET /api/v1/me
```

1. `GET /api/v1/auth/config` → issuer, client id, scopes, audience; then IdP discovery.
2. Default: bind `127.0.0.1:0`, open the browser to the authorization URL with
   `redirect_uri=http://127.0.0.1:<port>/callback`, PKCE S256, `state`; wait for the code
   (5 min timeout), exchange it.
3. `--device`, or no browser/`DISPLAY`, or the loopback bind fails → device authorization
   grant: print `verification_uri` + `user_code` (and `verification_uri_complete`), poll the
   token endpoint honouring `interval`/`slow_down`.
4. Cache `{access_token, refresh_token, expires_at}` per server URL in
   `$XDG_CONFIG_HOME/ferroacs/credentials.json` (mode 0600). Refresh when the access token is
   within 60 s of expiry; on refresh failure, ask the user to run `ferroacs login` again.
   OS keyring support is future work.

Credential precedence: `--token`/`FERROACS_TOKEN` (API token) > cached OIDC login.
`--basic` returns a clear error when the server has OIDC enabled.

## 6. API bearer tokens

`resolve()` in `crates/ferroacs-server/src/api/mod.rs` changes like this:

- `Authorization: Bearer <x>`: if `x` has the shape of a JWT (three base64url segments) and
  OIDC is enabled → validate as an access token: signature via JWKS, `alg` in the allowlist,
  `iss`, `aud` contains `api.audience`, `exp`/`nbf` with 60 s leeway → resolve the user (§3).
  Otherwise → existing API token lookup.
- `Basic` → rejected (401) when OIDC is enabled.
- Cookie → unchanged.

Validation is local (no introspection call), so the hot path costs one JWKS cache read plus
the existing user/principal queries. Access tokens cannot be revoked before they expire. Keep
IdP access-token lifetimes short (5–15 min).

### Back-channel logout

`POST /auth/oidc/backchannel-logout` (form field `logout_token`), per OpenID Connect
Back-Channel Logout 1.0:
- Validate signature, `iss`, `aud` = UI client id, `iat` (≤ 5 min old), `events` contains
  `http://schemas.openid.net/event/backchannel-logout`, `nonce` absent, `sid` or `sub` present,
  `jti` not seen (insert into `oidc_seen_jti`).
- Delete `ui_sessions` where `oidc_sid = sid` (or `oidc_subject = sub` when only `sub` is sent).
- Return `200` with `Cache-Control: no-store`; `400` for an invalid token.

This only ends UI sessions. CLI access tokens stay valid until they expire, and refresh fails
once the IdP session is gone.

## 7. Security checklist

- PKCE S256 everywhere (the confidential UI client too); `state` + `nonce` single-use, hashed at rest.
- Login CSRF: state bound to the browser via the `ferroacs_oidc` cookie.
- `return_to` and `post_logout_redirect_uri` restricted to `public_url`.
- `alg` allowlist; reject `none`, HS* and any token whose `kid` is not in the JWKS.
- ID token `azp` checked when `aud` has several values.
- UI client secret only via env (`FERROACS_OIDC_CLIENT_SECRET`), never logged.
- `id_token` stored in `ui_sessions` is only used as `id_token_hint`. The table already only
  stores hashes of the session secret, so leaking it does not let anyone log in.
- Discovery/JWKS fetched with timeouts and over HTTPS (HTTP allowed only for loopback and
  `discovery_url` in dev, with a warning like the existing insecure-transport warnings).
- `tracing` events for login success/failure, JIT creation, role change, back-channel logout.

## 8. Provider setup

Each guide becomes a page under `docs/` once implemented. The points below are the
provider-specific traps the design has to handle.

### Keycloak (reference IdP, used in compose and tests)
- Realm `ferroacs`. Client `ferroacs-ui`: confidential, standard flow, redirect
  `<public_url>/auth/oidc/callback`, post-logout redirect `<public_url>/login`, back-channel
  logout URL `<public_url>/auth/oidc/backchannel-logout` with "session required" on.
- Client `ferroacs-cli`: public, standard flow + **OAuth 2.0 Device Authorization Grant**
  enabled, redirect `http://127.0.0.1/*`.
- Audience mapper on `ferroacs-cli` adding `ferroacs-api` to the access token `aud`.
- Group membership mapper → claim `groups`, "full group path" off, added to ID and access token.

### Microsoft Entra ID
- Two app registrations: **ferroacs-ui** (Web platform, redirect + client secret or certificate)
  and **ferroacs-cli** (Mobile & desktop, redirect `http://localhost`, "Allow public client
  flows" = yes for device code).
- Expose an API on ferroacs-ui (or a third registration) `api://ferroacs` with scope `access`;
  grant it to ferroacs-cli; CLI scope `api://ferroacs/access`; `audience = "api://ferroacs"`.
- Set `"accessTokenAcceptedVersion": 2` in the manifest, otherwise access tokens carry the v1
  issuer (`sts.windows.net`) and fail the `iss` check.
- Use **app roles** (`roles` claim) rather than groups: the groups claim contains object IDs
  and is replaced by an overage marker above 200 groups.
- `claims.subject = "oid"`: `sub` is pairwise per application, so the UI's ID token and the
  CLI's access token would otherwise resolve to different users. Username: `preferred_username` (UPN).
- Entra supports front-channel logout, **not back-channel**. Sessions end only on local logout
  or session expiry.

### Auth0
- **Regular Web Application** for the UI. **Native** application for the CLI with the Device
  Code grant enabled. An **API** with identifier `https://ferroacs` (= `audience`).
- The CLI must send `audience=https://ferroacs` in the authorize/device request, otherwise
  Auth0 issues an opaque access token that cannot be validated.
- Roles are not in tokens by default: add a post-login Action that sets a namespaced claim
  (`https://ferroacs/roles`) and point `claims.roles` at it.
- Enable RP-initiated logout (`end_session_endpoint`) in tenant settings. Whether back-channel
  logout is available depends on the plan, so check before relying on it.

### Okta / Google / generic OIDC
- Okta: use a **custom authorization server** (the org server's access tokens are not meant
  for third-party validation); add a groups claim filter; enable the device grant on the
  native app.
- Google: no groups claim and opaque access tokens. It is supported for **UI login only**,
  with `role_map` omitted (local roles). The CLI uses API tokens.
- Any other provider works if it publishes discovery + JWKS, issues JWT access tokens with a
  configurable audience, and (for `ferroacs login --device`) supports RFC 8628.

## 9. Local development (docker compose)

A `keycloak` service under compose profile `oidc`:

```yaml
  keycloak:
    profiles: [oidc]
    image: quay.io/keycloak/keycloak:26.0
    command: start-dev --import-realm
    environment:
      KC_BOOTSTRAP_ADMIN_USERNAME: admin
      KC_BOOTSTRAP_ADMIN_PASSWORD: admin
      KC_HOSTNAME: http://localhost:${FERROACS_KEYCLOAK_PORT:-8081}
      KC_HOSTNAME_BACKCHANNEL_DYNAMIC: "true"
    volumes:
      - ./docker/keycloak/ferroacs-realm.json:/opt/keycloak/data/import/ferroacs-realm.json:ro
    ports:
      - "${FERROACS_KEYCLOAK_PORT:-8081}:8080"
```

`docker/keycloak/ferroacs-realm.json` ships the two clients, the audience/group mappers, the
groups `ferroacs-admins`/`ferroacs-operators`/`ferroacs-readers` and test users:

| User / password | Group | Purpose |
|---|---|---|
| `alice` / `alice` | ferroacs-admins | admin |
| `oscar` / `oscar` | ferroacs-operators | operator |
| `rita` / `rita` | ferroacs-readers | read-only |
| `nora` / `nora` | — | no role → must be rejected |

`config/docker-oidc.toml` enables `[oidc]` with `issuer = http://localhost:8081/realms/ferroacs`
and `discovery_url = http://keycloak:8080/…` (the issuer hostname problem from §2).
`just oidc-up` starts the profile. `just run` outside docker talks to `localhost:8081` directly.

## 10. Testing

**Unit tests (no IdP):** token validation against an in-test JWKS (keys generated in the test):
wrong `iss`/`aud`, expired, `nbf` in the future, `alg=none`, HS256 with the public key as
secret, unknown `kid` → refetch, back-channel `logout_token` with `nonce`/without `events`/
replayed `jti`; role mapping (highest wins, no match → deny); subject/username binding rules;
`return_to` validation.

**e2e against Keycloak** (`crates/ferroacs-server/tests/e2e/oidc.rs`). The current e2e suite
runs on nix-managed Postgres without docker, so these tests are gated on
`FERROACS_E2E_KEYCLOAK_URL` and are skipped (with a printed notice) when it is unset. A
separate CI job starts the `keycloak` service and sets it. The test server must be reachable
from the Keycloak container for back-channel logout (`extra_hosts: host.docker.internal:host-gateway`,
`public_url` pointing there).

Scenarios, all headless with `reqwest` (cookie store on, redirects followed manually):
1. **UI login:** `GET /auth/oidc/login` → follow to Keycloak → parse `#kc-form-login` action →
   POST `alice`/`alice` → follow to `/auth/oidc/callback` → `ferroacs` cookie set →
   authenticated `/api/v1/me` returns `alice`, role `admin`.
2. **Role mapping:** `oscar` → operator, `rita` → read-only (write call → 403), `nora` → login
   rejected with `error=no_role`.
3. **Provisioning:** with `jit = false` an unknown user gets `not_provisioned`; with `jit = true`
   the user is created and has no scopes; a pre-created `alice` (via `ferroacs-server user create`)
   gets her `oidc_subject` bound on first login.
4. **Login CSRF / replay:** callback with a valid `state` but another browser's cookie → rejected;
   replaying the same callback URL → rejected.
5. **RP-initiated logout:** `logout()` → follow the returned URL → Keycloak SSO session gone
   (a new `/auth/oidc/login` shows the login form again) and the old cookie gets 401.
6. **Back-channel logout:** log in, then end the user's sessions through the Keycloak admin
   API → Keycloak POSTs `logout_token` → the ferroacs session cookie gets 401.
7. **CLI device flow:** start the device grant through the CLI library with `--no-browser`;
   the test opens `verification_uri_complete`, logs in and approves; the CLI receives tokens
   and `whoami` works; tokens expire / refresh path exercised with a short realm token lifetime.
8. **CLI loopback:** run `ferroacs login --no-browser`, which prints the URL; the test drives it
   and the CLI's loopback listener completes.
9. **API bearer:** an access token without the `ferroacs-api` audience gets 401; Basic gets 401;
   an API token still works.

No real browser (Playwright) is needed: Keycloak's login is a plain HTML form. A single
optional browser smoke test can come later.

## 11. Implementation phases

1. Config, discovery/JWKS cache, token validation + unit tests; migration; server `user`
   subcommands.
2. UI login/callback/logout routes, Leptos login page; Keycloak compose profile + realm; e2e 1–5.
3. API bearer JWTs; CLI `login`/`logout`/`whoami` with loopback + device flow; e2e 7–9.
4. Back-channel logout; e2e 6.
5. Provider docs (Keycloak, Entra, Auth0, Okta/Google) under `docs/`.

## 12. Open questions

- **Lockout risk.** Local login is off, and the server CLI is the only fallback. Is host access
  an acceptable requirement for every deployment (e.g. managed Kubernetes)?
- Should `role_map` also have a `default` role for JIT users who match no group, instead of
  denying them?
- Should more than one issuer be supported (e.g. staff IdP + contractor IdP)? Not planned now.
  The config shape (`[oidc]` table) would need to become a list.
- Should scopes ever be derivable from claims (e.g. group `ferroacs:unittype:<name>`)?
  Deferred; scopes stay local.
- Should an admin be able to see and revoke a user's active UI sessions in the UI?
