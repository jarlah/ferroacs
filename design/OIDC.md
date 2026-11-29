# OIDC login for the UI, CLI and API

Status: proposed (ADR-0018) · Tracks issue #2

ferroacs does not become an identity provider. An operator points it at the IdP their
organisation already runs (Keycloak, Microsoft Entra ID, Auth0, Okta, …) by configuring one or
more issuer URLs and client IDs. When OIDC is enabled it **replaces** local password login: the IdP
authenticates people, ferroacs authorises them (role from IdP claims, unit-type/profile scopes
from its own database).

## 1. Decisions at a glance

| Topic | Decision |
|---|---|
| IdPs | One or more OIDC providers (`[oidc.providers.<id>]`, e.g. staff Entra + contractor Auth0), each discovered via `/.well-known/openid-configuration` and configured independently (clients, claims, role/scope maps). Identities are stored as (issuer, subject). Mix-up protection: per-provider redirect URIs, provider bound to the login state, RFC 9207 `iss` check. |
| UI | Backend-for-frontend: confidential client, authorization code + PKCE, server-side. Browser only ever holds the existing `ferroacs_ui` session cookie. |
| CLI | `ferroacs login [--provider <id>]`: loopback redirect + PKCE (RFC 8252), falls back to device authorization grant (RFC 8628). Public client. Tokens cached and refreshed locally. |
| API | Accepts an IdP **access token** (JWT) as `Bearer`. It is routed to exactly one provider by its `iss` claim and validated against that provider's JWKS (signatures through the `jsonwebtoken` crate, RustCrypto backend). Personal API tokens keep working, but new ones must expire within `api_token_max_days` (default 90). |
| Local login | Disabled entirely when `[oidc]` is configured: no password form, no `POST /api/v1/login` or `/api/v1/login/token`, no `FERROACS_ADMIN_PASSWORD` bootstrap, and sessions and tokens from password logins stop working. (HTTP Basic is gone with or without OIDC.) |
| Bootstrap / recovery | `ferroacs-server user …` / `token …` subcommands that write to the database directly. This is the only break-glass path. It needs container/DB access (`docker compose exec`, `kubectl exec`, or a one-off k8s Job), and there is no password fallback. |
| Provisioning | Users must exist in ferroacs by default. `jit = true` creates them on first login. Linking an existing user by username is opt-in (`link_by_username`, off by default). |
| Roles | `admin`/`operator`/`read_only` mapped from a claim (`groups`, `roles`, …) on every login/request when `role_map` is set (no match → deny). Without `role_map`, the stored role applies and JIT users get `default_role`. |
| Scopes | Local by default. An optional `scope_map` makes the IdP authoritative for unit-type/profile scopes. |
| Sessions | Admins can list and revoke a user's UI sessions (UI + server CLI). |
| Logout | Local session removed + RP-initiated logout at the IdP + OIDC back-channel logout endpoint. |
| Dev / test IdP | [mock-oauth2-server](https://github.com/navikt/mock-oauth2-server) in docker compose (profile `oidc`) for development and the external e2e tests; an in-process IdP for everything else (§10). |

## 2. Configuration

```toml
[oidc]
# public_url       = "https://acs.example.com"   # browser-facing base URL for redirect URIs;
                                                 # defaults to the top-level `public_url`
session_hours      = 12                          # UI session lifetime, all providers
api_token_max_days = 90                          # max lifetime of personal API tokens while OIDC is on

# One table per IdP, keyed by the provider id: [oidc.providers.<id>]. The id is
# [a-z0-9-]{1,32} and is used in URLs, env vars and --provider. Every sub-table header repeats
# the id, so it is always clear which provider a table belongs to.
[oidc.providers.staff]
display_name = "Contoso"              # "Sign in with <display_name>"
issuer       = "https://idp.example.com/realms/ferroacs"   # must equal the `iss` claim; unique
# Optional: where to fetch discovery/JWKS when the issuer URL isn't reachable from the server
# (e.g. a browser sees idp.example.com, the server only an internal name).
# discovery_url = "http://idp.internal:8080/realms/ferroacs/.well-known/openid-configuration"
# username_prefix = ""                # prepended to the username claim for this provider (§2.1)

[oidc.providers.staff.ui]             # optional; omit => this provider is not offered for UI login
client_id = "ferroacs-ui"
# client secret from FERROACS_OIDC_STAFF_CLIENT_SECRET (id upper-cased, '-' => '_'), never from the file
scopes    = ["openid", "profile", "email"]
algorithms = ["RS256", "ES256"]       # ID token signature allowlist; `none` and HS* are always rejected

[oidc.providers.staff.cli]            # optional; omit => `ferroacs login` cannot use this provider
client_id = "ferroacs-cli"            # public client, no secret
scopes    = ["openid", "offline_access", "profile"]   # + provider-specific API scope

[oidc.providers.staff.api]            # optional; omit => bearer JWTs from this issuer are rejected
audience   = "ferroacs-api"           # required `aud` on bearer access tokens
algorithms = ["RS256", "ES256"]       # allowlist; `none` and HS* are always rejected

[oidc.providers.staff.claims]
subject  = "sub"                      # Entra: "oid" (sub is pairwise per application)
username = "preferred_username"       # matched against users.username (after username_prefix)
name     = "name"
roles    = "groups"                   # Entra app roles: "roles"; Auth0: "https://ferroacs/roles"
# scopes = "groups"                   # claim read by scope_map; defaults to `roles`

[oidc.providers.staff.provisioning]
jit              = false              # create unknown users on first login
link_by_username = false              # bind an unlinked existing user by username claim (§3)
default_role     = "read_only"        # role of JIT users; only valid when role_map is absent

[oidc.providers.staff.role_map]       # omit entirely => roles are managed locally
admin     = ["ferroacs-admins"]
operator  = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]

# Optional; omit entirely => scopes are managed locally (§3). A list, one entry per mapping.
[[oidc.providers.staff.scope_map]]
groups    = ["acs-vendor-x"]          # values of claims.scopes (defaults to claims.roles)
unit_type = "HGW-1000"                # unit type name
profile   = "default"                 # optional; omitted => the whole unit type

# A second IdP, e.g. contractors. Only what differs is shown.
[oidc.providers.partners]
display_name    = "Partner login"
issuer          = "https://partners.eu.auth0.com/"
username_prefix = "partner-"

[oidc.providers.partners.ui]
client_id = "…"

[oidc.providers.partners.claims]
roles = "https://ferroacs/roles"

[oidc.providers.partners.role_map]
read_only = ["ferroacs-readers"]
```

`GET /api/v1/auth/config` (unauthenticated) returns `{oidc, providers: [{id, display_name,
issuer, cli: {client_id, scopes}, audience}]}` with only the non-secret parts, listing the
providers that have a `cli` table. `oidc` is `false` without `[oidc]`, which tells the CLI to ask
for a password; `audience` is `null` for a provider without an `api` table (startup warns, since
its access tokens are then rejected). This means the CLI only needs the server URL.

Providers are deserialized into an `IndexMap<ProviderId, Provider>` (the `toml` crate's
`preserve_order` feature), so the login page lists them in file order. A duplicate id cannot
happen: TOML itself rejects a second `[oidc.providers.<id>]` table.

**Config validation (startup fails):** no providers; duplicate `issuer`; an id that doesn't
match `[a-z0-9-]{1,32}`; a provider with none of `ui`/`cli`/`api`; a missing UI client secret; an
empty or unsupported `algorithms` list; `ui.scopes` without `openid`; an empty `scope_map`
(it would take every scope away) or an entry without groups;
`default_role` set together with `role_map`; `link_by_username = true` on more than one
provider; a `username_prefix` that is not a valid username fragment (§3); an `api.audience`
equal to any provider's `ui.client_id` (§6).

The top-level `public_url` (today: "base URL devices use to reach this ACS") is the default
for `oidc.public_url`. Set `oidc.public_url` only when browsers reach ferroacs at a different
URL than CPEs do (e.g. CWMP on an internal network).

**Discovery at runtime:** each provider has its own discovery/JWKS cache. It re-fetches JWKS on
an unknown `kid` (rate-limited to once per 30 s per provider) and refreshes hourly. A request
that old keys can serve does not wait for the refresh; one with an unknown `kid` does. A background
task per node does the first discovery, the hourly refresh and the retries, so a provider recovers
even when no request needs it (its login button is disabled while it is down). If discovery
for a provider fails at startup, the server still starts. That provider is marked
*unavailable*: its login button is shown disabled, its bearer tokens get `503`, and it is
retried with backoff. `/readyz` does not depend on IdPs, so one contractor IdP outage cannot
take down staff login on a restart. Per-provider status (`up`/`unavailable`, last error, last
JWKS refresh) is reported by a new `oidc_providers` field in `GET /api/v1/status` and by the
`ferroacs_oidc_provider_up{provider}` gauge on `/metrics`. Each failure is logged at
`error`, so a misconfigured issuer is still visible right away.

### 2.1 Multiple providers

Most of the design is per provider. These rules cover how providers interact:

- **Identity** is `(users.oidc_issuer, users.oidc_subject)`, keyed by issuer, not by provider
  id, so stored user links survive a rename of the id (the table key). Nothing else does. The
  id is part of the redirect, callback and back-channel URLs registered at the IdP
  (`/auth/oidc/<id>/…`), the secret env var name (`FERROACS_OIDC_<ID>_CLIENT_SECRET`),
  in-flight `oidc_login_states` rows and the CLI's cached `provider_id`. A rename therefore
  means updating the IdP client's URLs and the env var, and running `ferroacs login` again.
  Logins in progress at the time of the restart fail. Changing a provider's `issuer` URL unlinks its users. Relink them
  with `ferroacs-server user set-subject --provider …`. A ferroacs user is linked to at most one
  provider identity.
- **Usernames** are globally unique in ferroacs. The username claim gets the provider's
  `username_prefix` before matching or creating. If JIT would create a username that already
  exists (linked to another identity, or an unlinked user that `link_by_username` did not
  bind, §3), the login fails with `403 username_taken`, and a
  `warn!` suggests setting `username_prefix`. `link_by_username` only matches *unlinked* users
  and may be enabled on at most one provider, so the result never depends on which IdP someone
  logs in through first.
- **Mix-up protection** (one IdP tricking ferroacs into sending its code to another):
  - Every provider has its own routes: `/auth/oidc/{id}/login`, `/auth/oidc/{id}/callback`,
    `/auth/oidc/{id}/backchannel-logout`.
  - `oidc_login_states.provider_id` records which provider a login started with. The callback
    rejects a state whose provider is not the one in the path.
  - If the authorization response carries `iss` (RFC 9207), it must equal the provider's
    issuer. If the provider's discovery advertises `authorization_response_iss_parameter_supported`,
    `iss` is required.
  - The code is only ever exchanged at that provider's token endpoint, and the ID token's `iss`
    must equal that provider's issuer.
- **Bearer routing:** the server reads `iss` from the unverified JWT payload, picks the single
  provider whose `issuer` matches exactly, and then validates fully with that provider's JWKS,
  audience and algorithms. No match, or a provider without an `api` table, gives `401`. It never
  tries several providers in turn.
- **Sessions and logout:** `ui_sessions.oidc_issuer` records the provider of each session.
  RP-initiated logout uses that provider's `end_session_endpoint`. Back-channel logout only
  deletes sessions where `oidc_issuer` equals the provider of the endpoint it arrived on.
- **Roles and scopes** come only from the provider the user logged in through. A user linked to
  `partners` is evaluated against `partners`' `role_map`/`scope_map`.

## 3. Identity, provisioning and roles

### Schema changes (migration `0008_oidc.sql`)

```sql
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users
    ADD COLUMN oidc_issuer  TEXT,                   -- `iss` the subject belongs to
    ADD COLUMN oidc_subject TEXT,                   -- value of claims.subject
    ADD CONSTRAINT users_oidc_identity UNIQUE (oidc_issuer, oidc_subject),
    ADD CONSTRAINT users_oidc_pair CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL));

ALTER TABLE ui_sessions
    ADD COLUMN oidc_issuer   TEXT,          -- provider of this session (logout, back-channel)
    ADD COLUMN oidc_sid      TEXT,          -- IdP session id, for back-channel logout
    ADD COLUMN oidc_subject  TEXT,          -- raw `sub` of the ID token
    ADD COLUMN id_token      TEXT,          -- for id_token_hint on RP-initiated logout
    ADD COLUMN last_seen_at  TIMESTAMPTZ;   -- for the sessions list; updated at most every 5 min
CREATE INDEX ON ui_sessions (oidc_issuer, oidc_sid) WHERE oidc_sid IS NOT NULL;

-- Pending authorization requests. Nodes are stateless (ADR-0001), so the callback may hit
-- another node than the one that started the login.
CREATE TABLE oidc_login_states (
    state_hash    TEXT PRIMARY KEY,
    provider_id   TEXT NOT NULL,            -- provider the flow started with (mix-up protection)
    browser_hash  TEXT NOT NULL,            -- binds the flow to the browser that started it
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,            -- relative path only
    expires_at    TIMESTAMPTZ NOT NULL
);

-- Replay protection for back-channel logout tokens. `jti` is only unique per issuer.
CREATE TABLE oidc_seen_jti (
    issuer     TEXT NOT NULL,
    jti        TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, jti)
);
```

Nothing sweeps `ui_sessions` today; expired rows only stop matching. The maintenance worker
(`maintenance::run_once`, under its lease) gains a step that deletes expired rows from
`ui_sessions`, `oidc_login_states` and `oidc_seen_jti` (and, from phase 4,
`oidc_ended_sessions`). This fixes the existing `ui_sessions`
leak too.

`password_hash` becoming nullable means `users::by_username` returns `Option<String>` for the
hash, and every password check (UI `login`, `POST /api/v1/login`, `POST /api/v1/login/token`)
treats `NULL` as a failed match.

### Resolving a verified token to a ferroacs user

Same function for the UI callback (ID token) and API bearer tokens (access token), with the
differences listed after the steps. It always runs with **one** provider (the callback's, or
the one picked by bearer routing), and all settings below are that provider's:

1. Look up `(users.oidc_issuer, users.oidc_subject) = (iss, <subject claim>)`. Found → that user.
2. Else, **only if `link_by_username = true`**, look up `users.username = username_prefix + <username claim>`
   with `oidc_subject IS NULL` and `username <> 'admin'` (the `FERROACS_ADMIN_PASSWORD`
   bootstrap account is never linked implicitly). Found → bind it (set issuer + subject). If the
   username claim is `email`, require `email_verified = true`. Usernames can be reassigned or
   edited in the IdP (Entra UPNs get reused, and Keycloak can allow username edits), so this is
   off by default. The default way to pre-provision someone is
   `ferroacs-server user create --oidc-subject …` or setting the subject from the admin UI.
3. Else if `jit = true` → create the user (`username_prefix + <username claim>`,
   `password_hash = NULL`, role from step 4, no scopes unless `scope_map` gives some). If that
   username is taken → `403 username_taken` (§2.1). If it is not a valid `Username` (ASCII
   `[A-Za-z0-9._-@]`, ≤ 64 chars; e.g. Entra guest UPNs contain `#EXT#`) → `403
   invalid_username`, with a `warn!` naming the claim value. The insert is `INSERT … ON CONFLICT
   DO NOTHING` **without a conflict target**, because two concurrent first logins collide on
   `users.username` as well as on the identity, and a targeted `ON CONFLICT (oidc_issuer,
   oidc_subject)` would still raise a unique violation for the username. If no row was inserted, re-select by
   `(iss, subject)`. Found means a concurrent login created the user, so use it. Not found means the username
   belongs to someone else → `username_taken`. Else → `403 "not provisioned in ferroacs; ask an administrator"`.
4. Role: if `role_map` is set, take the **highest** role whose list intersects the role
   claim; no match → `403` (even for an existing user). Write the role to the DB only when it
   changed. If `role_map` is absent, keep the stored role. A JIT-created user gets
   `provisioning.default_role`.
5. Scopes: if `scope_map` is absent, load them as today (`users::principal`). If it is present,
   compute the set of `(unit_type, profile)` from every entry whose `groups` intersect the
   scopes claim and **replace** the user's `permissions` rows when the set differs (one
   comparison query; a write only on change). Entries that name an unknown unit type/profile are
   skipped with a `warn!` (and reported at startup), so they never fail a login; on bearer
   requests, which arrive constantly, that line is `debug`. Admins ignore scopes as today. A UI
   login whose ID token lacks the claim therefore leaves no scopes. A bearer request is allowed
   exactly what its own token maps to.

**Bearer access tokens differ from the UI callback.** Access tokens often lack profile claims
(Auth0 puts none in them) and arrive on every request, so for bearer tokens:
- Steps 2 and 3 do not run. A bearer token only resolves an already-linked user; otherwise
  `403 not_provisioned`. JIT and username linking happen at UI login, or the user is
  pre-provisioned with a subject.
- Name and username are never refreshed from an access token.
- Steps 4 and 5 run only when the role/scope claim is present. With `role_map` set and the role
  claim missing → `403 no_role`. The provider docs (§8) say how to put the claim into access
  tokens, not just ID tokens.

Notes:
- Without `scope_map`, a JIT-created operator/read-only user has no scopes and sees nothing
  until an admin grants some. That is intended.
- With `scope_map`, the IdP is authoritative for scopes too: scope editing for OIDC-linked users
  is read-only in the UI/CLI ("managed by IdP") and the API returns `409` for changes. Unit
  types and profiles are matched by name, so renaming one breaks its mapping; the rename
  handlers log a warning when a `scope_map` entry refers to the old name. Unlinking a user
  leaves their scopes as they were, to be managed in ferroacs again.
- With `role_map` set, the IdP is authoritative: a role change made in ferroacs (UI, API,
  `user set-role`) is overwritten at that user's next login or bearer request. Recovery from a
  broken mapping means fixing the IdP group or removing `role_map`.
- Roles are only re-evaluated when claims arrive: at every UI login and every bearer request.
  An existing UI session keeps its stored role until it ends (≤ `session_hours`), unless
  back-channel logout or a session revoke ends it sooner. Requests made with personal API tokens
  carry no claims and use the stored role, which only changes at the user's next OIDC login or
  bearer request.
- The full name is refreshed from ID token claims on every UI login. The username is refreshed
  too, unless the new value collides with another user or is not a valid `Username`. In that
  case the old one is kept and a warning is logged.

### Bootstrap and recovery (`ferroacs-server` subcommands)

`ferroacs-server` gains subcommands (today it only has `--config`); the default remains `serve`:

```
ferroacs-server user create --username alice --role admin [--full-name "…"] [--provider staff --oidc-subject …]
ferroacs-server user set-role --username alice --role admin
ferroacs-server user set-subject --username alice [--provider staff] --oidc-subject …   # link/relink
ferroacs-server user list
ferroacs-server user sessions --username alice [--revoke-all]
ferroacs-server user tokens --username alice [--revoke-all]
ferroacs-server user revoke-access --username alice            # sessions and tokens at once
ferroacs-server token create --username alice --name recovery --expires 1d
```

`--oidc-subject` stores the issuer of `--provider`. `--provider` may be left out when exactly
one provider is configured. `token create` requires `--expires`, which is
capped by `api_token_max_days`.

They load the same configuration as `serve` (`--config`/`FERROACS_CONFIG` plus the env
overrides, including `FERROACS_DATABASE_URL`), because `--provider` and `api_token_max_days`
come from `[oidc]`. They skip the serve-only checks (`secret_key`, TLS, listeners and the UI client
secrets, so recovery works without them) but apply the rest of the `[oidc]` validation: a
configuration the server would refuse for another reason is refused here too. They run
migrations if needed, and never start the listeners. `--config` stays a top-level flag, and no
subcommand means `serve`. In docker: `docker compose exec ferroacs ferroacs-server user create …`. This is
the only way to log in when the IdP is down or misconfigured: create a short-lived API token for an
existing admin (`ferroacs-server token create --username alice --expires 1d`), then use the
CLI/API with it. There is deliberately no password fallback while OIDC is on.

Host access means access to the container or DB, which every supported deployment has:
- docker compose: `docker compose exec ferroacs ferroacs-server …`
- Kubernetes (including managed EKS/GKE/AKS): `kubectl exec deploy/ferroacs -- ferroacs-server …`,
  or a one-off `Job` running the same image with the same `FERROACS_DATABASE_URL` secret when
  exec is forbidden by policy. The k8s docs ship an example Job manifest.
- Bare metal / systemd: run the binary with the service's environment file.

Without `[oidc]`, such a user has no way to sign in, so `user create` then warns (and, in an
empty database, that the `FERROACS_ADMIN_PASSWORD` bootstrap of `admin` no longer happens).

With OIDC on, `bootstrap_admin` does not create `admin` from `FERROACS_ADMIN_PASSWORD`. If the
database has no users, startup logs a hint to run `ferroacs-server user create … --role admin
--oidc-subject …`.

### Provisioning through the API, UI and CLI

Today `POST /api/v1/users`, the UI `create_user` server fn and `ferroacs user create` all
require a password of at least 8 characters. While OIDC is on:
- `POST /api/v1/users` takes `{username, full_name, role, oidc: {provider?, subject}?}`.
  `provider` may be left out when exactly one provider is configured. A
  `password` gets `400`. `oidc` is optional, so a user can be pre-created for
  `link_by_username` or JIT-less setups and linked later.
- `PUT /api/v1/users/{id}/oidc-identity` `{provider?, subject}` links or relinks a user, and
  `DELETE` unlinks one. `PUT /api/v1/users/{id}` rejects a `password` with `400`.
- `GET /api/v1/users` includes each user's `provider` (id, or `null`).
- The UI user form swaps the password field for provider + subject fields.
- Without OIDC, `ferroacs user create` asks for the new password on a terminal, or reads it from a
  pipe. It asks `GET /api/v1/auth/config` whether one is needed.
- `ferroacs user create [--provider …] --oidc-subject …`, `ferroacs user set-subject` and
  `unset-subject` mirror the API.

**Changing or removing a link revokes access.** When a user who is already linked gets another
identity or is unlinked, all their UI sessions and API tokens are deleted in the same transaction,
whether the change comes from the API, the UI, `ferroacs` or `ferroacs-server`. Whoever held the
old identity must not keep a way in. Linking an unlinked user (including `link_by_username`) and
setting the same identity again revoke nothing. Consequences: an admin who relinks themselves is
signed out, relinking after an `issuer` change (§2.1) deletes those users' API tokens, and during
recovery `user set-subject` must come **before** `token create`.

A request that was authenticated before the change must not get a new credential after it.
Creating a session or token therefore locks the user row and checks what authorises it (the
API token, the session, or the linked identity; a password stays valid) in the same transaction.
The phase 2 callback creates its session on the authority of the identity it verified.

**Switching OIDC off again** is supported. Users created through OIDC have no password and
cannot log in until an admin sets one (`PUT /api/v1/users/{id}` with `password`, or the UI).
The OIDC columns are kept, so switching back on restores the links.

## 4. UI (Leptos)

The UI stays SSR + hydration with server functions. Tokens never reach the browser or the
WASM bundle. Every `/ui-fn/*` function keeps authenticating via the `ferroacs_ui` session
cookie (`ssr::auth()`), so **how server functions authenticate is unchanged**. Some of them
still change:
- `login`: error when OIDC is on. `logout`: returns the IdP logout URL (below).
- New `auth_config()`: the providers for the login page (id, display name, available).
- `users` / `create_user`: show and set the provider + subject instead of a password (§3).
- `grant` / `revoke`: `409` for OIDC-linked users when their provider has a `scope_map`.
- New `user_sessions` / `revoke_session(s)` for the Sessions table (§6).
- `Ctx` gains the OIDC config, and `ssr::auth()` updates `ui_sessions.last_seen_at`. Today
  `ssr::auth()` duplicates `api::resolve()`'s cookie branch, so both go through one storage
  function (`users::user_for_session`), which does the throttled `last_seen_at` update.

New axum routes in `ferroacs-server` (plain routes, not server functions, because they must do
full-page redirects):

| Route | Behaviour |
|---|---|
| `GET /auth/oidc/{id}/login?return_to=/devices` | Unknown/unavailable provider → `/login?error=provider_unavailable`. Create `state`, `nonce`, PKCE S256 verifier and a random browser binding; store hashes and `provider_id` in `oidc_login_states` (10 min TTL); set short-lived `ferroacs_oidc` cookie (HttpOnly, SameSite=Lax, Path=/auth/oidc, `Secure` when `secure_cookies()`) with the binding; 302 to `authorization_endpoint`. |
| `GET /auth/oidc/{id}/callback?code&state[&iss]` | Require matching `state` **and** browser binding (prevents login CSRF), `provider_id = {id}`, and `iss` per RFC 9207 (§2.1), delete the row (single use), exchange the code at **this provider's** token endpoint (client secret + verifier), validate the ID token (sig with an `alg` in `ui.algorithms`, `iss`, `aud`=ui client, `exp`, `nonce`, `azp`), resolve the user (§3), create the `ui_sessions` row with issuer/`sid`/`sub`/`id_token` (unless a back-channel logout ended that session meanwhile, §6), set the `ferroacs_ui` cookie (attributes as today, `Max-Age` = `session_hours`), 302 to `return_to` (relative paths only — no open redirect). |
| `POST /auth/oidc/{id}/backchannel-logout` | See §6. |

Leptos changes:
- Login page: when OIDC is enabled (exposed through the existing UI context), the password
  form is replaced by one **plain `<a href="/auth/oidc/{id}/login?return_to=…">`** "Sign in with
  <display_name>" link per provider that has a `ui` table (unavailable providers are shown
  disabled). There is no auto-redirect, even with a single provider, so logging out does not
  bounce straight back into the IdP. It must be a normal anchor, not a `leptos_router` `<A>`, so the
  browser does a full navigation.
- Callback errors (IdP `error=access_denied`, not provisioned, no role, `username_taken`, provider mismatch) redirect to
  `/login?error=<code>` and the page renders a human message.
- `login(username, password)` server fn returns an error when OIDC is enabled, and so does
  the REST `POST /api/v1/login` (`403 {"error": "password login is disabled; use OIDC"}`).
  `POST /api/v1/logout` keeps working.
- While OIDC is on, only a session from an IdP login (`ui_sessions.oidc_issuer` set) counts,
  in `ssr::auth()` and `api::resolve()` alike. Password sessions from before the switch are
  refused, so they cannot be used to create API tokens either.
- `logout()` server fn deletes the session and returns the logout URL of the session's provider
  (`end_session_endpoint?id_token_hint=…&post_logout_redirect_uri=<public_url>/login`) or
  `None`; the client then sets `window.location` to it.
- The user list and the user detail page (`/users/{id}`) show the linked provider
  (`display_name`) and subject of a user, and link, relink or unlink them.

OIDC session lifetime is `oidc.session_hours`, independent of IdP token lifetimes. The callback
uses it for both the `ui_sessions.expires_at` and the cookie `Max-Age`, so the two always
match. Today the 12 h is hard-coded in both (`Max-Age=43200` in `handlers.rs`). The password login paths keep their 12 h:
they are disabled while `[oidc]` is configured, and `session_hours` does not exist without it. ferroacs does not
store refresh tokens for the UI. Back-channel logout and role re-evaluation at the next login
cover revocation.

## 5. CLI

Without OIDC, `ferroacs login [--username <name>]` asks for the username and password
(on a terminal, shown as stars; otherwise the password is read from a pipe, and `--username` is
needed; no flag or environment variable holds it), sends the password once to
`POST /api/v1/login/token` and stores the token that comes back. The token lasts 12 hours, is
marked as a password login (`api_tokens.password_login`), is revoked by `ferroacs logout` (or
the next `login`), is swept once expired and is refused while OIDC is on. The OIDC login below
extends the same command and credentials file.

```
ferroacs login [--provider <id>] [--device] [--no-browser]   # stores credentials for --url
ferroacs logout                            # drops cached tokens, revokes refresh token if supported
ferroacs whoami                            # GET /api/v1/whoami (exists today)
```

1. `GET /api/v1/auth/config` → the providers with a `cli` table. Use `--provider` if given.
   If there is exactly one provider, use it. Otherwise prompt for one on a TTY, or fail with the
   list of ids. Then run IdP discovery for the chosen provider.
2. Default (loopback): bind `127.0.0.1:0`, open the browser to the authorization URL with
   `redirect_uri=http://127.0.0.1:<port>/callback` (always the `127.0.0.1` literal, never
   `localhost`, so IdP registrations must use the same host; see §8), PKCE S256, `state`; wait for the code
   (5 min timeout), exchange it. `--no-browser` runs the same loopback flow but prints the
   authorization URL instead of opening it. It is for a browser the CLI cannot launch itself, on the same machine
   or through an SSH port forward.
3. `--device`, or (without `--no-browser`) no browser/`DISPLAY`, or the loopback bind fails →
   device authorization grant: print `verification_uri` + `user_code` (and
   `verification_uri_complete`), poll the token endpoint honouring `interval`/`slow_down`.
   `--device` and `--no-browser` are mutually exclusive.
4. Check the new access token with `GET /api/v1/whoami`: a login ferroacs refuses
   (`not_provisioned`, `no_role`, a wrong audience) is reported and not stored.
5. Cache `{provider_id, username, client_id, token_endpoint, revocation_endpoint, access_token,
   refresh_token, expires_at}` per server URL in `$XDG_CONFIG_HOME/ferroacs/credentials.json`
   (mode 0600). Refresh when the access token is within 60 s of expiry; on refresh failure, ask
   the user to run `ferroacs login` again. The client and endpoints are the ones discovered at
   login, so a server cannot later direct the refresh token elsewhere. Changes to the file are
   made under a lock (`credentials.json.lock`), so two commands never spend the same refresh
   token, which providers that rotate them answer by ending the login. OS keyring support is
   future work.

Keycloak keeps the sign-ins of one browser session in one session per client, and revoking any of
their refresh tokens ends all of them. So `ferroacs login` revokes the login it replaces only when
that one came from somewhere else (a password, or another provider or client), and never revokes a
login ferroacs refused. `ferroacs logout` always revokes, which with Keycloak also ends the logins
to other ferroacs servers that were made through the same client and browser session.

The device grant sends PKCE too: RFC 8628 does not ask for it, but Keycloak requires it of a
client that requires it in the browser flow. Endpoints must use HTTPS (or be loopback), and the
requests that carry tokens follow no redirects.

Credential precedence: `--token`/`FERROACS_TOKEN` (API token) > the stored login for `--url`.
When the server has OIDC enabled, a password login gets `403`; `ferroacs login` uses a provider
instead (it asks `GET /api/v1/auth/config`, not by retrying). `--username` is then
an error, as `--provider`/`--device`/`--no-browser` are against a server without OIDC. A server
that answers the question with `404` predates it and is sent a password.

### Personal API tokens while OIDC is on

API-token requests never touch the IdP, so tokens would otherwise outlive the user's removal there.
When `[oidc]` is configured:
- Signing in creates no API token: `POST /api/v1/tokens` with a UI session cookie or an IdP
  access token gets `403`. Either would turn hours or minutes of access into months for whoever
  got hold of it. This includes `ferroacs token create` after `ferroacs login`. Operators make
  tokens for scripts with `ferroacs-server token create`. (Without `[oidc]`, a session or a
  password login may create tokens as before. The UI has no token creation.)
- Creating a token (the server CLI, or `POST /api/v1/tokens` with an API token) requires `days`
  between 1 and `api_token_max_days`. A missing or larger value gets `400`. (Without `[oidc]`,
  `days` is optional and between 1 and 36500.)
- A token created with an API token expires no later than that token. Otherwise a token could
  keep issuing successors, and outlive its owner's removal at the IdP indefinitely.
- Tokens that existed before OIDC was switched on are left untouched. Startup logs how many
  non-expiring tokens exist, and the upgrade docs tell operators to review them.
- Offboarding: remove the user from the IdP (blocks login and refresh) and, for immediate
  effect, **delete** the user in ferroacs. Only deleting cascades to `api_tokens`,
  `ui_sessions` and `permissions`. Demoting does not revoke anything, and with `role_map` set a
  demotion is overwritten at the next login or bearer request (§3). To keep the user row,
  revoke their access (§6, "Revoking access") and remove them from the IdP groups instead.

## 6. API bearer tokens

`resolve()` in `crates/ferroacs-server/src/api/mod.rs` changes like this:

- `Authorization: Bearer <x>`: if `x` has the shape of a JWT (three base64url segments) and
  OIDC is enabled → route by the unverified `iss` to exactly one provider with an `api` table
  (§2.1; none → 401, unavailable → 503), then validate as an access token with that provider's
  settings: signature via its JWKS, `alg` in its allowlist, `iss`, `aud` contains its
  `api.audience`, `exp`/`nbf` with 60 s leeway, and **it must be an access token, not an ID
  token** (below) → resolve the user (§3, bearer rules).
  Otherwise → existing API token lookup. (API tokens are `fa_` + 64 hex characters, with no
  `.`, so the two cannot be confused.)
- `Basic` → not accepted, with or without OIDC (removed in phase 2).
- Cookie → unchanged.

**ID tokens are rejected as bearer tokens.** An ID token is signed by the same keys and issuer,
and is less protected than an access token: it is stored in `ui_sessions` and sent through the
browser as `id_token_hint` (§4). If its `aud` ever equals `api.audience`, the checks above alone
would accept it. A bearer JWT is therefore also rejected (401) when any of these hold:
- it carries a `nonce` claim (ID tokens from our flows always do);
- its `aud` contains the provider's `ui.client_id`;
- it carries neither a `scope` nor an `scp` claim (Keycloak, Auth0 and Okta put `scope`,
  and Entra puts `scp`, in access tokens but not in ID tokens);
- its JOSE `typ` header is present and is none of `at+jwt` and `application/at+jwt` (RFC 9068
  §4 requires accepting both) or `JWT` (which many IdPs send).

Config validation also rejects an `api.audience` equal to any provider's `ui.client_id`
(startup fails), so the overlap cannot be configured in the first place.
- The `401` response's `WWW-Authenticate` header is `Bearer realm="ferroacs"`, with or without
  OIDC.

A refused token gets `401` (logged at `debug`, as anyone can send one). A valid token of
someone ferroacs does not let in gets `403 {"error": "<code>: <message>"}` with the code
`not_provisioned` or `no_role`.

Validation is local (no introspection call), so the hot path costs one JWKS cache read, the
identity lookup and the existing principal query. With `role_map`/`scope_map`, add a
comparison that writes only when something changed. Access tokens cannot be revoked before they expire. Keep
IdP access-token lifetimes short (5–15 min).

### Back-channel logout

`POST /auth/oidc/{id}/backchannel-logout` (form field `logout_token`), per OpenID Connect
Back-Channel Logout 1.0 (errata set 1). It exists for providers with a `ui` table:
- Validate with provider `{id}`'s keys: signature with an `alg` in `ui.algorithms`, `iss` = its
  issuer, `aud` contains its UI client id, `exp` (required) not passed, `iat` at most 5 min old
  (60 s leeway on both), `events` holds an object under
  `http://schemas.openid.net/event/backchannel-logout`, `nonce` absent, `sid` and/or `sub`
  present as non-empty strings, `jti` present (at most 512 bytes). The `logout+jwt` type is
  recommended by the specification but not required: many providers do not send it.
- Delete `ui_sessions` where `oidc_issuer` = the provider's issuer and `oidc_sid = sid` (or
  `oidc_subject = sub` when only `sub` is sent). Sessions from other providers are never touched.
- Remember `(iss, jti)` in `oidc_seen_jti` for as long as the token would be accepted, and refuse
  it a second time. It is stored in the same transaction as the deletion, so a logout that failed
  can be sent again, and a refused token uses nothing up.
- Return `200` with `Cache-Control: no-store`, also when no session was left to end. Every failure
  (an invalid or replayed token, a malformed request, keys that cannot be fetched, a database
  error) is `400` with `{"error": "invalid_request"}`, as the specification asks; the log says why.
  An unknown provider or one without a `ui` table is `404`.

**A login being completed** when the logout arrives must not create the session afterwards. The
logout therefore also records what it ended in `oidc_ended_sessions` (migration
`0010_oidc_ended_sessions.sql`; `sid` or `sub` hashed, with the logout token's `iat`) for 15
minutes, and the callback refuses to store a session that matches (`error=login_failed`):
- an ended `sid` stays ended, whatever the ID token's `iat`;
- after a logout of a `sub`, ID tokens issued up to the logout token's `iat` are refused, the
  same second included; one issued later is a new sign-in. Both times come from the provider's
  clock.

A logout and a session being stored take turns through a Postgres advisory lock per issuer (the
logout holds it alone, logins share it), so neither can miss what the other has not committed.

This only ends UI sessions. CLI access tokens stay valid until they expire, and refresh fails
once the IdP session is gone.

### Session management

For IdPs without back-channel logout (Entra) and for incident response, admins can see and end
UI sessions:
- `GET /api/v1/users/{id}/sessions`: created, last seen, expires, OIDC `sid` (no secrets).
- `DELETE /api/v1/users/{id}/sessions/{id_hash}` and `DELETE /api/v1/users/{id}/sessions`.
  A user may also list and end their own sessions via `GET`/`DELETE /api/v1/sessions[/{id_hash}]`.
  `id_hash` is the stored SHA-256 of the cookie secret, so it cannot be used to log in.
- Only unexpired sessions are listed and counted. Ending one that is not the user's, or is
  gone, is `404`; ending all answers `{"ok": true, "revoked": <n>}`. Ending sessions leaves API
  tokens alone, and takes its turn behind a request that a session is authorising (the user row
  lock, §3), so nothing is issued on a session after it has ended.
- "Last seen" is the latest request made with the session cookie, written at most every five
  minutes.
- The UI user page gets a Sessions table with **Revoke** / **Revoke all**. The server CLI has
  `user sessions` to list them and `--revoke-all` for when the UI itself is unreachable.
- This works with or without OIDC (local-password sessions too).

### Revoking access

Admins can take away what a user already holds, without deleting them:
- `GET /api/v1/users/{id}/tokens` (no secrets), `DELETE /api/v1/users/{id}/tokens/{token_id}`
  and `DELETE /api/v1/users/{id}/tokens`, which includes the tokens of password logins. A user
  deletes their own with `DELETE /api/v1/tokens/{token_id}` as before. Either way a token that
  is not that user's, or is gone, is `404`.
- `POST /api/v1/users/{id}/revoke-access` ends every UI session and deletes every API token in
  one transaction. Done one after the other, a session or token not yet removed could issue a
  new token in between.
- The UI user page has an API tokens table and **Revoke all access**. The server CLI has
  `user tokens [--revoke-all]` and `user revoke-access`.
- None of this stops a new sign-in: for that, change the password, or remove the user at the
  IdP or delete them here. IdP access tokens are not stored by ferroacs, cannot be revoked and
  work until they expire.

## 7. Security checklist

- PKCE S256 everywhere (the confidential UI client too); `state` + `nonce` single-use, hashed at rest.
- Login CSRF: state bound to the browser via the `ferroacs_oidc` cookie.
- IdP mix-up: per-provider redirect URIs, `provider_id` bound to the state, RFC 9207 `iss`
  check, code exchanged only at the originating provider, bearer routed by exact `iss` match.
- Duplicate issuers are rejected at startup, so routing by `iss` is never ambiguous.
- `return_to` and `post_logout_redirect_uri` restricted to `public_url`.
- `alg` allowlist; reject `none`, HS* and any token whose `kid` is not in the JWKS.
- ID tokens never accepted as bearer tokens (`nonce`, UI `aud`, missing `scope`/`scp`, `typ`
  checks, and `api.audience` ≠ any `ui.client_id` at startup; §6).
- ID token `azp` checked when `aud` has several values.
- UI client secrets only via env (`FERROACS_OIDC_<ID>_CLIENT_SECRET`), never logged.
- `id_token` stored in `ui_sessions` is only used as `id_token_hint`. The table already only
  stores hashes of the session secret, so leaking it does not let anyone log in.
- Discovery/JWKS fetched with timeouts and over HTTPS (HTTP allowed only for loopback and
  `discovery_url` in dev, with a warning like the existing insecure-transport warnings).
- `tracing` events for login success/failure, JIT creation, role change, back-channel logout.

## 8. Provider setup

The guides for operators are in [`docs/oidc/`](../docs/oidc/README.md). The points below are the
provider-specific traps the design has to handle.

### Keycloak
Checked against Keycloak 26 while building phases 2 and 3; the automated tests no longer run it.
- Realm `ferroacs`. Client `ferroacs-ui`: confidential, standard flow, redirect
  `<public_url>/auth/oidc/<id>/callback`, post-logout redirect `<public_url>/login`, back-channel
  logout URL `<public_url>/auth/oidc/<id>/backchannel-logout` with "session required" on.
  (`<id>` is the provider id in ferroacs config; the same applies to every IdP below.)
- Client `ferroacs-cli`: public, standard flow + **OAuth 2.0 Device Authorization Grant**
  enabled, redirect `http://127.0.0.1/*`. Keycloak 26 matches this entry for any loopback port,
  as RFC 8252 §7.3 asks. Users need the `offline_access` realm role (part of the default
  roles) for the CLI's `offline_access` scope.
- Audience mapper on `ferroacs-cli` adding `ferroacs-api` to the access token `aud`.
- The back-channel logout URL must be one Keycloak can reach: in containers, `localhost` is
  Keycloak itself. Checked against Keycloak 26 in phase 4: its logout token is accepted.
- Keycloak 26.0 sent one logout notice when all of a user's sessions were signed out at once
  (seen in phase 7). With "session required" off the notice names only the user, so ferroacs
  ends all their sessions; the guide offers that choice.
- Group membership mapper → claim `groups`, "full group path" off, added to ID and access token.

### Microsoft Entra ID
- Three app registrations: **ferroacs-ui** (Web platform, redirect + client secret; ferroacs
  does not authenticate with a certificate), **ferroacs-cli** (Mobile & desktop, redirect
  `http://127.0.0.1/callback` to match the CLI (§5); Entra ignores the port of loopback
  redirects, not the path. "Allow public client flows" = yes for device code) and
  **ferroacs-api** (no platform, only exposes the API).
- The API must **not** be exposed on ferroacs-ui. v2 tokens carry the client ID GUID in `aud`, so
  exposing it there would make the UI's ID tokens carry the API audience. Startup rejects that
  configuration (§2, §6).
- Expose an API on ferroacs-api with the default identifier URI `api://<client ID>` (tenants
  may block custom ones) and scope `access`; grant it to ferroacs-cli; CLI scope
  `api://<client ID>/access`.
- `audience` is the **application (client) ID GUID** of ferroacs-api, not the `api://` URI.
- Set `"accessTokenAcceptedVersion": 2` in the manifest **of ferroacs-api**. Otherwise access
  tokens carry the v1 issuer (`sts.windows.net`) and fail the `iss` check.
- Use **app roles** (`roles` claim) rather than groups: the groups claim contains object IDs
  and is replaced by an overage marker above 200 groups. Define the same roles on ferroacs-ui
  (they appear in the ID token at UI login) and on ferroacs-api (they appear in the CLI's
  access token), and assign users or groups on both.
- Guest users have UPNs like `alice_contoso.com#EXT#@tenant.onmicrosoft.com`, which are not
  valid ferroacs usernames (§3). Use `claims.username = "email"` (or another claim) when guests
  must log in.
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
  (`https://ferroacs/roles`) on **both** the ID token and the access token
  (`api.idToken.setCustomClaim` and `api.accessToken.setCustomClaim`), and point
  `claims.roles` at it. Auth0 access tokens carry no profile claims, which is why bearer
  requests never provision or rename users (§3).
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

A `mock-oauth2` service under compose profile `oidc` runs navikt's
[mock-oauth2-server](https://github.com/navikt/mock-oauth2-server), pinned by digest, on port
8180 (`just run` serves ferroacs on 8081). It is a mock: its sign-in page takes any username
without a password, and it checks neither client secrets nor redirect URIs. It must stay on
loopback and never be used for anything real.

`docker/mock-oauth2/config.json` gives the issuers `staff` and `partners` their users. Each gets
`preferred_username`, `name`, `groups`, and what `ferroacs login` needs on its access token:
`ferroacs-api` in `aud` next to the client's id (with `azp` naming the client) and a `scope`.

| Issuer | Username | Group | Purpose |
|---|---|---|---|
| `staff` | `alice` | ferroacs-admins | admin |
| `staff` | `oscar` | ferroacs-operators | operator |
| `staff` | `rita` | ferroacs-readers | read-only |
| `staff` | `nora` | — | no role → must be rejected |
| `partners` | `paula` | ferroacs-readers | read-only via the second provider |
| `partners` | `alice` | ferroacs-readers | same username as `staff`'s `alice` |

`config/docker-oidc.toml` configures both providers with
`issuer = http://localhost:8180/<issuer>`. The mock names itself after the address it is asked at,
so `just oidc-up` adds `docker-compose.oidc.yml`, which puts it in ferroacs's network namespace:
the browser and the server then reach it at the same URL. `just run` outside docker talks to
`localhost:8180` directly. The mock has no device grant; `ferroacs login --no-browser` works.

## 10. Testing

**Unit tests (no IdP):** token validation against an in-test JWKS (keys generated in the test):
wrong `iss`/`aud`, expired, `nbf` in the future, `alg=none`, HS256 with the public key as
secret, symmetric and RSA keys under 2048 bits ignored, unknown `kid` → refetch, ID token as
bearer (`nonce`, UI `aud`, no `scope`/`scp`, `typ`) → 401; back-channel `logout_token` with `nonce`/without `events`/
replayed `(iss, jti)` (same `jti` from another issuer accepted); concurrent JIT inserts
(both resolve to one user); role mapping (highest wins, no match → deny, `default_role` for JIT); scope
mapping (union of entries, unknown names skipped, replace-on-change); subject/username binding
rules (opt-in, `admin` excluded, `email_verified`); config validation (`default_role` +
`role_map` rejected, duplicate `issuer`, `link_by_username` on two providers, bad id,
`api.audience` = a `ui.client_id`, file order kept);
bearer routing (exact `iss` match, unknown `iss` → 401, provider without `api` → 401);
RFC 9207 `iss` handling (mismatch rejected, required when advertised); `username_prefix` and
`username_taken`; `return_to` validation.

**e2e against an in-process IdP** (`crates/ferroacs-server/tests/e2e/oidc_flow.rs`) runs the
login flow, its protections and the cut-over in the ordinary test suite, without docker.

**API and CLI against the same IdP** (`tests/e2e/oidc_api.rs`): bearer resolution, `auth/config`
and `ferroacs login` (loopback, device, refresh, revocation, provider choice). `ferroacs login`
is tested only here: scenarios 7, 8 and 17.

**e2e against an external IdP** (`crates/ferroacs-server/tests/e2e/oidc.rs`) runs UI login and
API access tokens against mock-oauth2-server. The rest of the e2e suite runs on nix-managed
Postgres without docker, so these tests are gated on `FERROACS_E2E_OIDC_URL` and are skipped
(with a printed notice) when it is unset. A separate CI job starts the `mock-oauth2` service and
sets it (`just e2e-oidc` locally).

The mock needs no client registration, and a test says on its sign-in page who signs in and with
which claims. The tests use issuers of their own (`e2e-staff`, `e2e-partners`), which the
development configuration says nothing about, so they can run in parallel. Because the mock
accepts any client secret and redirect URI, those checks rest on the in-process IdP. Neither
shows how Keycloak, Entra or Auth0 behave (§8).

The mock does send whatever claims it is told to, so the same file also runs tokens shaped like
Entra's (`oid` beside a per-application `sub`, `scp`, app roles) and Auth0's (`auth0|…`
subjects, a namespaced roles claim, no profile claims in access tokens). Those cover the shapes
in §8, not whether the providers send them.

**Scripted answers** (`crates/ferroacs-cli/tests/provider_answers.rs`): `ferroacs` against a
[WireMock](https://github.com/LukeMathWalker/wiremock-rs) server, without docker, for device
polling (`slow_down`, server errors, final errors, an expiring code) and logout at a provider
without a revocation endpoint.

Back-channel logout (`tests/e2e/oidc_backchannel.rs`, scenarios 6 and 16, logouts that overtake
a login, and a logout racing a login) is tested with the in-process IdP sending the
`logout_token`; mock-oauth2-server sends none.

Scenarios, all headless with `reqwest` (cookie store on, redirects followed manually):
1. **UI login:** `GET /auth/oidc/staff/login` → follow to the IdP → sign in as `alice` → follow
   to `/auth/oidc/staff/callback` → `ferroacs_ui` cookie set →
   authenticated `/api/v1/whoami` returns `alice`, role `admin`. `POST /api/v1/login` with any
   password gets `403`.
2. **Role mapping:** `oscar` → operator, `rita` → read-only (write call → 403), `nora` → login
   rejected with `error=no_role`.
3. **Provisioning:** with `jit = false` an unknown user gets `not_provisioned`; with `jit = true`
   and no `role_map` the user is created with `default_role` and no scopes. A pre-created `alice`
   without a subject is **not** linked when `link_by_username = false`, and is linked when it is
   `true`. A pre-created `admin` is never linked by username. `user create --oidc-subject` links directly.
4. **Login CSRF / replay:** callback with a valid `state` but another browser's cookie → rejected;
   replaying the same callback URL → rejected.
5. **RP-initiated logout:** `logout()` → follow the returned URL → back at `/login`, and the old
   cookie gets 401.
6. **Back-channel logout:** log in, then have the IdP POST a `logout_token` → the ferroacs
   session cookie gets 401.
7. **CLI device flow:** start the device grant through the CLI library with `--device`;
   the test opens `verification_uri_complete`, logs in and approves; the CLI receives tokens
   and `whoami` works; tokens expire / refresh path exercised with a short token lifetime on the
   test's client.
8. **CLI loopback:** run `ferroacs login --no-browser`, which prints the URL; the test drives it
   and the CLI's loopback listener completes.
9. **API bearer:** an access token without the `ferroacs-api` audience gets 401; Basic gets 401
   with `WWW-Authenticate: Bearer`; an API token still works; a valid access token for an
   unlinked user gets `403 not_provisioned` even with `jit = true`. The UI's ID token (taken
   from `ui_sessions.id_token` after scenario 1) sent as `Bearer` gets 401.
10. **Scope map:** with a `scope_map` entry for `ferroacs-operators` → a test unit type, `oscar`
    gets exactly that scope after login. Removing him from the group at the IdP
    drops the scope at his next login/request, and editing his scopes through the API gets `409`.
11. **Sessions:** admin lists `alice`'s sessions, revokes one → that cookie gets 401, the other
    stays valid; `user sessions --revoke-all` ends the rest.
12. **API token lifetime:** creating a token with a UI session gets 403; with an API token,
    leaving out `days` or going beyond `api_token_max_days` gets 400.
13. **Two providers:** the login page shows both buttons. `paula` logs in through `partners` and
    gets read-only from `partners`' `role_map`. Bearer tokens from both issuers resolve to the
    right users, and a token from an unconfigured issuer gets 401.
14. **Mix-up:** start a login at `staff`, then deliver the code/state to
    `/auth/oidc/partners/callback` → rejected; a callback whose `iss` parameter names the other
    issuer → rejected.
15. **Username collision:** on a fresh database, `staff`'s `alice` logs in first. Then, with
    `partners`' `username_prefix` set to `""` and `jit = true`, `partners`' `alice` (not linked
    yet) gets `username_taken`, no user is created, and `staff`'s `alice` is unchanged. With the
    prefix restored, the same login creates `partner-alice`. (Once an identity is linked, it
    resolves by `(iss, sub)` and never reaches this check, so the collision must be tested
    before the first linked login.)
16. **Back-channel isolation:** log out `paula` with a `logout_token` from `partners` → only
    her session ends, and a `staff` session for the same browser test stays valid.
17. **CLI provider choice:** `ferroacs login --no-browser` without `--provider` fails with the
    list of ids when two providers have a `cli` table, and works with `--provider partners`.

No real browser (Playwright) is needed: the login pages are plain HTML forms. A single
optional browser smoke test can come later.

## 11. Implementation phases

| Phase | Outcome | Needs | e2e (§10) |
|---|---|---|---|
| 1. Foundations | Everything OIDC login builds on; authentication behaves as before | — | — |
| 2. UI login and cut-over | People log in to the UI through the IdP; local password login is off | 1 | 1–5, 12, 14, 15, 13 (UI part) |
| 3. API bearer and CLI | `ferroacs login` and IdP access tokens work | 2 | 7–9, 17, 13 (bearer part) |
| 4. Back-channel logout | The IdP can end UI sessions | 2 | 6, 16 |
| 5. Scope map | The IdP can manage unit-type/profile scopes | 3 | 10 |
| 6. Session management | Admins list and revoke UI sessions | 2 | 11 |
| 7. Documentation | Operators can set up a provider and recover from lockout | 1–6 | — |

Phases 4 and 6 do not depend on phase 3 or on each other. A phase is done when its listed unit
and e2e tests pass in CI. Master stays releasable after every phase: no phase leaves a deployment
without a way to log in, and a setting that is not implemented yet never silently does nothing
where access control depends on it.

### Phase 1: Foundations
- `[oidc.providers.<id>]` config and its validation (§2). The server logs a warning that OIDC
  login is not active yet. A configured `scope_map` fails startup until phase 5.
- Library code, not yet wired into any request: per-provider discovery/JWKS cache, token
  validation and `iss` routing (§2, §6).
- Migration `0008_oidc.sql` (nullable `password_hash`, which every password check treats as a
  failed match) and the expired-row sweep (§3).
- Server `user create|set-role|set-subject|list` and `token create` subcommands (§3).
- Linking users to an identity: the `oidc` field and `oidc-identity` endpoints in the API, the
  CLI equivalents, the UI user form, the provider in the user list and the new user detail page,
  and revocation when a link changes (§3, §4). Passwords are still accepted.
- A warning from `ferroacs-server user create`, also in its `--help` text, that the new user cannot
  sign in to the UI yet (§3). Phase 2 removes both.
- Unit tests: config validation, token validation (including ID token as bearer), bearer routing.

### Phase 2: UI login and cut-over
- Login, callback and logout routes with mix-up checks and `session_hours`; RP-initiated logout
  (§2.1, §4).
- Resolving an ID token to a user: linking, JIT, `role_map` (§3). ID token signatures are checked
  against the new `ui.algorithms` allowlist (default `RS256`, `ES256`; §2).
- Background discovery refresh and retry per provider (§2).
- `ferroacs-server user create` warns about a passwordless user only without `[oidc]`; the
  phase 1 help text and the "until phase 2 only" paragraph in §3 go.
- Leptos login page with provider buttons and callback errors (§4).
- Provider status in `GET /api/v1/status`, `/metrics` and the login page (§2).
- Cut-over, whenever `[oidc]` is configured: no `POST /api/v1/login[/token]`, `admin`
  bootstrap, password sessions and logins or passwords on users; API token
  max lifetime (§3, §5). The startup warning that OIDC login is not active goes away. Until
  phase 3 the CLI and API clients use API tokens.
- Compose profile for a development IdP, and the CI job that runs the gated e2e tests (§9, §10).
- Unit tests: RFC 9207 `iss`, `return_to`, role mapping, binding rules, concurrent JIT,
  `username_prefix`/`username_taken`.
- With or without OIDC: HTTP Basic is removed from the API and the CLI, `401` asks for
  `Bearer`, and `ferroacs login`/`logout` with a password use `POST /api/v1/login/token`
  (§5, §6).

### Phase 3: API bearer and CLI
- Bearer JWTs in `resolve()`, with the bearer resolution rules (§3, §6).
- `GET /api/v1/auth/config` (§2).
- CLI: OIDC login for `ferroacs login [--provider]` (loopback and device flow), and refresh
  tokens in the credentials file that phase 2 introduced (§5).
- Verify Keycloak's loopback port matching (§8).
- Unit tests: provider choice, the loopback answer, device polling, the credentials file.

### Phase 4: Back-channel logout
- `POST /auth/oidc/{id}/backchannel-logout` with `jti` replay protection (§6).
- Ended sessions are remembered, so a login in progress cannot create one afterwards (§6).
- Unit tests: invalid and replayed `logout_token`.

### Phase 5: Scope map
- `scope_map` is accepted and applied at UI login and on bearer requests (§3).
- `409` on local scope edits for affected users; warnings for unknown names and for unit type
  and profile renames (§3, §4).
- Unit tests: scope mapping.

### Phase 6: Session management
- Session list/revoke endpoints, `last_seen_at` updates, the Sessions table on the user detail
  page and server
  `user sessions [--revoke-all]` (§4, §6). Works with local-password sessions too.

### Phase 7: Documentation
- Provider guides (Keycloak, Entra, Auth0, Okta/Google), recovery guides (compose, k8s exec/Job
  with an example manifest) and upgrade notes on reviewing old API tokens, under `docs/`
  (§3, §5, §8).

## 12. Resolved questions

All resolved during review (2026-11-29). No open questions remain.

| Question | Decision |
|---|---|
| Lockout: is host access an acceptable recovery requirement? | **Yes.** The server CLI (`ferroacs-server user …` / `token create --expires`) is the only break-glass path, and there is no password fallback. Managed Kubernetes is covered by `kubectl exec` or a one-off Job (§3). |
| Username binding can be abused (reassigned/edited usernames) | **Opt-in** via `link_by_username` (off by default). It never applies to the bootstrap `admin`, and `email_verified` is required for email. Linking by subject is the default (§3). |
| Personal API tokens outlive IdP removal | **Max lifetime** `api_token_max_days` (default 90) for tokens created while OIDC is on. Older tokens are left alone and reported at startup (§5). |
| Default role for users matching no group | With `role_map`, no match means **deny**. Without `role_map`, JIT users get `provisioning.default_role` (default `read_only`). Setting both is a config error (§2, §3). |
| More than one issuer | **Supported from the start** via `[oidc.providers.<id>]` tables (§2, §2.1). This was first decided as "single now, list-ready schema" and then revised in the same review, because changing the config shape later would be a breaking change. The extra work is mix-up protection, bearer routing by `iss`, username collisions (`username_prefix`, `username_taken`) and per-provider back-channel logout. |
| Scopes from claims | **Optional `scope_map`** (group → unit type/profile). When set, the IdP is authoritative and local scope edits for OIDC users are blocked (§3). |
| Admin view/revoke of UI sessions | **Yes, phase 6**: API, UI user page and `ferroacs-server user sessions --revoke-all` (§6). |
| JIT / renaming from bearer access tokens (code review) | **No.** Bearer tokens only resolve linked users, and never rename. Access tokens often lack profile claims (§3). |
| REST password login, user provisioning without passwords (code review) | `POST /api/v1/login` gets `403` while OIDC is on. Users API/UI/CLI take `oidc: {provider, subject}` instead of a password (§3). |
| JWT library or own verification (phase 1 review) | **`jsonwebtoken`** with the RustCrypto backend. Algorithm allowlists and claim checks stay in ferroacs; symmetric keys and RSA keys under 2048 bits are ignored (§6). |
| External test IdP (phase 3 review) | **navikt's mock-oauth2-server** replaces Keycloak: one light container for several issuers. It has no device grant and checks neither client secrets nor redirect URIs; the in-process IdP covers those, and `ferroacs login` is tested only there (§10). |
| A logout during a login (phase 4 review) | Ended sessions are **remembered** for 15 minutes and refused at the callback, serialised with logouts by an advisory lock (§6). |
| `exp` and `jti` in logout tokens (phase 4) | **Required**, as the final specification asks. A provider that leaves them out cannot use back-channel logout (§6). |
| Status of a failed back-channel logout (phase 4) | **`400`** for every failure, also server-side ones, as the specification asks (§6). |
| API tokens from a sign-in (phase 3 review) | **Refused** (`403`) for IdP access tokens and, changing phase 2, for UI sessions: a token would outlive either by far. Capping its expiry would only give one that dies within hours or minutes. Scripts get tokens from `ferroacs-server token create` (§5). |
| `typ: application/at+jwt` (phase 1 review) | **Accepted**, as RFC 9068 §4 requires (§6). |
| Signature algorithms for ID tokens (phase 1 review) | **`ui.algorithms`**, default `RS256` and `ES256`, built in phase 2 (§2, §4). |
| Access held under an old identity (phase 1 review) | Relinking or unlinking **deletes the user's sessions and API tokens** (§3). |
| Recovery with a partly invalid config (phase 1 review) | The subcommands skip only the serve-only checks, including UI client secrets; the rest still applies (§3). |
| Passwordless users before OIDC login exists (phase 1 review) | `ferroacs-server user create` **warns**; from phase 2 only when `[oidc]` is not configured (§3, §11). |
| Password sessions at the cut-over (phase 2) | **Refused** while OIDC is on, like password login tokens (§4, §5). |
| HTTP Basic on the API (phase 2) | **Removed**, with or without OIDC; the project is in beta. A password is traded for an expiring token (§5). |
| Client CLI without `--provider` (phase 1 review) | **Optional** when exactly one provider is configured; the server resolves it (§3). |
| Provider that nothing requests (phase 1 review) | A **background task** refreshes and retries discovery, from phase 2 (§2). |
| User detail page (phase 1 review) | **Built in phase 1**; phase 6 adds the Sessions table to it (§4, §6). |
