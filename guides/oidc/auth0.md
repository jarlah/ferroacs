# Auth0

[Overview](README.md) · written from Auth0's documentation, not tried against a live tenant.

The examples use the provider id `staff`, `https://acs.example.com` and the tenant
`contoso.eu.auth0.com`.

## In Auth0

### An API

- Identifier: `https://ferroacs` (this becomes `api.audience`).
- Signing algorithm: RS256.
- **Allow Offline Access:** on, so that the CLI can refresh its login.

### Application `ferroacs-ui` (Regular Web Application)

- Allowed Callback URLs: `https://acs.example.com/auth/oidc/staff/callback`
- Allowed Logout URLs: `https://acs.example.com/login`
- Advanced Settings → OAuth → JsonWebToken Signature Algorithm: **RS256**. ferroacs never accepts
  HS256.

### Application `ferroacs-cli` (Native)

- Advanced Settings → Grant Types: **Device Code** and **Refresh Token**.

Use `ferroacs login --device`. The browser sign-in listens on a different port each time, and Auth0
matches the port of a callback URL.

### Roles

Create the roles `ferroacs-admins`, `ferroacs-operators` and `ferroacs-readers` and give them to
people. Tokens do not carry them unless a **post-login Action** adds them, to both kinds of token:

```js
exports.onExecutePostLogin = async (event, api) => {
  const roles = event.authorization?.roles ?? [];
  api.idToken.setCustomClaim("https://ferroacs/roles", roles);
  api.accessToken.setCustomClaim("https://ferroacs/roles", roles);
};
```

Deploy it and add it to the Login flow.

### Logout

Tenant Settings → Advanced: **RP-Initiated Logout End Session Endpoint Discovery** must be on. It
is by default for newer tenants.

## In ferroacs

```toml
public_url = "https://acs.example.com"

[oidc.providers.staff]
display_name = "Contoso"
issuer = "https://contoso.eu.auth0.com/"   # with the trailing slash

[oidc.providers.staff.ui]
client_id = "<UI_CLIENT_ID>"

[oidc.providers.staff.cli]
client_id = "<CLI_CLIENT_ID>"

[oidc.providers.staff.api]
audience = "https://ferroacs"

[oidc.providers.staff.claims]
username = "email"                         # Auth0 sends no preferred_username
roles = "https://ferroacs/roles"

[oidc.providers.staff.provisioning]
jit = true

[oidc.providers.staff.role_map]
admin = ["ferroacs-admins"]
operator = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]
```

Set `FERROACS_OIDC_STAFF_CLIENT_SECRET` to the secret of `ferroacs-ui`. Put `public_url` at the top
of the file, before any `[table]`.

An e-mail address is only usable as a username if it has no other characters than
`A-Z a-z 0-9 . _ - @` (a `+`, for instance, is refused).

## Linking a user

A user's subject is their **user_id**, such as `auth0|64f0…`:

```bash
ferroacs-server user create --username alice@contoso.com --role admin --oidc-subject 'auth0|64f0…'
```

## Back-channel logout

Available on Auth0's Enterprise plans: set the application's Back-Channel Logout URI to
`https://acs.example.com/auth/oidc/staff/backchannel-logout`. Without it, a ferroacs session ends
at logout, at expiry (`oidc.session_hours`) or when an administrator
[revokes it](recovery.md#cutting-someone-off).
