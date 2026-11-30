# Okta

[Overview](README.md) · written from Okta's documentation, not tried against a live tenant.

The examples use the provider id `staff`, `https://acs.example.com` and the Okta domain
`contoso.okta.com`.

Use a **custom authorization server** (Security → API), such as the one named `default`. Access
tokens of the org authorization server are not meant to be checked by other services.

## In Okta

### Application `ferroacs-ui` (OIDC, Web Application)

- Grant type: Authorization Code
- Sign-in redirect URI: `https://acs.example.com/auth/oidc/staff/callback`
- Sign-out redirect URI: `https://acs.example.com/login`

### Application `ferroacs-cli` (OIDC, Native Application)

- Grant types: Authorization Code, Refresh Token and Device Authorization
- Sign-in redirect URI: `http://127.0.0.1/callback`

Assign people to both applications. The authorization server's **access policy** must let both use
it, and a rule of that policy must allow **Device Authorization** for `--device`. If Okta refuses
the redirect URI of the browser sign-in, use `ferroacs login --device`.

### Claims

Add these to the authorization server, each of them **twice**: once for the ID token, set to be
included *always*, and once for the access token.

| Name | Value type | Value |
|---|---|---|
| `ferroacs_uid` | Expression | `user.getInternalProperty("id")` |
| `groups` | Groups | filter: starts with `ferroacs-` |

`ferroacs_uid` is needed because `sub` is the user's ID in an ID token but their username in an
access token, so the UI and the CLI would see two different people. Check both claims with the
authorization server's **Token Preview**.

Create the groups `ferroacs-admins`, `ferroacs-operators` and `ferroacs-readers`.

## In ferroacs

```toml
public_url = "https://acs.example.com"

[oidc.providers.staff]
display_name = "Contoso"
issuer = "https://contoso.okta.com/oauth2/default"

[oidc.providers.staff.ui]
client_id = "<UI_CLIENT_ID>"

[oidc.providers.staff.cli]
client_id = "<CLI_CLIENT_ID>"

[oidc.providers.staff.api]
audience = "api://default"       # the authorization server's audience

[oidc.providers.staff.claims]
subject = "ferroacs_uid"

[oidc.providers.staff.provisioning]
jit = true

[oidc.providers.staff.role_map]
admin = ["ferroacs-admins"]
operator = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]
```

Set `FERROACS_OIDC_STAFF_CLIENT_SECRET` to the secret of `ferroacs-ui`. Put `public_url` at the top
of the file, before any `[table]`.

## Linking a user

A user's subject is their Okta **user ID** (`00u…`), shown in the address of their page in the admin
console:

```bash
ferroacs-server user create --username alice@contoso.com --role admin --oidc-subject 00u…
```

## Logging out

Logging out of ferroacs also signs out of Okta. This guide does not set up back-channel logout:
without it, a ferroacs session ends at logout, at expiry (`oidc.session_hours`) or when an
administrator [revokes it](recovery.md#cutting-someone-off).
