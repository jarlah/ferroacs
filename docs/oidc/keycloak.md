# Keycloak

[Overview](README.md) · tried against Keycloak 26.

The examples use the realm `ferroacs`, the provider id `staff`, `https://acs.example.com` for
ferroacs and `https://sso.example.com` for Keycloak.

## In Keycloak

### Client `ferroacs-ui`

| Setting | Value |
|---|---|
| Client authentication | On |
| Authentication flow | Standard flow |
| Valid redirect URIs | `https://acs.example.com/auth/oidc/staff/callback` |
| Valid post logout redirect URIs | `https://acs.example.com/login` |
| Backchannel logout URL | `https://acs.example.com/auth/oidc/staff/backchannel-logout` |
| Backchannel logout session required | On, or see [Logging out](#logging-out) |

Copy the client secret from the **Credentials** tab.

Keycloak calls the back-channel URL itself, so it must be reachable **from Keycloak**. In
containers, `localhost` is Keycloak's own.

### Client `ferroacs-cli`

| Setting | Value |
|---|---|
| Client authentication | Off (a public client) |
| Authentication flow | Standard flow and OAuth 2.0 Device Authorization Grant |
| Valid redirect URIs | `http://127.0.0.1/*` (matches any port) |

The CLI asks for the `offline_access` scope, so people need the realm role `offline_access`. It is
among a realm's default roles.

Add a mapper to the client's dedicated scope, so that its access tokens are meant for ferroacs:

| Mapper type | Setting | Value |
|---|---|---|
| Audience | Included Custom Audience | `ferroacs-api` |
| | Add to access token | On |

### Groups

Create the groups `ferroacs-admins`, `ferroacs-operators` and `ferroacs-readers`, and put people in
them. Add this mapper to the dedicated scope of **both** clients:

| Mapper type | Setting | Value |
|---|---|---|
| Group Membership | Token Claim Name | `groups` |
| | Full group path | Off |
| | Add to ID token, Add to access token | On |

## In ferroacs

```toml
public_url = "https://acs.example.com"

[oidc.providers.staff]
display_name = "Contoso"
issuer = "https://sso.example.com/realms/ferroacs"

[oidc.providers.staff.ui]
client_id = "ferroacs-ui"

[oidc.providers.staff.cli]
client_id = "ferroacs-cli"

[oidc.providers.staff.api]
audience = "ferroacs-api"

[oidc.providers.staff.provisioning]
jit = true

[oidc.providers.staff.role_map]
admin = ["ferroacs-admins"]
operator = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]
```

Set `FERROACS_OIDC_STAFF_CLIENT_SECRET` to the secret of `ferroacs-ui`.

`public_url` is a top-level setting: put it at the top of the file, before any `[table]`.

## Linking a user

A user's subject is the **ID** shown on their page in the Keycloak admin console:

```bash
ferroacs-server user create --username alice --role admin --oidc-subject 3f1c9a5e-…
```

With `jit = true` and a `role_map`, as above, people in one of the groups need no linking: they get
a user at their first UI login.

## Logging out

Logging out of ferroacs also ends the Keycloak session, and ending a session in Keycloak ends the
ferroacs UI session through the back-channel. Access tokens already issued work until they expire.

> **Signing out all of a user's sessions in Keycloak may not end them all in ferroacs.** With
> Keycloak 26.0, signing out a user with several sessions sent ferroacs a logout notice for only
> one of them. To cut someone off, also run
> [`ferroacs-server user revoke-access`](recovery.md#cutting-someone-off).

| Backchannel logout session required | A sign-out in Keycloak ends in ferroacs |
|---|---|
| On | the matching session; signing out all of a user's sessions reached only one |
| Off | **every** ferroacs session of that user, also when only one session was signed out |

Choose Off if ending too much is better than ending too little. Logging out of ferroacs in one
browser then also ends the user's ferroacs sessions elsewhere.

Keycloak keeps one session per client for a browser's sign-ins, so `ferroacs logout` also ends the
logins to other ferroacs servers that were made through the same client in the same browser
session.
