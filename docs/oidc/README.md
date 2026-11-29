# Single sign-on with OpenID Connect

With `[oidc]` configured, people sign in to the ferroacs UI and with `ferroacs login` through your
identity provider, and the REST API accepts its access tokens.

> OpenID Connect support is newer than release 0.1.0-beta.1. Build from `master`, or wait for the
> next release.

| Guide | UI | `ferroacs login` | API access tokens | Back-channel logout |
|---|---|---|---|---|
| [Keycloak](keycloak.md) | yes | browser or `--device` | yes | yes |
| [Microsoft Entra ID](entra.md) | yes | browser or `--device` | yes | no (Entra has none) |
| [Auth0](auth0.md) | yes | `--device` | yes | Auth0 Enterprise plans |
| [Okta](okta.md) | yes | browser or `--device` | yes | not covered |
| [Google](google.md) | yes | no, use API tokens | no | no |

The Keycloak guide has been followed against a real Keycloak. The others are written from the
vendors' documentation and have not been tried against a live tenant.

Also read [Recovery](recovery.md) **before** you switch over, and [Upgrading](upgrading.md) if you
run ferroacs already.

## Before you start

**Password login is switched off** while `[oidc]` is configured: no password form, no
`FERROACS_ADMIN_PASSWORD`, and sessions and tokens from earlier password logins stop working.
Scripts use API tokens, which must then expire.

Decide on two things:

- **The public URL:** the address browsers use to reach ferroacs, such as
  `https://acs.example.com`. It is the top-level `public_url`; set `oidc.public_url` if devices use
  another one.
- **A provider id** for each provider: 1 to 32 characters of `a-z`, `0-9` and `-`. The guides use
  `staff`. It is part of the URLs you register, so changing it later means registering them again.

The addresses you register at the provider, for the id `staff`:

| What | Address |
|---|---|
| Redirect URI of the UI | `https://acs.example.com/auth/oidc/staff/callback` |
| Redirect URI after logout | `https://acs.example.com/login` |
| Back-channel logout URL, where offered | `https://acs.example.com/auth/oidc/staff/backchannel-logout` |
| Redirect URI of the CLI | `http://127.0.0.1/callback`, on any port |

## Setting up

1. Register ferroacs at your provider, following its guide.
2. Add the `[oidc]` tables from the guide to the server's configuration file.
3. Give the server the UI client's secret in `FERROACS_OIDC_<ID>_CLIENT_SECRET`: the id in upper
   case with `-` as `_`, so `FERROACS_OIDC_STAFF_CLIENT_SECRET`. It is never read from the file.
4. Create the first administrator on the server's host ([how](recovery.md#running-the-commands)):

   ```bash
   ferroacs-server user create --username alice --role admin --oidc-subject <subject>
   ```

   `<subject>` is the value that identifies the person at the provider; each guide says where to
   find it. With several providers, add `--provider staff`.
5. Restart the server and open the sign-in page. A provider ferroacs cannot reach is shown
   disabled; the server log says why, and so does `oidc_providers` in `GET /api/v1/status`.

## Who gets in

| Setting under `[oidc.providers.<id>]` | Effect |
|---|---|
| nothing more | Only users who are linked to a subject: `user create --oidc-subject` or `user set-subject`. Roles are managed in ferroacs. |
| `provisioning.jit = true` | Unknown people get a user at their first UI login, with `provisioning.default_role` (`read_only` unless set) and no unit types. |
| `provisioning.link_by_username = true` | An existing, unlinked user with the same username is linked at first login. Never the user `admin`. Only turn this on if people cannot choose or reuse usernames at the provider. |
| `role_map` | The provider decides roles. Someone in none of the listed groups is refused. A role changed in ferroacs is overwritten at the next login. |
| `scope_map` | The provider decides which unit types (and profiles) a person sees. Editing them in ferroacs is refused for these users. |

```toml
[[oidc.providers.staff.scope_map]]
groups = ["acs-vendor-x"]      # values of the roles claim, or of claims.scopes if set
unit_type = "HGW-1000"         # by name
profile = "default"            # optional: only this profile
```

`jit` creates users at UI login only. Someone who only uses `ferroacs login` or the API must be
linked first.

Two settings apply to all providers, under `[oidc]`: `session_hours` (how long a UI session lasts,
12) and `api_token_max_days` (the longest life of an API token, 90).

## Signing in from the command line

```bash
ferroacs --url https://acs.example.com login            # opens a browser
ferroacs --url https://acs.example.com login --device   # shows a code to enter on any device
```

With several providers, add `--provider staff`. A sign-in does not allow creating API tokens; make
those on the host with `ferroacs-server token create`.

## When something does not work

The sign-in page shows a short reason, and `/login?error=<code>` carries its code:

| Code | Look at |
|---|---|
| `provider_unavailable` | The server cannot fetch the provider's discovery document or keys. Check `issuer`, DNS, TLS and proxies. |
| `access_denied`, `idp_error` | The provider refused. Check that the person is assigned to the application. |
| `invalid_state` | The login took more than 10 minutes, or ferroacs was reached at another address than `public_url`. |
| `login_failed` | The server could not exchange the code or accept the ID token: client secret, `issuer`, signature algorithm or the subject claim. The server log has the reason. |
| `not_provisioned` | No user is linked to this subject, and `jit` is off. |
| `no_role` | `role_map` is set and the roles claim names none of its groups. Is the claim in the token? |
| `username_taken` | Another user has this username. Link by subject, or set `username_prefix`. |
| `invalid_username` | The username claim is missing, longer than 64 characters or uses characters other than `A-Z a-z 0-9 . _ - @`. Choose another `claims.username`. |

For the API and `ferroacs login`:

- `403 not_provisioned` or `403 no_role`: the token is valid, but ferroacs does not let its owner
  in. The server logs the token's `subject` at `info`, which is what to link.
- `401 invalid access token`: run the server with `RUST_LOG=info,ferroacs_server=debug` to see why.
  Common causes are another `aud` than `api.audience`, or an ID token sent as an access token.

## Other providers

A provider works if it publishes a discovery document and keys (JWKS), signs with RS256 or ES256
(or another algorithm you list), and, for the API and CLI, issues **JWT access tokens** that carry
a `scope` or `scp` claim and an `aud` you can set. `ferroacs login --device` needs the device
authorization grant (RFC 8628). ID tokens are never accepted by the API.

Every setting is described in the
[design document](https://github.com/jarlah/ferroacs/blob/master/design/OIDC.md#2-configuration).
