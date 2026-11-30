# Microsoft Entra ID

[Overview](README.md) · written from Microsoft's documentation, not tried against a live tenant.

The examples use the provider id `staff` and `https://acs.example.com`. `<TENANT_ID>`,
`<UI_ID>`, `<CLI_ID>` and `<API_ID>` are the directory (tenant) ID and the application (client) IDs.

## In Entra

Register **three** applications. The API must not be exposed on the UI's registration: its ID
tokens would then be meant for the API, and ferroacs refuses to start with such a configuration.

### 1. `ferroacs-api`

- No platform and no secret.
- **Expose an API:** keep the default Application ID URI, `api://<API_ID>`, and add a scope named
  `access`.
- **Manifest:** set `api.requestedAccessTokenVersion` to `2` (called
  `accessTokenAcceptedVersion` in the older manifest format). Without it, access tokens name the
  version 1 issuer and ferroacs refuses them.
- **App roles:** create `ferroacs-admins`, `ferroacs-operators` and `ferroacs-readers` (the values),
  allowed for users and groups.

### 2. `ferroacs-ui`

- Platform **Web**, with two redirect URIs: `https://acs.example.com/auth/oidc/staff/callback` and
  `https://acs.example.com/login` (where Entra returns after logout).
- A client secret. ferroacs does not authenticate with a certificate.
- The same three **app roles** as on the API.

### 3. `ferroacs-cli`

- Platform **Mobile and desktop applications**, redirect URI `http://127.0.0.1/callback`. Entra
  ignores the port of a loopback address, but not the path. If the portal does not accept an
  `http://127.0.0.1` address, add it in the manifest.
- **Allow public client flows:** Yes (needed for `--device`).
- **API permissions:** add the `access` scope of `ferroacs-api`, and grant consent.

### Assign people

Assign users or groups to the app roles under **Enterprise applications**, on **both**
`ferroacs-ui` (for the UI) and `ferroacs-api` (for the CLI and API). Assigning groups to roles needs
a licence that includes it.

App roles are used instead of the `groups` claim, which holds object IDs and is left out of the
token for people in more than 200 groups.

## In ferroacs

```toml
public_url = "https://acs.example.com"

[oidc.providers.staff]
display_name = "Contoso"
issuer = "https://login.microsoftonline.com/<TENANT_ID>/v2.0"

[oidc.providers.staff.ui]
client_id = "<UI_ID>"

[oidc.providers.staff.cli]
client_id = "<CLI_ID>"
scopes = ["openid", "offline_access", "profile", "api://<API_ID>/access"]

[oidc.providers.staff.api]
audience = "<API_ID>"            # the ID itself, not api://…

[oidc.providers.staff.claims]
subject = "oid"                  # `sub` differs between the three applications
roles = "roles"

[oidc.providers.staff.provisioning]
jit = true

[oidc.providers.staff.role_map]
admin = ["ferroacs-admins"]
operator = ["ferroacs-operators"]
read_only = ["ferroacs-readers"]
```

Set `FERROACS_OIDC_STAFF_CLIENT_SECRET` to the secret of `ferroacs-ui`, and renew it before it
expires. Put `public_url` at the top of the file, before any `[table]`.

## Linking a user

A user's subject is their **Object ID**:

```bash
ferroacs-server user create --username alice@contoso.com --role admin --oidc-subject <OBJECT_ID>
```

The username comes from `preferred_username`. For guests it contains `#EXT#`, which ferroacs does
not accept. To let guests in, add the optional `email` claim to the UI's ID token and set
`claims.username = "email"`. Entra does not mark that address as verified, so `link_by_username`
does not work with it.

## Logging out

Entra has no back-channel logout. A ferroacs session ends when the person logs out of ferroacs,
when it expires (`oidc.session_hours`), or when an administrator
[revokes it](recovery.md#cutting-someone-off). Entra offers no token revocation to the CLI, so
`ferroacs logout` removes the stored login but the refresh token stays valid at Entra.
