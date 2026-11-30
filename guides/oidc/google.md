# Google

[Overview](README.md) · written from Google's documentation and discovery document, not tried with
a live client.

Google is supported for **signing in to the UI only**. It puts no groups in its tokens, and its
access tokens cannot be checked by ferroacs, so roles are managed in ferroacs and scripts use API
tokens. `ferroacs login` does not work.

## In Google Cloud

Create an **OAuth client ID** of the type *Web application* with the authorised redirect URI
`https://acs.example.com/auth/oidc/google/callback`.

With a Google Workspace, make the consent screen **Internal**, so that only your organisation can
sign in. Otherwise anyone with a Google account can reach ferroacs' sign-in, and only the settings
below keep them out.

## In ferroacs

```toml
public_url = "https://acs.example.com"

[oidc.providers.google]
display_name = "Google"
issuer = "https://accounts.google.com"

[oidc.providers.google.ui]
client_id = "<CLIENT_ID>.apps.googleusercontent.com"

[oidc.providers.google.claims]
username = "email"

[oidc.providers.google.provisioning]
link_by_username = true
```

Set `FERROACS_OIDC_GOOGLE_CLIENT_SECRET` to the client secret. Put `public_url` at the top of the
file, before any `[table]`.

> **Leave `jit` off.** There is no `role_map` to refuse anyone, so with `jit = true` every Google
> account that can sign in would get a read-only user.

## Adding people

Google does not show a user's subject, so link people by their verified e-mail address. Create the
user first, with the address as the username:

```bash
ferroacs-server user create --username alice@example.com --role operator
```

At their first sign-in the user is linked to that Google account, and from then on recognised by
it, whatever happens to the address. Until then, whoever signs in with that verified address gets
the user. Addresses with other characters than `A-Z a-z 0-9 . _ - @` cannot be usernames.

A user named `admin` is never linked by username, so give your administrators their addresses too.

## Logging out

Google offers no logout to applications: logging out of ferroacs ends the ferroacs session only.
