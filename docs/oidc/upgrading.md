# Upgrading to a release with OpenID Connect

[Overview](README.md) · from 0.1.0-beta.1.

Back up the database first. The new server migrates it when it starts, so stop all nodes and
upgrade them together.

## Changes for everyone

These apply whether or not you configure `[oidc]`.

| Before | Now |
|---|---|
| The API accepted `Authorization: Basic` | It does not. Send `Authorization: Bearer` with an API token. |
| `ferroacs --user … --password …`, or `FERROACS_USER` and `FERROACS_PASSWORD` | Both are gone. Run `ferroacs login` once, or pass an API token with `--token` or `FERROACS_TOKEN`. |
| `ferroacs user create <name> --password …` | There is no `--password`: the command asks for the new password, or reads it from a pipe. |
| `DELETE /api/v1/tokens/{id}` answered `ok` for any id | `404` if the token is not yours or does not exist. |
| An API token could be given any number of `days` | Between 1 and 36500, or none for a token that does not expire. |

`ferroacs login` is new. With a password it stores a token that lasts 12 hours. In a script, pipe the
password in and give `--username`, or use an API token.

## Switching to OpenID Connect

Switching on `[oidc]` changes how everyone signs in:

- Password login stops, and so do UI sessions and tokens made by password logins.
- `FERROACS_ADMIN_PASSWORD` no longer creates `admin`.
- Every user needs to be linked to the provider, or be created or linked at first login.
- Signing in no longer allows creating API tokens. Make them with `ferroacs-server token create`,
  or with an existing API token. They need a lifetime of at most `oidc.api_token_max_days`, and a
  token made with a token expires no later than it.

A safe order:

1. Upgrade, and check that everything works as before.
2. Register ferroacs at your provider ([guides](README.md)) and write the new configuration.
3. Link your users with the new configuration, while the server still runs the old one:

   ```bash
   ferroacs-server --config new.toml user set-subject --username alice --oidc-subject <subject>
   ```

   Linking a user who was not linked takes nothing away. Make sure at least one administrator is
   linked, or will be at first login.
4. Make API tokens for your scripts, with a lifetime.
5. Restart the server with the new configuration, and sign in.

If you cannot get in, see [Recovery](recovery.md).

## Review old API tokens

API tokens made before `[oidc]` keep working, **also after their owner is removed at the
provider**, and many never expire. At startup the server warns how many such tokens exist.

List them in the database:

```sql
SELECT u.id AS user_id, u.username, t.id AS token_id, t.name, t.created_at, t.last_used_at
FROM api_tokens t
JOIN users u ON u.id = t.user_id
WHERE t.expires_at IS NULL AND NOT t.password_login
ORDER BY t.last_used_at DESC NULLS LAST;
```

With Docker Compose:

```bash
docker compose exec db psql -U ferroacs -d ferroacs -c "<the query>"
```

For each token, decide who still needs it. Replace those with tokens that expire, then delete the
old ones on the user's page in the UI, or with
`DELETE /api/v1/users/{user_id}/tokens/{token_id}`. To remove all of a user's tokens:

```bash
ferroacs-server user tokens --username alice --revoke-all
```
