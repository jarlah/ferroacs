# Recovery

[Overview](README.md)

With OpenID Connect on there is **no password to fall back on**. The way in is through commands run
on the server's host, which talk to the database directly. Whoever can run them can become an
administrator, so guard that access accordingly.

## Running the commands

```
ferroacs-server user list
ferroacs-server user create --username <name> --role <admin|operator|read_only> [--provider <id> --oidc-subject <subject>]
ferroacs-server user set-role --username <name> --role <role>
ferroacs-server user set-subject --username <name> [--provider <id>] --oidc-subject <subject>
ferroacs-server user sessions --username <name> [--revoke-all]
ferroacs-server user tokens --username <name> [--revoke-all]
ferroacs-server user revoke-access --username <name>
ferroacs-server token create --username <name> [--name <label>] --expires <1d|12h|30m>
```

They read the same configuration as the server (`--config` or `FERROACS_CONFIG`, and
`FERROACS_DATABASE_URL`). They need no client secrets and no `secret_key`.

**Use the same version as the running server.** The commands bring the database up to their own
version, which an older server may not cope with.

### Docker Compose

```bash
docker compose exec ferroacs ferroacs-server user list
```

If the server's container is not running:

```bash
docker compose run --rm ferroacs ferroacs-server user list
```

### Kubernetes

```bash
kubectl exec deploy/ferroacs -- ferroacs-server user list
```

Where `exec` is not allowed, run a one-off Job from
[`kubernetes-admin-job.yaml`](kubernetes-admin-job.yaml): set its image, Secret, ConfigMap and
command, then

```bash
kubectl apply -f kubernetes-admin-job.yaml
kubectl wait --for=condition=complete job/ferroacs-admin --timeout=2m
kubectl logs job/ferroacs-admin
kubectl delete job ferroacs-admin
```

If the command fails, `kubectl wait` times out; the log says why. Delete the Job before applying it
again.

`token create` prints the token, so it ends up in the Job's log and in whatever collects your logs.
Give such a token a short life and revoke it when you are done
(`user tokens --username <name> --revoke-all` removes all of that user's tokens).

### Directly on a host

Run the binary with the service's environment, for example:

```bash
sudo -u ferroacs ferroacs-server --config /etc/ferroacs/ferroacs.toml user list
```

### If the configuration is refused

The commands check `[oidc]` as the server does, and stop on the same mistakes. Fix the mistake
first. If you cannot, run them with a copy of the configuration that has no `[oidc]` tables;
everything but `--oidc-subject` works that way.

## The provider is down or misconfigured

Make a short-lived token for an existing administrator, and use the CLI or the API with it. The
token goes to standard output, the log to standard error.

```bash
ferroacs-server token create --username alice --expires 1d
ferroacs --url https://acs.example.com --token fa_… status
```

The UI cannot be signed in to with a token.

## Nobody can administer ferroacs

If there is no suitable user yet:

```bash
ferroacs-server user create --username alice --role admin --oidc-subject <subject>
```

If there is one, link it to the right subject and give it the role:

```bash
ferroacs-server user set-subject --username alice --oidc-subject <subject>
ferroacs-server user set-role --username alice --role admin
```

Linking a user who was linked to someone else **deletes their sessions and API tokens**, so do it
before `token create`. With a `role_map`, the next sign-in sets the role from the provider again:
fix the group there, or remove the `role_map`.

## Cutting someone off

1. Remove or disable the person at the provider. This stops new sign-ins and refreshes.
2. Take away what they already hold:

   ```bash
   ferroacs-server user revoke-access --username mallory
   ```

   This ends every UI session and deletes every API token. Administrators can do the same on the
   user's page in the UI, or with `POST /api/v1/users/{id}/revoke-access`.
3. Access tokens the provider already issued to their command line **cannot be revoked** and work
   until they expire. Keep their lifetime short at the provider. To shut those out at once, delete
   the user (`ferroacs --url … user delete <id>`), and with `jit` on make sure step 1 is done, or
   the next UI login creates them again.

## The provider's issuer changed

Users are linked to an issuer and a subject, so after the `issuer` changes nobody is recognised.
Link them again; this deletes their sessions and API tokens:

```bash
ferroacs-server user set-subject --username alice --provider staff --oidc-subject <subject>
```

## Switching OpenID Connect off

Remove the `[oidc]` tables and restart. Links are kept, in case you switch it on again. Users
created while it was on have no password. Make a token for an administrator, then set passwords
through the API (`GET /api/v1/users` shows the ids):

```bash
ferroacs-server token create --username alice --expires 1h
curl -X PUT https://acs.example.com/api/v1/users/1 \
  -H 'Authorization: Bearer fa_…' -H 'Content-Type: application/json' \
  -d '{"username": "alice", "full_name": "Alice", "role": "admin", "password": "<at least 8 characters>"}'
```

`full_name` and `role` replace what the user has. `FERROACS_ADMIN_PASSWORD` creates `admin` only in
a database without users.
