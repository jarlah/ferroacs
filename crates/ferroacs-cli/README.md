# ferroacs-cli

`ferroacs`, a non-interactive command-line client for the `/api/v1` REST API. It replaces the
FreeACS context shell (ADR-0014). Shell scripts take the place of the old REPL variables, and
every command can print JSON (`--json`) for piping into `jq`.

```bash
export FERROACS_URL=https://acs.example.com
ferroacs login                     # asks for a password, or sends you to your identity provider

ferroacs unit-type list
ferroacs device list --unit-type 1 --search SN12
ferroacs device set-param 00D09E-SimGW-SN1 Device.WiFi.SSID.1.SSID guest
ferroacs device kick 00D09E-SimGW-SN1
ferroacs job start 7
ferroacs syslog search --unit-type 1 --contains "link down"
```

## Authentication

`ferroacs login` asks the server how people sign in and stores the login for `--url` in
`$XDG_CONFIG_HOME/ferroacs/credentials.json` (mode 0600; `--credentials` or
`FERROACS_CREDENTIALS` picks another file). `ferroacs logout` removes and revokes it.

**With a password:** `ferroacs login` asks for the username and password, showing a star for each
character of the password. A script pipes the password in and names the user:

```bash
ferroacs login --username admin < password.txt
```

There is no flag or environment variable for the password: it is asked for on a terminal, and read
from standard input otherwise. It is sent once, and the token that comes back lasts 12 hours.

`ferroacs user create <name>` gets a new user's password the same way. A server with OIDC takes
none.

**With OIDC** you sign in at your identity provider; `--provider <id>` picks one when the server
has several. By default the CLI opens your browser and receives the answer on `127.0.0.1`.

| Flag | Use it when |
|------|-------------|
| `--device` | There is no browser here: enter the printed code on any device. Chosen by itself when there is no display. |
| `--no-browser` | You want to open the printed URL yourself, on this machine or with the redirect port forwarded over SSH. |

The access token is refreshed as it runs out, until the identity provider ends the login.
`ferroacs logout` revokes the login at the provider where it can. With Keycloak that also ends
logins to other ferroacs servers made through the same client and browser session.

**Scripts** use an API token of their own.
Without OIDC, create one after logging in:

```bash
ferroacs token create ci --days 30 --raw   # then: export FERROACS_TOKEN=…
```

With OIDC, signing in does not allow creating tokens, which would outlive the sign-in by months.
An operator makes one on the server host (a token can then create others, which expire no later
than it does):

```bash
ferroacs-server token create --username ci --name nightly --expires 30d
```

`--token` and `FERROACS_TOKEN` override a stored login.

Run `ferroacs --help` and `ferroacs <noun> --help` for the full command set. Each FreeACS
shell command maps to one of these; see `design/PARITY.md` §12 for the mapping.
