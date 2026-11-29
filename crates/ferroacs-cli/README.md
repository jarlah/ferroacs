# ferroacs-cli

`ferroacs`, a non-interactive command-line client for the `/api/v1` REST API. It replaces the
FreeACS context shell (ADR-0014). Shell scripts take the place of the old REPL variables, and
every command can print JSON (`--json`) for piping into `jq`.

```bash
export FERROACS_URL=https://acs.example.com
ferroacs login --username admin    # asks for the password once

ferroacs unit-type list
ferroacs device list --unit-type 1 --search SN12
ferroacs device set-param 00D09E-SimGW-SN1 Device.WiFi.SSID.1.SSID guest
ferroacs device kick 00D09E-SimGW-SN1
ferroacs job start 7
ferroacs syslog search --unit-type 1 --contains "link down"
```

## Authentication

`ferroacs login` sends the password once and stores the token that comes back, which lasts 12
hours, in `$XDG_CONFIG_HOME/ferroacs/credentials.json` (mode 0600; `--credentials` or
`FERROACS_CREDENTIALS` picks another file). `ferroacs logout` revokes it. In scripts, set
`FERROACS_PASSWORD` for `login`, or better, give them an API token of their own:

```bash
ferroacs token create ci --days 30 --raw   # then: export FERROACS_TOKEN=…
```

`--token` and `FERROACS_TOKEN` override a stored login. A server with OIDC has no password
login, so it takes an API token.

Run `ferroacs --help` and `ferroacs <noun> --help` for the full command set. Each FreeACS
shell command maps to one of these; see `design/PARITY.md` §12 for the mapping.
