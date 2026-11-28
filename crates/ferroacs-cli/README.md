# ferroacs-cli

`ferroacs`, a non-interactive command-line client for the `/api/v1` REST API. It replaces the
FreeACS context shell (ADR-0014). Shell scripts take the place of the old REPL variables, and
every command can print JSON (`--json`) for piping into `jq`.

```bash
export FERROACS_URL=https://acs.example.com
export FERROACS_TOKEN=$(ferroacs --user admin --password … token create ci --raw)

ferroacs unit-type list
ferroacs device list --unit-type 1 --search SN12
ferroacs device set-param 00D09E-SimGW-SN1 Device.WiFi.SSID.1.SSID guest
ferroacs device kick 00D09E-SimGW-SN1
ferroacs job start 7
ferroacs syslog search --unit-type 1 --contains "link down"
```

Run `ferroacs --help` and `ferroacs <noun> --help` for the full command set. Each FreeACS
shell command maps to one of these; see `design/PARITY.md` §12 for the mapping.
