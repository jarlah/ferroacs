#!/usr/bin/env bash
# Interop suite (ADR-0015): independent implementations against a real ferroacs server.
#   CWMP: SimulaTR69 (Go CPE simulator), digest auth, discovery, profile value, connection
#         request (kick), reboot.
#   USP:  OB-USP-Agent (BBF reference agent) over WebSocket: onboarding, discovery, Set.
# Run from the dev shell: `just interop` (builds the two clients from flake.nix).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-target/interop}; rm -rf "$OUT"; mkdir -p "$OUT"
DB=ferroacs_interop
API=http://127.0.0.1:18091
PASS=interop-admin
CLI() { ./target/debug/ferroacs --url $API --user admin --password $PASS --json "$@"; }
PIDS=()
cleanup() { for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- logs in $OUT/"; exit 1; }
ok() { echo "  ok: $*"; }
# wait_for <seconds> <description> <command...>: retries the command every second.
wait_for() {
  local t=$1 d=$2; shift 2
  for _ in $(seq 1 "$t"); do "$@" >/dev/null 2>&1 && { ok "$d"; return 0; }; sleep 1; done
  fail "$d (after ${t}s)"
}

OBUSPA=$(nix build --no-link --print-out-paths .#obuspa)/bin/obuspa
SIMULA=$(nix build --no-link --print-out-paths .#simulatr69)/bin/simulatr69
cargo build -q -p ferroacs-server -p ferroacs-cli

psql -U postgres -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)"
createdb -U postgres -O ferroacs $DB
FERROACS_ADMIN_PASSWORD=$PASS RUST_LOG=info,sqlx=warn \
  ./target/debug/ferroacs-server --config tests/interop/ferroacs.toml > "$OUT/ferroacs.log" 2>&1 &
PIDS+=($!)
wait_for 60 "ferroacs ready" curl -fs $API/readyz

echo "== CWMP: SimulaTR69"
SERIAL_NUMBER=INTEROP0001 DATAMODEL_PATH=tests/interop/simulatr69-tr181.csv STATE_PATH="$OUT/simula-state.json" \
ACS_URL=$API/cwmp ACS_AUTH=digest ACS_USERNAME=acs ACS_PASSWORD=acs-interop \
API_HOST=127.0.0.1 API_PORT=17547 CR_UDP=false REBOOT_DELAY=1s INFORM_INTERVAL=1h LOG_LEVEL=debug \
  "$SIMULA" > "$OUT/simulatr69.log" 2>&1 &
PIDS+=($!)
DEV=00D09F-SimulaGW-INTEROP0001
wait_for 30 "device registered by discovery ($DEV)" sh -c "CLI() { ./target/debug/ferroacs --url $API --user admin --password $PASS --json \"\$@\"; }; CLI device show $DEV"
param() { CLI device params "$1" | jq -r --arg p "$2" '.[$p].v // .[$p].value // (.[] | select(.path? == $p) | .value) // empty' 2>/dev/null; }
wait_for 30 "SoftwareVersion read from the CPE" test "$(param $DEV Device.DeviceInfo.SoftwareVersion)" = "1.0.0"
UT=$(CLI unit-type list | jq -r '.[] | select(.name == "SimulaGW") | .id')
PROFILE=$(CLI profile list "$UT" | jq -r '.[0].id')
CLI profile set-param "$PROFILE" Device.WiFi.SSID.1.SSID interop-ssid > /dev/null
CLI device kick $DEV > /dev/null
wait_for 60 "profile value applied after a connection request" test "$(param $DEV Device.WiFi.SSID.1.SSID)" = "interop-ssid"
grep -q "interop-ssid" "$OUT/simulatr69.log" && ok "SimulaTR69 received SetParameterValues" || fail "SPV not seen by SimulaTR69"
CLI device reboot $DEV > /dev/null
wait_for 60 "reboot executed and confirmed by a BOOT inform" sh -c "grep -qiE 'reboot' '$OUT/simulatr69.log' && [ \"\$(./target/debug/ferroacs --url $API --user admin --password $PASS --json device show $DEV | jq -r '.pending_action // .device.pending_action // empty')\" = '' ]"

echo "== USP: OB-USP-Agent over WebSocket"
"$OBUSPA" -p -v 3 -r tests/interop/obuspa-factory-reset.txt -f "$OUT/obuspa.db" > "$OUT/obuspa.log" 2>&1 &
PIDS+=($!)
wait_for 60 "USP agent registered" sh -c "./target/debug/ferroacs --url $API --user admin --password $PASS --json device list | jq -e '.[] | select(.protocol == \"usp\")'"
UDEV=$(CLI device list | jq -r '.[] | select(.protocol == "usp") | .device_id' | head -1)
wait_for 60 "data model discovered (DeviceInfo.SoftwareVersion)" sh -c "./target/debug/ferroacs --url $API --user admin --password $PASS --json device params '$UDEV' | grep -q 'Device.DeviceInfo.SoftwareVersion'"
UUT=$(CLI device show "$UDEV" | jq -r '.unit_type_id // .device.unit_type_id')
UPROFILE=$(CLI profile list "$UUT" | jq -r '.[0].id')
CLI profile set-param "$UPROFILE" Device.LocalAgent.Controller.1.PeriodicNotifInterval 7200 --type unsignedInt > /dev/null
CLI device kick "$UDEV" > /dev/null
wait_for 60 "USP Set applied by the agent" test "$(param "$UDEV" Device.LocalAgent.Controller.1.PeriodicNotifInterval)" = "7200"

echo "interop: all checks passed"
