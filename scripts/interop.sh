#!/usr/bin/env bash
# Interop suite (ADR-0015): independent implementations against a real ferroacs server.
#   CWMP: SimulaTR69 (Go CPE simulator), digest auth, discovery, profile value, connection
#         request (kick), reboot, firmware download job (TransferComplete + version update).
#   USP:  OB-USP-Agent (BBF reference agent) over WebSocket AND over MQTT 5 (mosquitto):
#         onboarding, discovery, Set.
# Run from the dev shell: `just interop` (builds the two clients from flake.nix).
set -euo pipefail
cd "$(dirname "$0")/.."
OUT=${OUT:-target/interop}; rm -rf "$OUT"; mkdir -p "$OUT"
DB=ferroacs_interop
API=http://127.0.0.1:18091
PASS=interop-admin
export FERROACS_CREDENTIALS="$OUT/credentials.json"
CLI() { ./target/debug/ferroacs --url $API --json "$@"; }
PIDS=()
cleanup() {
  rm -f "$OUT/obuspa-ws.db" 2>/dev/null || true
  for p in "${PIDS[@]}"; do
    pkill -P "$p" 2>/dev/null || true
    kill "$p" 2>/dev/null || true
  done
}
trap cleanup EXIT
fail() { echo "FAIL: $*"; echo "--- logs in $OUT/"; exit 1; }
ok() { echo "  ok: $*"; }
# wait_for <seconds> <description> '<shell condition>': re-evaluates the condition every second
# (a string, so command substitutions inside it run on every attempt, not once).
wait_for() {
  local t=$1 d=$2 cond=$3
  for _ in $(seq 1 "$t"); do eval "$cond" >/dev/null 2>&1 && { ok "$d"; return 0; }; sleep 1; done
  fail "$d (after ${t}s)"
}

OBUSPA_PKG=$(nix build --no-link --print-out-paths .#obuspa)
OBUSPA=$OBUSPA_PKG/bin/obuspa
SIMULA=$(nix build --no-link --print-out-paths .#simulatr69)/bin/simulatr69
cargo build -q -p ferroacs-server -p ferroacs-cli

# Compile the FirmwareImage.{i}.Download() vendor plugin for OB-USP-Agent.
cc -shared -fPIC -O2 -Wall -Wextra -DENABLE_UDS \
  -I"$OBUSPA_PKG/include/obuspa/include" $(pkg-config --cflags openssl) \
  tests/interop/obuspa_fw_plugin.c -o "$OUT/obuspa_fw_plugin.so" -lpthread

cat > "$OUT/mosquitto.conf" <<CONF
listener 18891 127.0.0.1
allow_anonymous true
CONF
mosquitto -c "$OUT/mosquitto.conf" > "$OUT/mosquitto.log" 2>&1 &
PIDS+=($!)
wait_for 15 "mosquitto broker ready on 18891" 'bash -c "exec 3<>/dev/tcp/127.0.0.1/18891"'

psql -U postgres -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)"
createdb -U postgres -O ferroacs $DB
FERROACS_ADMIN_PASSWORD=$PASS RUST_LOG=info,sqlx=warn \
  ./target/debug/ferroacs-server --config tests/interop/ferroacs.toml > "$OUT/ferroacs.log" 2>&1 &
PIDS+=($!)
wait_for 60 "ferroacs ready" 'curl -fs $API/readyz'
FERROACS_PASSWORD=$PASS CLI login --username admin > /dev/null

echo "== CWMP: SimulaTR69"
SERIAL_NUMBER=INTEROP0001 DATAMODEL_PATH=tests/interop/simulatr69-tr181.csv STATE_PATH="$OUT/simula-state.json" \
ACS_URL=$API/cwmp ACS_AUTH=digest ACS_USERNAME=acs ACS_PASSWORD=acs-interop \
API_HOST=127.0.0.1 API_PORT=17547 CR_UDP=false REBOOT_DELAY=1s UPGRADE_DELAY=1s INFORM_INTERVAL=1h LOG_LEVEL=debug \
  "$SIMULA" > "$OUT/simulatr69.log" 2>&1 &
PIDS+=($!)
DEV=00D09F-SimulaGW-INTEROP0001
wait_for 30 "device registered by discovery ($DEV)" 'CLI device show $DEV'
param() { CLI device params "$1" | jq -r --arg p "$2" '.[] | select(.path == $p) | .value'; }
wait_for 30 "SoftwareVersion read from the CPE" '[ "$(param $DEV Device.DeviceInfo.SoftwareVersion)" = 1.0.0 ]'
UT=$(CLI unit-type list | jq -r '.[] | select(.name == "SimulaGW") | .id')
PROFILE=$(CLI profile list "$UT" | jq -r '.[0].id')
CLI profile set-param "$PROFILE" Device.WiFi.SSID.1.SSID interop-ssid > /dev/null
CLI device kick $DEV > /dev/null
wait_for 60 "profile value applied after a connection request" '[ "$(param $DEV Device.WiFi.SSID.1.SSID)" = interop-ssid ]'
grep -q "SetParameterValues" "$OUT/simulatr69.log" && ok "SimulaTR69 received SetParameterValues" || fail "SPV not seen by SimulaTR69"
# A reboot is queued and runs in the device's next session (FreeACS Restart semantics): kick it.
CLI device reboot $DEV > /dev/null
CLI device kick $DEV > /dev/null
wait_for 60 "reboot executed and confirmed by a BOOT inform" 'grep -q "1 BOOT" "$OUT/simulatr69.log" && [ -z "$(CLI device show $DEV | jq -r "..|.pending_action? // empty")" ]'

# Firmware download job: SimulaTR69 fetches JSON {"version":"2.0.0"} from /files, upgrades and sends TransferComplete.
echo '{"version":"2.0.0"}' > "$OUT/fw-2.0.0.json"
FW_ID=$(CLI file upload "$UT" "$OUT/fw-2.0.0.json" --kind firmware --version 2.0.0 | jq -r '.id')
GRP_ID=$(CLI group create "$UT" all | jq -r '.id')
cat > "$OUT/fw-job.json" <<JSON
{
  "name": "interop-fw",
  "description": "",
  "group_id": $GRP_ID,
  "kind": "software",
  "class": null,
  "file_id": $FW_ID,
  "params": {},
  "stop_rules": "",
  "unconfirmed_timeout_secs": 600,
  "depends_on": null,
  "repeat_count": null,
  "repeat_interval_secs": null,
  "stages": []
}
JSON
JOB_ID=$(CLI job create "$UT" "$OUT/fw-job.json" | jq -r '.id')
CLI job start "$JOB_ID" > /dev/null
CLI device kick $DEV > /dev/null
wait_for 60 "firmware download completed and verified (2.0.0)" '[ "$(CLI job show "$JOB_ID" | jq -r ".counters.completed_ok")" = 1 ] && [ "$(CLI device show $DEV | jq -r ".summary.software_version")" = 2.0.0 ]'

echo "== USP: OB-USP-Agent over WebSocket"
echo "1.0.0" > "$OUT/obuspa-fw-version.txt"
# Run obuspa in a restart loop so Reboot() / AutoActivate firmware upgrades actually reboot it
# with its persisted DB (keeping subscriptions and reporting the new SoftwareVersion in Boot!).
(
  export OBUSPA_FW_STATE="$OUT/obuspa-fw-version.txt"
  "$OBUSPA" -p -v 3 -i lo -x "$OUT/obuspa_fw_plugin.so" -s "$OUT/obuspa-ws.sock" \
    -r tests/interop/obuspa-factory-reset.txt -f "$OUT/obuspa-ws.db" >> "$OUT/obuspa-ws.log" 2>&1 || true
  while [ -f "$OUT/obuspa-ws.db" ]; do
    sleep 1
    "$OBUSPA" -p -v 3 -i lo -x "$OUT/obuspa_fw_plugin.so" -s "$OUT/obuspa-ws.sock" \
      -f "$OUT/obuspa-ws.db" >> "$OUT/obuspa-ws.log" 2>&1 || break
  done
) &
PIDS+=($!)
wait_for 60 "USP/WS agent registered" 'CLI device list | jq -e ".[] | select(.protocol == \"usp\")"'
UDEV=$(CLI device list | jq -r '.[] | select(.protocol == "usp") | .device_id' | head -1)
wait_for 60 "WS data model discovered (DeviceInfo.SoftwareVersion)" 'CLI device params "$UDEV" | grep -q Device.DeviceInfo.SoftwareVersion'
UUT=$(CLI device show "$UDEV" | jq -r '[..|.unit_type_id? // empty][0]')
UPROFILE=$(CLI profile list "$UUT" | jq -r '.[0].id')
CLI profile set-param "$UPROFILE" Device.LocalAgent.Controller.1.PeriodicNotifInterval 7200 --type unsignedInt > /dev/null
CLI device kick "$UDEV" > /dev/null
wait_for 60 "USP/WS Set applied by the agent" '[ "$(param "$UDEV" Device.LocalAgent.Controller.1.PeriodicNotifInterval)" = 7200 ]'

# USP firmware download via Operate Device.DeviceInfo.FirmwareImage.2.Download() (ADR-0007, SD-30).
printf 'FERROACS-USP-FW:2.0.0\n' > "$OUT/obuspa-fw-2.0.0.bin"
UFW_ID=$(CLI file upload "$UUT" "$OUT/obuspa-fw-2.0.0.bin" --kind firmware --version 2.0.0 | jq -r '.id')
UGRP_ID=$(CLI group create "$UUT" all | jq -r '.id')
cat > "$OUT/usp-fw-job.json" <<JSON
{
  "name": "interop-usp-fw",
  "description": "",
  "group_id": $UGRP_ID,
  "kind": "software",
  "class": null,
  "file_id": $UFW_ID,
  "params": {},
  "stop_rules": "",
  "unconfirmed_timeout_secs": 600,
  "depends_on": null,
  "repeat_count": null,
  "repeat_interval_secs": null,
  "stages": []
}
JSON
UJOB_ID=$(CLI job create "$UUT" "$OUT/usp-fw-job.json" | jq -r '.id')
CLI job start "$UJOB_ID" > /dev/null
CLI device kick "$UDEV" > /dev/null
wait_for 60 "USP firmware download completed and verified after reboot (2.0.0)" '[ "$(CLI job show "$UJOB_ID" | jq -r ".counters.completed_ok")" = 1 ] && [ "$(CLI device show "$UDEV" | jq -r ".summary.software_version")" = 2.0.0 ]'

echo "== USP: OB-USP-Agent over MQTT 5"
"$OBUSPA" -p -v 3 -i lo -s "$OUT/obuspa-mqtt.sock" -r tests/interop/obuspa-mqtt-factory-reset.txt -f "$OUT/obuspa-mqtt.db" > "$OUT/obuspa-mqtt.log" 2>&1 &
PIDS+=($!)
MDEV=os::00D09E-INTEROPMQTT1
wait_for 60 "USP/MQTT agent registered ($MDEV)" 'CLI device show "$MDEV"'
wait_for 60 "MQTT data model discovered (DeviceInfo.SoftwareVersion)" 'CLI device params "$MDEV" | grep -q Device.DeviceInfo.SoftwareVersion'
CLI device set-param "$MDEV" Device.LocalAgent.Controller.1.PeriodicNotifInterval 3600 --type unsignedInt > /dev/null
CLI device kick "$MDEV" > /dev/null
wait_for 60 "USP/MQTT Set applied by the agent" '[ "$(param "$MDEV" Device.LocalAgent.Controller.1.PeriodicNotifInterval)" = 3600 ]'

# On-demand USP protocol commands against live OB-USP-Agent: GetSupportedProtocol, GetInstances, Operate.
PROTO_CMD=$(CLI device supported-protocol "$UDEV" --kick | jq -r '.id')
wait_for 30 "OB-USP-Agent GetSupportedProtocol completed" '[ "$(CLI device command "$PROTO_CMD" | jq -r ".status")" = completed ] && CLI device command "$PROTO_CMD" | jq -e ".result.versions | contains(\"1.\")"'

INST_CMD=$(CLI device get-instances "$UDEV" Device.LocalAgent.Subscription. --kick | jq -r '.id')
wait_for 30 "OB-USP-Agent GetInstances completed" '[ "$(CLI device command "$INST_CMD" | jq -r ".status")" = completed ] && CLI device command "$INST_CMD" | jq -e ".result.instances | length > 0"'

OP_CMD=$(CLI device operate "$UDEV" "Device.SelfTestDiagnostics()" --kick | jq -r '.id')
wait_for 30 "OB-USP-Agent Operate Device.SelfTestDiagnostics() completed" '[ "$(CLI device command "$OP_CMD" | jq -r ".status")" = completed ]'

echo "interop: all checks passed"
