#!/usr/bin/env bash
set -euo pipefail
[ -f target/shots/server.pid ] && kill "$(cat target/shots/server.pid)" 2>/dev/null || true
sleep 1
psql -U postgres -d postgres -qc "drop database if exists ferroacs_ui with (force)" -qc "create database ferroacs_ui owner ferroacs"
sed 's/ferroacs_load/ferroacs_ui/' scripts/loadtest.toml > target/shots/ui.toml
FERROACS_ADMIN_PASSWORD=admin-pass nohup ./target/debug/ferroacs-server --config target/shots/ui.toml > target/shots/server.log 2>&1 &
echo $! > target/shots/server.pid
sleep 3
./target/debug/ferroacs-sim load --acs http://127.0.0.1:18080/cwmp --devices 400 --rate 200 --duration 4 >/dev/null 2>&1
./target/debug/ferroacs-sim load --acs http://127.0.0.1:18080/cwmp --devices 400 --rate 200 --duration 3 >/dev/null 2>&1
export FERROACS_URL=http://127.0.0.1:18080 FERROACS_USER=admin FERROACS_PASSWORD=admin-pass
export FERROACS_CREDENTIALS=target/shots/credentials.json
F=./target/debug/ferroacs
$F login >/dev/null
$F profile set-param 1 Device.WiFi.SSID.1.SSID "ferro-guest" >/dev/null
$F group create 1 "all devices" >/dev/null
printf 'FERROACS-SIM-FW:2.0.0\nfirmware bytes' > target/shots/fw.bin
$F file upload 1 target/shots/fw.bin --version 2.0.0 >/dev/null
cat > target/shots/job.json <<J
{"name":"Firmware 2.0.0","description":"","group_id":1,"kind":"software","class":null,"file_id":1,"params":{},"stop_rules":"a10/100","unconfirmed_timeout_secs":3600,"depends_on":null,"repeat_count":null,"repeat_interval_secs":null,"stages":[{"cap":{"kind":"percent","value":10},"soak_secs":600},{"cap":{"kind":"percent","value":100},"soak_secs":0}]}
J
$F job create 1 target/shots/job.json >/dev/null
$F job start 1 >/dev/null
./target/debug/ferroacs-sim load --acs http://127.0.0.1:18080/cwmp --devices 400 --rate 200 --duration 3 >/dev/null 2>&1
$F unit-type list | head -3
