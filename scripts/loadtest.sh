#!/usr/bin/env bash
# Load test for design/PERFORMANCE.md. Run from the dev shell after a release build:
#   just loadtest            (defaults: 1M devices, 116/s sustained, 1160/s burst, 300 s)
# Server, PostgreSQL and the simulator share this machine, so the numbers are a lower bound.
set -euo pipefail
DEVICES=${1:-1000000}; RATE=${2:-116}; BURST=${3:-1160}; DURATION=${4:-300}
STEADY_DEVICES=${STEADY_DEVICES:-100000}
OUT=${OUT:-target/loadtest}; mkdir -p "$OUT"
DB=ferroacs_load
ACS=http://127.0.0.1:18080/cwmp
SIM=./target/release/ferroacs-sim

# REUSE_DB=1 keeps an already seeded database (skips the ~20 min seeding step).
if [ "${REUSE_DB:-0}" != 1 ]; then
  psql -U postgres -d postgres -qc "DROP DATABASE IF EXISTS $DB WITH (FORCE)"
  createdb -U postgres -O ferroacs $DB
fi

RUST_LOG=warn ./target/release/ferroacs-server --config scripts/loadtest.toml > "$OUT/server.log" 2>&1 &
SERVER=$!
trap 'kill $SERVER $SAMPLER 2>/dev/null || true' EXIT
SAMPLER=
for _ in $(seq 1 60); do curl -fs http://127.0.0.1:18080/readyz >/dev/null && break; sleep 1; done

if [ "${REUSE_DB:-0}" != 1 ]; then
echo "== bootstrap template device, clone to $DEVICES devices"
$SIM load --acs $ACS --devices 1 --rate 1 --duration 1 > /dev/null
T0=$(date +%s)
psql -U postgres -d $DB -q <<SQL
DO \$\$
DECLARE
  t devices;
  batch CONSTANT bigint := 100000;
  lo bigint := 1;
BEGIN
  SELECT * INTO t FROM devices LIMIT 1;
  WHILE lo < $DEVICES LOOP
    INSERT INTO devices
    SELECT (jsonb_populate_record(NULL::devices, to_jsonb(t) || jsonb_build_object(
        'device_id', '00D09E-SimGW-' || s,
        'serial', s,
        'last_inform_at', now() - (random() * interval '24 hours'),
        'next_inform_due', now() + (random() * interval '24 hours')))).*
    FROM (SELECT format('SIM%s', lpad(g::text, 10, '0')) AS s
          FROM generate_series(lo, least(lo + batch - 1, $DEVICES - 1)) g) x;
    lo := lo + batch;
    COMMIT;
  END LOOP;
END \$\$;
VACUUM ANALYZE devices;
SQL
echo "seeded in $(( $(date +%s) - T0 )) s; $(psql -U postgres -d $DB -tAc 'select count(*) from devices') devices"
fi

# CPU (% of one core) and RSS sampler: server process and all postgres backends, every 2 s.
python3 - "$SERVER" > "$OUT/samples.csv" <<'PY' &
import os, sys, time
pid = int(sys.argv[1]); hz = os.sysconf("SC_CLK_TCK")
def ticks(p):
    try:
        f = open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()
        return int(f[11]) + int(f[12])
    except OSError:
        return 0
# Postgres = the postmaster of $PGDATA and its children (process names differ between builds,
# e.g. ".postgres-wrapped" under Nix, so match by parentage, not by name).
postmaster = open(os.path.join(os.environ["PGDATA"], "postmaster.pid")).readline().strip()
def ppid(p):
    try:
        return open(f"/proc/{p}/stat").read().rsplit(")", 1)[1].split()[1]
    except OSError:  # process exited between listdir and open
        return ""
def pg():
    return [postmaster] + [p for p in os.listdir("/proc") if p.isdigit() and ppid(p) == postmaster]
def rss(p):
    try:
        for l in open(f"/proc/{p}/status"):
            if l.startswith("VmRSS"): return int(l.split()[1]) // 1024
    except OSError:
        pass
    return 0
print("t,server_cpu,postgres_cpu,server_rss_mb", flush=True)
prev = (time.time(), ticks(pid), sum(ticks(p) for p in pg()))
while True:
    time.sleep(2)
    now = (time.time(), ticks(pid), sum(ticks(p) for p in pg()))
    dt = now[0] - prev[0]
    print(f"{now[0]:.0f},{100*(now[1]-prev[1])/hz/dt:.0f},{100*max(0,now[2]-prev[2])/hz/dt:.0f},{rss(pid)}", flush=True)
    prev = now
PY
SAMPLER=$!

mark() { echo "$(date +%s),$1" >> "$OUT/marks.csv"; }
: > "$OUT/marks.csv"

echo "== A: $RATE/s for ${DURATION}s across all $DEVICES devices (first contact after reboot: worst case)"
mark A-start
$SIM load --acs $ACS --devices "$DEVICES" --rate "$RATE" --duration "$DURATION" > "$OUT/a-first-contact.json"
mark A-end

echo "== B: $STEADY_DEVICES devices warmed, then $RATE/s for ${DURATION}s, then $BURST/s for 120s"
mark B-start
$SIM load --acs $ACS --devices "$STEADY_DEVICES" --first-serial 0 --warmup \
  --rate "$RATE" --duration "$DURATION" --burst-rate "$BURST" --burst-duration 120 > "$OUT/b-steady-burst.json"
mark B-end

echo "== C: ceiling probe, 20000 warmed devices offered 5000/s for 60s"
mark C-start
$SIM load --acs $ACS --devices 20000 --first-serial 200000 --warmup --rate 5000 --duration 60 \
  --max-in-flight 4000 > "$OUT/c-ceiling.json"
mark C-end

curl -fs http://127.0.0.1:18080/metrics > "$OUT/metrics.txt" || true
psql -U postgres -d $DB -tAc "select pg_size_pretty(pg_database_size('$DB'))" > "$OUT/db-size.txt"
psql -U postgres -d $DB -tAc "select pg_size_pretty(sum(pg_total_relation_size(c.oid))) from pg_inherits i join pg_class c on c.oid = i.inhrelid where i.inhparent = 'devices'::regclass" > "$OUT/devices-size.txt"
echo "done: results in $OUT/"
