# ADR-0011: Monitor module → health, metrics, nodes

Status: accepted

`/healthz` (process up), `/readyz` (DB reachable, migrations applied), Prometheus `/metrics`,
and a `nodes` table where each node upserts a heartbeat every 10 s (UI cluster page shows
nodes seen in the last minute).
