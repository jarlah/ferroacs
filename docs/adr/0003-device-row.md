# ADR-0003: One row per device

Status: accepted

## Decision
`devices` holds the complete current state of a device in one row:
- `params JSONB`: flat map `path → {"v": value, "t": type, "w": writable}` (serialisation of
  `ParameterTree`).
- `overrides JSONB`: unit-level desired values (`path → value`).
- Hot indexed columns: `device_id` (PK, text), `protocol`, `unit_type_id`, `profile_id`,
  `serial`, `software_version`, `last_inform_at`, `next_inform_due`, `ip`,
  `connection_request_url`, `periodic_interval`, plus typed former "system parameters"
  (`provisioning_mode`, `pending_action`, `comment`, `inspection_message`, …).
- `PARTITION BY HASH (device_id)` with 16 partitions (configurable at install time).
- GIN `jsonb_path_ops` index on `params` for group filters (ADR-0005).

## Consequences
Loading a device is one indexed row read. Updates rewrite the row (TOAST for large trees);
the fast path (ADR-0004) only updates hot columns, which keeps write amplification low.
