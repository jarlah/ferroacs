# ferroacs-model

The protocol-agnostic heart of ferroacs: domain types and the pure provisioning decision
engine. It has no I/O and no async, and it compiles for wasm (the UI shares these types).

- `ids`: newtypes for every identifier and constrained value (`DeviceId`, `Oui`,
  `SerialNumber`, `ParameterKey`, `EndpointId`, …), all parsed at the boundary.
- `param`: `ParameterPath`/`ObjectPath`, parameter types and values, and the per-device
  `ParameterTree` (stored as one JSONB map, ADR-0003).
- `schema`: unit type parameter flags (R/RW/A/B/C/D/S) and constraints.
- `window`: service windows and the periodic-inform-interval calculation.
- `group`: group filters as a typed AST, evaluated in Rust and rendered to a SQL/JSON path
  predicate (ADR-0005).
- `job`: job kinds and statuses, stop rules, staged rollout, canary buckets, job selection and
  verification.
- `provision`: the two-phase engine. `plan_reads` decides what to read (nothing on the
  ParameterKey fast path); `decide` picks the actions.
- `device`, `syslog_expr`, `trigger`: the remaining domain types.

Where this crate deliberately differs from FreeACS, `design/PARITY.md` §16 records why.
Tests: `cargo test -p ferroacs-model` (unit and property tests).
