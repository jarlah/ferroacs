# ADR-0002: TimescaleDB Community (TSL) as a runtime dependency

Status: accepted

## Context
History, syslog, events and reports need retention policies and continuous aggregates.
Those features are in TimescaleDB *Community Edition*, licensed under the Timescale License
(TSL). nixpkgs marks the `timescaledb` package as unfree.

## Decision
- ferroacs itself is dual licensed **MIT OR Apache-2.0**. It does not vendor, link or
  redistribute TimescaleDB; it talks to it over the Postgres wire protocol.
- TimescaleDB Community is a runtime dependency, free to self-host (the TSL only restricts
  offering TimescaleDB itself as a DBaaS).
- `flake.nix` allows **exactly** that one unfree package with `allowUnfreePredicate`.

## Consequences
Operators who cannot accept the TSL can run the Apache-2.0 edition: migrations guard
TSL-only calls (`add_retention_policy`, continuous aggregates) so the schema still installs;
retention is then performed by ferroacs' retention worker (plain `DELETE`) and reports read
the raw hypertables.
