# ADR-0016: Version-keyed memo for configuration snapshots

Status: accepted

## Context
A unit type schema can hold thousands of parameter definitions (FreeACS fixtures: 3 457).
Re-reading and re-parsing it on every Inform (115/s sustained, 1 150/s burst) costs far more
than the device row itself. A compiled rule set has the same problem.

## Decision
Each node keeps an in-process memo of **immutable snapshots** keyed by
`(unit_type_id, unit_types.updated_at)` and `(profile_id, profiles.updated_at)`. The session
bundle query always returns the current `updated_at`. A miss (new or changed version) fetches
the snapshot and replaces the entry. Entries are never mutated, so:
- there is nothing to invalidate or distribute, and every request sees the version current in
  Postgres (the architecture rule against session caches is respected);
- the memo is bounded (LRU, 1 024 entries) and holds configuration only, never device or
  session state.
