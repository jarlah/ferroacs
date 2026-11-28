# ferroacs-cwmp

The TR-069 (CWMP) adapter.

- `xml`: a bounded, namespace-aware element tree on quick-xml. It never expands custom
  entities (no XXE), and it detects the CWMP version from the namespace URI whatever prefix the
  CPE uses.
- `message`: a symmetric codec for every message in both directions (CPE ↔ ACS), so the
  simulator reuses it. Entries that can't be parsed are dropped with a warning rather than
  failing the whole message.
- `session`: a typestate session. You can't send an RPC before the Inform has been
  acknowledged: `Session<CpeTurn, _>` has no `send`, and a `compile_fail` doctest proves it.
  Between HTTP requests the session is stored as serde data and lifted again on any node.

Tests: golden files in `tests/golden/` (envelopes harvested from FreeACS and tr069tc, plus
edge cases), and property tests. Regenerate snapshots with `UPDATE_GOLDEN=1` only after
reviewing them against the spec.
