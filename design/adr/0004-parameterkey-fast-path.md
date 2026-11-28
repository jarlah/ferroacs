# ADR-0004: Desired-config hash as ParameterKey

Status: accepted

## Decision
Desired config = profile params ⊕ rule output ⊕ device overrides (later wins).
Its canonical hash (SHA-256 of sorted `path=value` lines, first 16 hex chars, fits the
32-char ParameterKey limit) is sent as the CWMP `ParameterKey` in every SPV.

A periodic Inform whose `ParameterKey` equals the desired hash, with no job due, no pending
action, no always-read parameters and no PII change, is answered with InformResponse and an
empty response to the empty POST — **two round trips, no GPV**. Otherwise the session GPVs
exactly the parameters needed for the diff.

USP: the same hash is stored in `devices.config_hash` after a successful Set; there is no
on-device key, so the controller compares with the last-applied hash.

## Consequences
The old "GPV everything each session" disappears in steady state. Drift made on the CPE
(e.g. via its local GUI) is detected only when ParameterKey changes, a value change event
(`4 VALUE CHANGE`) arrives, or on the next forced verification (weekly `verify_interval`).
