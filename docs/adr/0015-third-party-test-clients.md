# ADR-0015: Independent client implementations for interop tests

Status: accepted

## Context
`ferroacs-sim` reuses ferroacs' own codecs, so a misreading of the spec would be shared by
both sides and the tests would still pass. We need clients written by someone else.
Research (2026-11):

| Protocol | Candidate | Status | Licence | Use |
|----------|-----------|--------|---------|-----|
| USP | **OB-USP-Agent (obuspa)**, github.com/BroadbandForum/obuspa | Official BBF reference agent. The TP-469 agent test plan was validated against it. Supports MQTT, WebSocket, STOMP and UDS MTPs. Active (pushed 2026-07) | BSD-3-Clause | Interop suite: a real agent against the ferroacs controller over MQTT (mosquitto) and WebSocket |
| USP | (controller side) | BBF publishes no reference controller; TP-469 tests agents only | — | n/a |
| TR-069 | (official) | BBF has no reference CPE or ACS test client | — | n/a |
| TR-069 | **SimulaTR69**, github.com/localhots/SimulaTR69 | Go CPE simulator, TR-098 + TR-181, connection requests. Active (2025-11) | MIT | Interop suite: independent CWMP client |
| TR-069 | genieacs-sim | Node.js, replays device dumps. Stale since 2022 | MIT | Not used |
| TR-069 | icwmp (prpl/iopsys), easycwmp | Real CPE daemons, tied to OpenWrt ubus/uci | BSD-3 / GPL-2 | Not used (needs an OpenWrt VM) |
| TR-069 | FreeACS tr069tc | Java; sends non-compliant messages (e.g. `HoldRequests` from the CPE) | MIT | Fixtures only |

## Decision
- **Load tests and e2e suites** use `ferroacs-sim`: it is the only option that is deterministic,
  scales to millions of simulated devices from one process, and covers CWMP plus both USP MTPs.
- **Interop suite** (`just interop`, part of CI but not of `just check` because it builds C/Go
  from source): obuspa and SimulaTR69 are packaged in `flake.nix` (`packages.obuspa`,
  `packages.simulatr69`, pinned revisions) and run against a real ferroacs server. This catches
  bugs that are symmetric in ferroacs' own codec.
- Golden files in `ferroacs-cwmp`/`ferroacs-usp` are reviewed against the spec text, not just
  regenerated.
