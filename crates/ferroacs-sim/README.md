# ferroacs-sim

A device simulator for end-to-end and load tests.

- `cwmp`: a TR-069 CPE with a TR-181 data model. It executes ACS RPCs and emulates their
  effects in later sessions: `M Reboot`, `0 BOOTSTRAP`, TransferComplete, firmware version
  change. It authenticates with digest.
- `cr`: the CPE side of connection requests. An HTTP listener issues its own digest challenge,
  a UDP listener verifies TR-111 Annex G signatures, and a STUN client creates the binding.
- `usp`: a USP agent over WebSocket or MQTT. It handles Get, GetSupportedDM, Set, Add and
  Operate (Reboot, FactoryReset, FirmwareImage Download), and sends notifications only for
  subscribed events.
- `load`: a load generator with compact per-device state (a million devices fit in memory). It
  reports throughput and p50/p99 latency.

```bash
ferroacs-sim session --acs http://127.0.0.1:8080/cwmp
ferroacs-sim load --devices 1000000 --rate 116 --duration 300
```

This simulator shares ferroacs's codecs, so it cannot catch a spec misreading that both sides
share. The interop suite therefore uses independent clients: BBF's reference USP agent
(obuspa) and SimulaTR69 (ADR-0015).
