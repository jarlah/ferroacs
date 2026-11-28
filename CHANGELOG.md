# Changelog

All notable changes to **ferroacs** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0-beta.1] - 2026-11-28

### Added
- **server:** Native TLS/mTLS on the main listener and insecure-transport warnings ([`0519fe0`](https://github.com/jarlah/ferroacs/commit/0519fe0a1a56fc9d6da26fb7cc12ff0c805c598e))
- **release:** Add release script, git-cliff config, and changelog extraction ([`a73c6fd`](https://github.com/jarlah/ferroacs/commit/a73c6fd041ffe3fea93840fda3f5b68afeb4e309))
- Create CNAME ([`33a4b29`](https://github.com/jarlah/ferroacs/commit/33a4b29118b02de079efb3c095d48d219c0048c1))
- Add maintainer attribution to README and landing page footer ([`8139df3`](https://github.com/jarlah/ferroacs/commit/8139df3e48c64963934df501987f245b1e09d7ed))
- Create static.yml ([`92966fb`](https://github.com/jarlah/ferroacs/commit/92966fbec9f5bddc195c135db2bd83bbde9027d0))
- Add acknowledgments and attribution section to README ([`8c079d4`](https://github.com/jarlah/ferroacs/commit/8c079d4c95c0642486a8608d5d29bc100cbc2eb5))
- Add full TR-069 & TR-369 command support, CWMP upload sink, and USP SessionContext ([`bccb34d`](https://github.com/jarlah/ferroacs/commit/bccb34d434e0a9708ca393a21b02bd648d5cf282))
- Complete remaining PARITY.md items, MQTT over TLS, and interop coverage ([`44f5182`](https://github.com/jarlah/ferroacs/commit/44f5182b16b22e38a86953620249f12659a4fd95))
- Prometheus /metrics, count snapshots, retention for TSL-less installs ([`8b0d953`](https://github.com/jarlah/ferroacs/commit/8b0d9531c3dcb6df56525ca9288dfdfa4123309b))
- Docker compose stack and `just run` for local development ([`c828ca9`](https://github.com/jarlah/ferroacs/commit/c828ca99e3c650e9ac8f241c404e5d68b23f6125))
- **ui:** Leptos UI with design system, all parity pages, responsive layouts; checked-in screenshots ([`426a677`](https://github.com/jarlah/ferroacs/commit/426a67745d83df35e1603a0f47f5cc4cf81c6f0f))
- **ui:** Leptos SSR + hydration skeleton served by ferroacs-server; wasm-bindgen-cli in flake ([`9251721`](https://github.com/jarlah/ferroacs/commit/92517213a94f051ccc0c5d1c94d7185eb081c563))
- **cli:** Ferroacs CLI over the REST API (replaces FreeACS shell), e2e test ([`80fd14e`](https://github.com/jarlah/ferroacs/commit/80fd14e1788be4cbe70e3032307a24361cfab168))
- **api:** /api/v1 REST API with users, roles, scoped permissions, tokens, UI login/logout ([`8afcac6`](https://github.com/jarlah/ferroacs/commit/8afcac608027f110e4dcb4cbce5afa8ae8b5edec))
- **usp:** Sim agent, WS + MQTT e2e; fix firmware verification race (SD-30); progress notes ([`0083ad6`](https://github.com/jarlah/ferroacs/commit/0083ad6389c3e3e65aacb0c43e261cf00bc756e0))
- **usp:** Controller rounds over WebSocket and MQTT MTPs, subscriptions, outbox, stale-object pruning ([`4fa1b17`](https://github.com/jarlah/ferroacs/commit/4fa1b17100276b0d73c826ea21c384b1cb325336))
- **usp:** Vendored USP 1.5 protos + generated prost code, record layer, msg views, typestate round, MTP trait ([`9cbd10d`](https://github.com/jarlah/ferroacs/commit/9cbd10d9d107e1a81fe8d9a0649ff47ea68e4442))
- **syslog:** UDP receiver, events/store policies, spool, triggers with typed actions, heartbeats ([`6513e8e`](https://github.com/jarlah/ferroacs/commit/6513e8ed4969d0e4495aeffffde6ce8336a3c6a4))
- **rules:** Typed total provisioning DSL, compiled per profile, e2e via rules ([`698bfe0`](https://github.com/jarlah/ferroacs/commit/698bfe08d3fb9d96222a9f00369109a62f53850b))
- **cr:** HTTP/digest + TR-111 UDP connection requests, STUN server, KICK jobs, e2e ([`bf34639`](https://github.com/jarlah/ferroacs/commit/bf34639a043577d7807c5036d5ed030580ace568))
- **jobs:** Scheduler (stages, stop rules, timeouts), job/file storage, file serving, jobs e2e ([`a3a795c`](https://github.com/jarlah/ferroacs/commit/a3a795c1338f6819e3236625784e87c8fcf83191))
- **sim,server:** TR-069 CPE simulator, load generator, CWMP end-to-end tests ([`607fc19`](https://github.com/jarlah/ferroacs/commit/607fc19d5d60a98b29c37a2d1bc4ebcb16330707))
- **server:** CWMP endpoint, provisioning glue, digest auth; ADR-0017 locking rules ([`545f147`](https://github.com/jarlah/ferroacs/commit/545f1475fb6aa86c78ad075a44b7273dddcf8087))
- **storage:** Schema with hypertables/caggs, devices, profiles, unit types, groups, sessions ([`f68127c`](https://github.com/jarlah/ferroacs/commit/f68127cb0263934a245179305ae786d3b7f7c959))
- **cwmp:** Namespace-aware SOAP codec, typestate session, golden + property tests ([`3d831ec`](https://github.com/jarlah/ferroacs/commit/3d831ec2692693477d2aff1beaf5c39f7a02e077))
- **model:** Groups, jobs, stop rules, syslog expressions, desired config and provisioning engine ([`30e392a`](https://github.com/jarlah/ferroacs/commit/30e392a5dd02e177e839968e4b07ded1dcac4b6f))


### Changed
- **release:** Mark pre-release tags as GitHub pre-releases and keep Docker latest stable ([`4d42a98`](https://github.com/jarlah/ferroacs/commit/4d42a98b444c5eaaf708a878eb61fac0dbebc5e1))
- Remove static ([`f00dba2`](https://github.com/jarlah/ferroacs/commit/f00dba2137d0971cd9554ff42124d243950a72c8))
- Reuse Leptos UI lightning-bolt logo and favicon on landing page ([`37bd787`](https://github.com/jarlah/ferroacs/commit/37bd7877b8b0a3e204ae922848de903560ae647f))
- Prepare repo for public release: design/ docs, community files, CI/Release, and docs/ landing site ([`7fdb57b`](https://github.com/jarlah/ferroacs/commit/7fdb57b17af895c816a535228c27e57725fb6f58))
- Kick after queuing the reboot (it runs in the next session) ([`b1cf7f9`](https://github.com/jarlah/ferroacs/commit/b1cf7f9991bb62c52185b00dd6c6fa0c6b965a9d))
- **usp:** Golden tests against protoc-encoded TR-369 fixtures; fix three decoding bugs ([`02b699a`](https://github.com/jarlah/ferroacs/commit/02b699a9b1e15221fa639bce9a9259b2bdc91dc9))
- Cargo-deny config; just check passes end to end ([`20fe78f`](https://github.com/jarlah/ferroacs/commit/20fe78faa70f3ef2220e1e43630beefae98a7b97))
- Shared data types in ferroacs-model::api and one Principal for API and UI permissions ([`040565c`](https://github.com/jarlah/ferroacs/commit/040565ca401b0a44fd1d648f5e4e7b7c7b21f202))
- **usp:** Clippy fixes ([`15899e8`](https://github.com/jarlah/ferroacs/commit/15899e884b268548c15470c06e28d5cbc939b32b))
- Workspace skeleton, parity inventory, ADRs, model ids/params/windows ([`5379c50`](https://github.com/jarlah/ferroacs/commit/5379c5071c11d4d9d55cf90ec32efe6a11385440))


### Fixed
- **docker:** Drop unsupported --lib flag from cargo chef cook ([`40a6f09`](https://github.com/jarlah/ferroacs/commit/40a6f09f6feb90db06f14861d4053451bc675a1f))
- **ci:** Unload mosquitto AppArmor profile and wait for broker readiness in USP tests ([`a2bbf56`](https://github.com/jarlah/ferroacs/commit/a2bbf56b5ee1f71a6222fe8788fd81440999591f))
- Fix CI disk exhaustion: consolidate e2e tests and tune CI workflow ([`05e5de7`](https://github.com/jarlah/ferroacs/commit/05e5de74f2af5f87923fef10ec9a35dcfca24588))
- **usp:** Read SoftwareVersion live on Connect/Boot!; add obuspa firmware download interop ([`d260209`](https://github.com/jarlah/ferroacs/commit/d260209c76c5a9eff5c255cd2787c8b1adfd35db))
- Merge values accepted by SPV / USP Set into the stored tree; interop suite builds ([`047aea8`](https://github.com/jarlah/ferroacs/commit/047aea8d3b2e6f8bf14831a72a27b7cdfa5c7700))


### Performance
- **docker:** Cache dependencies with cargo-chef and use prebuilt wasm-bindgen-cli ([`c434acf`](https://github.com/jarlah/ferroacs/commit/c434acf5c03b6474922cc63e63121ca4e3535f93))
- Fix session-table hot path (3x less DB CPU); UI editors, titles, sidebar fix; parity walk ([`a5abaa0`](https://github.com/jarlah/ferroacs/commit/a5abaa0c4b719a902a64ef8da3b87c4c5a75f919))


### Documentation
- **changelog:** Leave Unreleased empty so the release script generates notes from git ([`1bd75a9`](https://github.com/jarlah/ferroacs/commit/1bd75a95c8f9cf8246cfda938c519ed26a351e2e))
- Docs ([`dbb12c8`](https://github.com/jarlah/ferroacs/commit/dbb12c8858ccc8b275f40673bde06b0e30d003e3))
- Interop suite passes against SimulaTR69 and OB-USP-Agent ([`9218ff1`](https://github.com/jarlah/ferroacs/commit/9218ff1a9b80babde6125282fc271991e73abb74))
- PERFORMANCE.md with load test results before and after the session-table fix ([`b21992a`](https://github.com/jarlah/ferroacs/commit/b21992aaf52bffb1c5cbb2e700e6a06d4e702110))
- Progress after UI milestone ([`9437317`](https://github.com/jarlah/ferroacs/commit/9437317efc035cb576071b942a3762f4212f6a4e))
- README for the workspace and every crate ([`ad37ed6`](https://github.com/jarlah/ferroacs/commit/ad37ed695f82af057388faec8d66ed1388a9286f))
- Record private remote ([`1ff162a`](https://github.com/jarlah/ferroacs/commit/1ff162afe7f28aa0830b7a5c08ca9b574790c976))
- ADR-0015 third-party interop clients (obuspa, SimulaTR69) ([`5a25a79`](https://github.com/jarlah/ferroacs/commit/5a25a79dfa0bdccc33c4339b07c0cb2d23611171))

[Unreleased]: https://github.com/jarlah/ferroacs/compare/v0.1.0-beta.1...HEAD
[0.1.0-beta.1]: https://github.com/jarlah/ferroacs/releases/tag/v0.1.0-beta.1
