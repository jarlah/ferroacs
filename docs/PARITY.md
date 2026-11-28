# ferroacs ↔ FreeACS parity inventory

This file is the **definition of done**. Every user-visible feature of the old FreeACS
(`~/projects/freeacs/freeacs`, Java, archived) is listed with its ferroacs equivalent, the
USP (TR-369) equivalent where one applies, or a justified *dropped*.

Status legend: ✅ implemented + tested · 🟡 partial · ⬜ not started · ❌ dropped (reason given)

Test column names the test(s) that cover the row (crate::module or `e2e/<file>`).

---

## 1. Provisioning flows (CWMP server, `tr069/`)

| ID | Old feature | ferroacs equivalent | USP equivalent | Status | Tests |
|----|-------------|--------------------|----------------|--------|-------|
| P-01 | Inform → InformResponse; unit id `OUI-ProductClass-Serial` / `OUI-Serial`, URL-decoded | `ferroacs-cwmp` codec + `DeviceId::from_cwmp_identity`; one-row device upsert | Boot!/Periodic `Notify` event → `NotifyResp`; `DeviceId` from USP endpoint id (`os::OUI-Serial`) | ⬜ | |
| P-02 | TransferComplete / AutonomousTransferComplete acknowledged | Typestate `Session<AwaitingCpeRequest>` accepts both, acks, records result on the device's current job | `OperationComplete` / `TransferComplete!` notify | ⬜ | |
| P-03 | GetRPCMethods from CPE answered | Answered with the ACS RPC list | n/a (USP `GetSupportedProtocol`) | ⬜ | |
| P-04 | Empty POST handling: Empty if no Inform, or after two Empties | Typestate: Empty before Inform is unrepresentable (session row missing → 401-style empty reply); termination after decision | n/a | ⬜ | |
| P-05 | Unknown unit type → Empty | Unknown device in non-discovery mode → session ends after InformResponse, device recorded as `unknown` in event log | Agent not in DB → Notify ack only | ⬜ | |
| P-06 | `Discover=1` system param → GPN discovery | `devices.discover_requested` column; next session runs GPN→GPV and stores the full tree | `GetSupportedDM` + `Get Device.` | ⬜ | |
| P-07 | Discovery mode: auto-create unit type (ProductClass[+HW version]), default profile, unit | `[discovery] enabled`, `append_hw_version`, `blocklist` config; creates unit type + `default` profile + device | Same, keyed by USP agent's ProductClass | ⬜ | |
| P-08 | Write system params each session (LastConnectTms, FirstConnectTms, PublicIPAddress, SoftwareVersion, SerialNumber, UDPConnectionRequestAddress) | Typed hot columns: `first_seen_at`, `last_inform_at`, `ip`, `software_version`, `serial`, `udp_connection_request_address`, `connection_request_url` | Same columns, filled from Boot! / `Device.DeviceInfo.*` | ⬜ | |
| P-09 | GPV of all unit-type params each session | **Replaced** by desired-config hash = ParameterKey fast path (ADR-0004): GPV only when hash differs, job pending, or always-read params exist | `Get` only when needed | ⬜ | |
| P-10 | No PeriodicInformInterval → Empty with error | Device without PII path in tree: logged as provisioning error, still provisioned (PII set by SPV) | `Device.LocalAgent.PeriodicNotifInterval` | ⬜ | |
| P-11 | READALL mode: store everything to session storage | `ProvisioningMode::ReadAll` → full GPV of `<root>.`, stored to `devices.params`, no writes | `Get Device.` | ⬜ | |
| P-12 | REGULAR mode diff rules (RW: ACS wins; R: CPE wins; DB null + CPE value → store; C not re-sent on matching ParameterKey; ExtraCPEParam ignored) | `ferroacs_model::provision::diff` (pure fn, proptested) | Same diff, sent as `Set` | ⬜ | |
| P-13 | Reset=1 → FactoryReset; Restart=1 → Reboot (disruptive window) | `devices.pending_action` enum column (`FactoryReset` / `Reboot`), cleared on completion | `Operate Device.FactoryReset()` / `Device.Reboot()` | ⬜ | |
| P-14 | Pending software download (DesiredSoftwareVersion differs, under concurrent limit) → Download | Profile/unit `desired_firmware` (file ref) + concurrent download limiter (Postgres counter with lease) | `Operate Device.DeviceInfo.FirmwareImage.{i}.Download()` (ADR-0007) | ⬜ | |
| P-15 | Pending TR069 script (vendor config) download | `desired_config_file` → Download FileType `3 Vendor Configuration File` | `Operate …VendorConfigFile` n/a → USP `Download()` on `Device.DeviceInfo.VendorConfigFile.{i}.Restore()` | ⬜ | |
| P-16 | PII always set via SPV when it changes; stored as PeriodicInterval | `devices.periodic_interval` + computed PII each session | `Set Device.LocalAgent.PeriodicNotifInterval` | ⬜ | |
| P-17 | ParameterKey quirk: CONFIG unit job COMPLETED_OK immediately after SPV | Quirk `parameterkey` per unit type/version | n/a | ⬜ | |
| P-18 | CPE auth: none / basic / digest; per-unit secret; ACS-wide default | `[cwmp] auth = none|basic|digest`; per-device `cpe_secret` (argon2 hashed for basic, stored HA1 for digest) | USP: TLS client certs / MQTT broker auth (documented) | ⬜ | |
| P-19 | Files served to CPE (FileController), optional file auth | `GET /files/{unit_type}/{name}` with optional same auth as CWMP | Same URL in `Download()` | ⬜ | |
| P-20 | Quirks: parameterkey, termination, prettyprint, xmlcharfilter, ignorevendorconfigfile, nextlevel0ingpn, unitdiscovery | Typed `Quirk` enum on unit type (+ per software-version override). prettyprint dropped (logs are structured); xmlcharfilter kept as a streaming filter | n/a | ⬜ | |
| P-21 | Conversation log / debug per unit (`Debug` system param) | `devices.debug_until` → raw envelopes stored in `session_log` hypertable | Same for USP records | ⬜ | |
| P-22 | Inspection message (IM.Message) | `devices.inspection_message` shown in UI | Same | ⬜ | |
| P-23 | Provisioning modes REGULAR / READALL | `ProvisioningMode` enum column | Same | ⬜ | |
| P-24 | Unit `Comment` system param | `devices.comment` column | Same | ⬜ | |
| P-25 | Session params (`setsessionparam`, `unit_param_session`) | Dropped as a table; READALL result goes to `devices.params` and is visible in UI | | ❌ Session-storage table existed only to stage READALL; one-row device makes it redundant | |
| P-26 | Staging.* system params (Owera staging provider) | | | ❌ Owera-specific distributor/staging workflow, no public spec, no users in the open-source version | |

## 2. Service window & periodic inform (`ServiceWindow`, `PIIDecision`)

| ID | Old feature | ferroacs equivalent | USP | Status | Tests |
|----|-------------|--------------------|-----|--------|-------|
| W-01 | TimeWindow syntax `mo-we:0800-1200` (multiple, comma-separated) | `ferroacs_model::window::TimeWindow` parser (proptest roundtrip) | Same | ⬜ | |
| W-02 | ServiceWindow.{Enable,Regular,Disruptive,Frequency,Spread} | Typed `ServiceWindowPolicy` on profile with unit override | Same | ⬜ | |
| W-03 | Frequency/week default = weekly/daily length; interval = windowLength/frequency; spread ±Spread% (default 20) | `window::next_interval` | Same | ⬜ | |
| W-04 | Interval fitted into next window slice(s) | `window::fit_into_window` | Same | ⬜ | |
| W-05 | MINIMUM_PII = 31s | `MIN_PERIODIC_INTERVAL` const | Same | ⬜ | |
| W-06 | Window disabled → PII = week/Frequency, default Frequency 7 | `ServiceWindowPolicy::Disabled` | Same | ⬜ | |
| W-07 | PIIDecision (job in progress/OK → 31s; earliest job nextPII capped by disruptive; else regular) | `provision::decide_pii` | Same | ⬜ | |
| W-08 | Disruptive actions only inside disruptive window | `ActionClass::{Regular,Disruptive}` checked by decision engine | Same | ⬜ | |
| W-09 | Outside window → SPV of PII only | Decision `Outcome::Defer{pii}` | Same | ⬜ | |

## 3. Domain objects

| ID | Old feature | ferroacs equivalent | Status | Tests |
|----|-------------|--------------------|--------|-------|
| D-01 | Unit types (name, vendor, description, protocol) | `unit_types` table; `UnitTypeName` newtype | ⬜ | |
| D-02 | Unit type parameters with flags R/RW/X/C/A/B/S/D, invalid combos rejected | `ParamFlags` bitset with `TryFrom<&str>` rejecting invalid combos; X namespace dropped (system params are typed columns) | ⬜ | |
| D-03 | Unit type parameter values: enum list or regexp | `ParamConstraint::{Enum, Regex}` validated on every write | ⬜ | |
| D-04 | `generate` / `generateenum` / `validateflags` | CLI `ferroacs param generate --from-device`, `enum generate`, `flags validate` | ⬜ | |
| D-05 | Profiles (per unit type) with params | `profiles` table, `params` JSONB | ⬜ | |
| D-06 | Units with unit-level params | `devices` one row; `overrides` JSONB | ⬜ | |
| D-07 | Unit move between profiles | `PATCH /api/v1/devices/{id}` profile; `moveunit` CLI | ⬜ | |
| D-08 | Groups: parent chain, profile from top parent, params with operator `= != < <= > >=` and TEXT/NUMBER, ANDed with ancestors | `GroupFilter` typed AST → jsonpath (ADR-0005) | ⬜ | |
| D-09 | Group TEXT match: case-insensitive, `_`/`%` wildcards for =/!=; null semantics | jsonpath `like_regex … flag "i"`; null semantics via `!exists` | ⬜ | |
| D-10 | Group count, list units in group | `GET /groups/{id}/devices`, count query | ⬜ | |
| D-11 | Group time_param / time_rolling_rule (rolling groups) | | ❌ Undocumented, unused in web UI; equivalent achieved with `last_inform_at` filter field (`LastInform < now-7d`) | |
| D-12 | Unit search by params (search page, `listunits` with filters) | `/api/v1/devices?filter=` using same GroupFilter AST; hot columns indexed | ⬜ | |
| D-13 | Unittype export/import (`unittypeexport/import`) | `ferroacs unit-type export/import` JSON | ⬜ | |
| D-14 | Unittype complete delete (cascade) | `DELETE /unit-types/{id}?cascade=true` with confirmation | ⬜ | |
| D-15 | `systemparameterscleanup`, `delallparams` | Not needed for system params (typed columns); `delallparams` = `DELETE /devices/{id}/overrides` | 🟡 | |
| D-16 | `listfailedunits` / `delfailedunits` (unit job failures) | `GET /jobs/{id}/devices?status=failed`, `DELETE` to retry | ⬜ | |

## 4. Jobs (`base/JobLogic`, `core/task/JobRuleEnforcer`)

| ID | Old feature | ferroacs equivalent | USP | Status | Tests |
|----|-------------|--------------------|-----|--------|-------|
| J-01 | Job types CONFIG, KICK, RESET, RESTART, SOFTWARE, TR069_SCRIPT | `JobKind` enum (exhaustive) | CONFIG→Set, RESET→FactoryReset(), RESTART→Reboot(), SOFTWARE→FirmwareImage Download(), TR069_SCRIPT→config file Download | ⬜ | |
| J-02 | Job types SHELL, TELNET | | | ❌ Scripting dropped (ADR-0006); TELNET was Owera CLI-scraping | |
| J-03 | Flags TYPE|DISRUPTIVE / TYPE|REGULAR → window | `JobKind` carries `ActionClass` (default per kind, overridable) | | ⬜ | |
| J-04 | Job status READY/STARTED/PAUSED/COMPLETED | `JobStatus` enum + typed transitions (`Job<Ready>::start`) | | ⬜ | |
| J-05 | Unit-job status STARTED/COMPLETED_OK/CONFIRMED_FAILED/UNCONFIRMED_FAILED/STOPPED | `DeviceJobStatus` enum in `job_devices` table | | ⬜ | |
| J-06 | Job targets group, has file, params (CONFIG), unconfirmed_timeout, stop_rules, dependency, repeat_count/interval | `jobs` table columns | | ⬜ | |
| J-07 | Job selection order (STARTED, group match, dependency, history, download limit, run time/window) and priority | `jobs::select::pick_job` pure fn | | ⬜ | |
| J-08 | Verification on next session (CONFIG: ParameterKey; SOFTWARE: version; SCRIPT: CommandKey; others: OK on return; job stopped → STOPPED) | `jobs::verify` | USP: OperationComplete + version on Boot! | ⬜ | |
| J-09 | Stop rules `a/c/u N[/M]`, `nN`, `tN` with constraints | `StopRule` parser + `JobRuleEnforcer` worker | | ⬜ | |
| J-10 | Unconfirmed timeout → UNCONFIRMED_FAILED | Worker sweep with SKIP LOCKED lease | | ⬜ | |
| J-11 | Staged rollout via `nN` | Kept, plus stage caps (percent/count) + soak time + deterministic canary `hash(device_id, job_id)` (ADR-0008) | | ⬜ | |
| J-12 | Job chains (dependency) & `Job.Disruptive` chain | `depends_on` + chain-disruptive flag | | ⬜ | |
| J-13 | Repeatable jobs at fixed real-time intervals, skip outside window | `repeat: {count, interval}`; `calculate_next_repeat` | | ⬜ | |
| J-14 | KICK jobs: connection request to all units in group | Kick job enqueues connection requests in `cr_queue` (SKIP LOCKED) rate limited | USP: Kick = request agent to send Notify (`Set` trigger / new MTP message wakes agent) | ⬜ | |
| J-15 | Job CLI/web: start, stop/pause, finish, refresh, status, listdetails, params, files | API + CLI + UI | | ⬜ | |
| J-16 | Unit job history (`Job.History`) | `job_devices` rows (one per device×job×run) | | ⬜ | |
| J-17 | Concurrent download limit (default from config) | `[provisioning] concurrent_download_limit` via `download_slots` lease rows | | ⬜ | |
| J-18 | DeleteOldJobs task | Retention worker | | ⬜ | |

## 5. Connection requests, STUN, TR-111 (`stun/`)

| ID | Old feature | ferroacs equivalent | USP | Status | Tests |
|----|-------------|--------------------|-----|--------|-------|
| C-01 | HTTP connection request GET with digest/basic auth, 200/204 OK | `ConnectionRequester::http` (reqwest-free hyper client, digest) | n/a — USP agents are reached directly over the MTP | ⬜ | |
| C-02 | TR-111 UDP connection request (HMAC-SHA1 signed ts,id,un,cn,sig) | `cr::udp` | n/a | ⬜ | |
| C-03 | Port-forward fallback: replace host with PublicIPAddress; build from PublicProtocol/IP/Port | Fallback chain in `cr::plan` | n/a | ⬜ | |
| C-04 | Password falls back to username | Same | n/a | ⬜ | |
| C-05 | STUN server RFC 3489 with TR-111 attributes (ConnectionRequestBinding, BindingChange) | `ferroacs-server::stun` UDP server, updates `udp_connection_request_address` | n/a | ⬜ | |
| C-06 | Kick unit from web/shell/webservice | `POST /api/v1/devices/{id}/kick`, `ferroacs device kick`, UI button | USP: send pending request over WS/MQTT | ⬜ | |
| C-07 | ScheduledKickTask / ActiveDeviceDetectionTask | Scheduled kicks via jobs; active device = `last_inform_at` index | | ⬜ | |

## 6. Syslog, events, triggers, heartbeats

| ID | Old feature | ferroacs equivalent | Status | Tests |
|----|-------------|--------------------|--------|-------|
| S-01 | UDP syslog server writing to DB | `syslog` hypertable, UDP receiver with batching (COPY-like multi-row insert) | ⬜ | |
| S-02 | Duplicate detection (DuplicateCheck) | Per-event `StorePolicy::Duplicate` with 60s window; implemented with dedup key on hypertable | ⬜ | |
| S-03 | Failover file when DB down; disk space check | Bounded in-memory channel; on DB failure spool to `syslog-spool/` file and replay | ⬜ | |
| S-04 | Device identification from syslog content/IP | Device id parsed from message tag `[ID]` or by IP lookup (`devices.ip` index) | ⬜ | |
| S-05 | Syslog events: id, name, expression, store policy STORE/DUPLICATE/DISCARD, group scope, delete limit | `syslog_events` table; `SyslogExpr` parser | ⬜ | |
| S-06 | Expression syntax (`*`, `_`, `^`, `$`, `!`) | `ferroacs_model::syslog_expr` (proptest) | ⬜ | |
| S-07 | Syslog event script | | ❌ Scripting dropped (ADR-0006) — use trigger actions | |
| S-08 | Syslog search (web page, shell `syslog`) with filters (time, unit, severity, facility, event, content) | `/api/v1/syslog?…`, UI page, CLI | ⬜ | |
| S-09 | DeleteOldSyslog | Timescale retention policy | ⬜ | |
| T-01 | Triggers BASIC (one syslog event) / COMPOSITE (children) | `triggers` table, `TriggerKind` | ⬜ | |
| T-02 | Notify ALARM/REPORT/SILENT, eval period, notify interval, thresholds no_events / pr_unit / no_units | Same fields, evaluated by trigger worker | ⬜ | |
| T-03 | Email to_list | `TriggerAction::Email` via SMTP (lettre) | ⬜ | |
| T-04 | Trigger script | `TriggerAction::{Webhook, StartJob, SetParam}` (typed) | ❌ script / ⬜ actions | |
| T-05 | trigger_event / trigger_release history, release page | `trigger_events`, `trigger_releases` hypertables + UI | ⬜ | |
| H-01 | Heartbeats: expression, group, timeout hours → "missing heartbeat" syslog event | `heartbeats` table + worker emits synthetic syslog event 0 / `HeartbeatMissing` | ⬜ | |

## 7. Reports (`core/task/ReportGenerator`, `report_*`)

| ID | Old report | ferroacs equivalent | Status | Tests |
|----|-----------|--------------------|--------|-------|
| R-01 | unit (counts by unittype, profile, sw version, status) | `device_snapshot` hypertable + cagg hourly/daily | ⬜ | |
| R-02 | group (unit counts) | group count sampled into `group_snapshot` hypertable | ⬜ | |
| R-03 | job (group size, completed, failures) | `job_device_events` hypertable + cagg | ⬜ | |
| R-04 | syslog (by severity, event, facility) | cagg on `syslog` | ⬜ | |
| R-05 | prov (OK, rescheduled, error, missing, avg session length) | `provisioning_events` hypertable + cagg | ⬜ | |
| R-06 | hw_tr, gateway_tr, voip_tr (TR-069 KPI params) | Generic `param_samples` hypertable fed by always-read (A) numeric params + cagg | ⬜ | |
| R-07 | voip, hw (Owera syslog-parsed vendor metrics) | | ❌ Parsed proprietary Owera/Pingcom syslog message formats; generic param samples (R-06) cover the TR-069 path | |
| R-08 | Report web page with charts & table, period selection | UI Reports page with charts | ⬜ | |
| R-09 | `enabletr069report` (wizard) | | ❌ Commented out in old code (never shipped) | |

## 8. File store

| ID | Old feature | ferroacs equivalent | Status | Tests |
|----|-------------|--------------------|--------|-------|
| F-01 | Files per unit type: name, type SOFTWARE/TR069_SCRIPT/MISC, version, content, target name, description, owner | `files` table (bytea content, sha256, size) — `FileKind::{Firmware, VendorConfig, Misc}` | ⬜ | |
| F-02 | SHELL_SCRIPT / TELNET_SCRIPT / UNITS file types | | ❌ scripting dropped; UNITS was bulk unit list for scripts → CSV import endpoint instead | |
| F-03 | Upload/download/delete files (web, shell `listfiles/setfile/delfile/exportfile`) | API + UI + CLI | ⬜ | |
| F-04 | Software page / Upgrade wizard (pick unit type, file, group → create SOFTWARE job) | UI "Firmware rollout" wizard | ⬜ | |
| F-05 | `delosfile`, `importtcdir` (local filesystem ops) | | ❌ Shell-host filesystem utilities; not ACS functionality | |

## 9. Users, permissions, security

| ID | Old feature | ferroacs equivalent | Status | Tests |
|----|-------------|--------------------|--------|-------|
| U-01 | Users (username, secret, fullname, admin flag) | `users` (argon2id hash) | ✅ | e2e_api |
| U-02 | Access list `WEB[pages]`/Admin | `Role` enum: Admin / Operator / ReadOnly + page groups; enforced in API layer | ✅ | e2e_api (roles admin/operator/read_only) |
| U-03 | Permissions scoped to unit type (+ optional profile) | `permissions` table; every storage query filtered by allowed scopes | ✅ | e2e_api (scoped read-only user) |
| U-04 | Login to web UI | Session cookie (signed, stateless JWT-free: server-side `ui_sessions` table) | ✅ | e2e_api (login/logout cookie; UI page pending UI-20) |
| U-05 | API auth (webservice used user/password) | Bearer API tokens (`api_tokens`) + basic | ✅ | e2e_api (bearer tokens, basic) |
| U-06 | Certificates (Ping Communication licence keys for Report/Provisioning) | | ❌ Proprietary licence gating; ferroacs is OSS with no licence keys. TLS certs are server config | |

## 10. Monitor & ops

| ID | Old feature | ferroacs equivalent | Status | Tests |
|----|-------------|--------------------|--------|-------|
| M-01 | Monitor module health/URL checks, monitor page | `/healthz`, `/readyz`, Prometheus `/metrics`, `nodes` table heartbeat, UI cluster page | ⬜ | |
| M-02 | `dbinfo` | `ferroacs status` (server version, DB, nodes) | ⬜ | |
| M-03 | Inter-module `message` table | | ❌ Replaced by Postgres-backed queues/leases; no user-facing feature | |

## 11. Web service API (`webservice/`, SOAP)

| ID | Old op | ferroacs REST `/api/v1` | Status | Tests |
|----|--------|------------------------|--------|-------|
| A-01 | GetUnittypes / AddOrChangeUnittype / DeleteUnittype | `GET/PUT/DELETE /unit-types[/{name}]` | ✅ | e2e_api |
| A-02 | GetProfiles / AddOrChangeProfile / DeleteProfile | `/unit-types/{ut}/profiles[/{name}]` | ✅ | e2e_api |
| A-03 | GetUnits / GetUnitIds / AddOrChangeUnit / DeleteUnit | `/devices`, `/devices/{id}` | ✅ | e2e_api |
| A-04 | KickUnit | `POST /devices/{id}/kick` | ✅ | e2e_api (POST /devices/{id}/kick), e2e_cr |

## 12. Shell (`shell/`) → `ferroacs-cli`

The old shell was an interactive, context-based REPL with variables and scripts. ferroacs-cli is a
non-interactive, scriptable CLI (`ferroacs <noun> <verb>`) on top of the REST API; shell
pipelines replace shell variables.

| ID | Old commands | ferroacs-cli | Status |
|----|--------------|--------------|--------|
| SH-01 | generic: cat, echo, help, history, ls, listvar, setvar, delvar, sleep, logout, userinput, call, cc, exit, error, pausescript | | ❌ REPL/scripting features; replaced by the host shell (bash variables, `sleep`, history). `help` → `--help` |
| SH-02 | root: listunittypes, listunits, listusers, listperms, setunittype, setuser, setperm, deluser, delperm, delunit, delunittype, userinfo | `unit-type list/set/delete`, `device list/delete`, `user list/set/delete/whoami`, `perm list/set/delete` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-03 | unittype: list/set/del profiles, groups, jobs, files, heartbeats, syslogevents, triggers, params; unittypeexport/import; move; unittypecompletedelete | `profile`, `group`, `job`, `file`, `heartbeat`, `syslog-event`, `trigger`, `param` subcommands; `unit-type export/import`; `device move` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-04 | profile: listparams, setparam, delparam, listunits, setunit, moveunit, delunit, delallunits | `profile params/set-param/del-param`, `device list --profile`, `device move`, `device delete --profile --all` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-05 | unit: listparams, listallparams, setparam, delparam, kick, provision, readall, regular, refresh | `device show/params/set-param/del-param/kick/provision/readall/regular` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-06 | setsessionparam | | ❌ see P-25 |
| SH-07 | group: count, listparams, setparam, delparam, listunits, listparamsforexport | `group count/show/set-filter/devices/export` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-08 | job: start, pause, finish, refresh, status, listdetails, listparams/setparam/delparam, listfiles/setfile/delfile, listfailedunits, delfailedunits | `job start/pause/finish/status/show/set-param/del-param/failed/retry-failed` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-09 | unittypeparameter: list, set, del, generateenum, listvalues, setvalues, delvalues, validateflags | `param list/set/delete/values/generate-enum/validate` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-10 | syslog search | `syslog search` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-11 | listcertificates/setcertificate/delcertificate | | ❌ see U-06 |
| SH-12 | setexecution/listexecutions (script executions) | | ❌ see ADR-0006 |
| SH-13 | test cases: listtc, showtc, generatetc, deltc, importtcfile, exporttcfile, enabletest, disabletest, listtesthistory, deltesthistory, listtctags, deltcduplicates | | ❌ see X-01 |
| SH-14 | dbinfo | `status` | ✅ `ferroacs` CLI (e2e_cli) |
| SH-15 | makegroupmonitor, enabletr069report | | ❌ commented out / never shipped |

## 13. Web UI (`web/Page.java`) → `ferroacs-ui` (Leptos)

| ID | Old page | ferroacs UI | Status |
|----|----------|-------------|--------|
| UI-01 | unit-type-configuration/create/overview | Unit types list + detail + create | ✅ (docs/screenshots) |
| UI-02 | parameters (unit type params), getvalue (flag/values) | Unit type → Parameters tab (flags, constraints) | ✅ (docs/screenshots) |
| UI-03 | profile-configuration/create/overview, profilewindow | Profiles list + detail (params, service window) | ✅ (docs/screenshots) |
| UI-04 | unit-configuration, unitwindow | Device detail: parameters tree, overrides, actions | ✅ (docs/screenshots) |
| UI-05 | unit-dashboard (status) | Device detail: status cards, history chart, syslog, jobs | ✅ (docs/screenshots) |
| UI-06 | group, group-overview | Groups list + filter builder | ✅ (docs/screenshots) |
| UI-07 | job, job-overview, unit-jobs | Jobs list + detail (stages, progress, failures) + device jobs tab | ✅ (docs/screenshots) |
| UI-08 | create-trigger, trigger-overview, trigger-release(-history) | Triggers list + detail + releases | ✅ (docs/screenshots) |
| UI-09 | files, software, upgrade wizard | Files page + firmware rollout wizard | ✅ (docs/screenshots) |
| UI-10 | events (syslog events), heartbeats | Syslog events + heartbeats pages | ✅ (docs/screenshots) |
| UI-11 | scriptexecutions | | ❌ ADR-0006 |
| UI-12 | report | Reports dashboard with charts | ✅ (docs/screenshots) |
| UI-13 | search, unit-list | Global search (top bar) + devices table | ✅ (docs/screenshots) |
| UI-14 | syslog | Syslog explorer | ✅ (docs/screenshots) |
| UI-15 | inspection | Device detail "inspection" panel (message + live GPV via kick) | ✅ (docs/screenshots) |
| UI-16 | support/management/reporting/software dashboards | Single dashboard (cards + charts) | ✅ (docs/screenshots) |
| UI-17 | monitor | Cluster/health page | ✅ (docs/screenshots) |
| UI-18 | permissions | Users & permissions page | ✅ (docs/screenshots) |
| UI-19 | unit-status-realtime-mos (VoIP MOS) | | ❌ Owera VoIP syslog KPI (see R-07); param samples chart covers numeric KPIs |
| UI-20 | Login | Login page | ✅ (docs/screenshots) |

## 14. Misc

| ID | Old feature | Decision |
|----|-------------|----------|
| X-01 | Device test-case framework (`test_case*`, `TR069Test.*`) | ❌ Firmware QA tool that replayed scripted RPC steps against devices; not ACS functionality. `ferroacs-sim` covers ACS testing. |
| X-02 | Telnet.* system params / TELNET jobs | ❌ see J-02 |
| X-03 | Script executor, ShellDaemonPool, DeleteOldScripts | ❌ ADR-0006 |
| X-04 | Cache module, Hazelcast | ❌ Architecture rule: no distributed in-process caches |
| X-05 | `freeacs-tr069`/`-next`/`-data-api` rewrites | Reference only |

## 15. USP-only features (no FreeACS counterpart; required by "USP from day one")

| ID | Feature | Status |
|----|---------|--------|
| USP-01 | USP Record/Msg encode/decode (prost) incl. NoSessionContext records | ⬜ |
| USP-02 | WebSocket MTP (agent connects to controller, `v1.usp` subprotocol) | ⬜ |
| USP-03 | MQTT MTP (external broker, mosquitto default) | ⬜ |
| USP-04 | Outstanding requests in `usp_requests` table keyed by msg_id (any node can complete) | ⬜ |
| USP-05 | Get / Set / Operate / Notify / GetSupportedDM / Add / Delete | ⬜ |

## 16. Standards-driven deviations from FreeACS

FreeACS behaviour is a hypothesis, not the truth. Every flow is checked against TR-069
(CWMP 1.4, Amendment 6), TR-111 and TR-369 (USP 1.4); where FreeACS differs, ferroacs follows
the standard and the difference is recorded here. Rows link to the parity IDs above.

| ID | FreeACS behaviour | Standard | ferroacs | Status |
|----|-------------------|----------|----------|--------|
| SD-01 (P-04) | Session end detected heuristically ("Empty if last two messages were Empty"); `termination` quirk | TR-069 §3.7.1.4: the session ends when the CPE has sent an empty POST, the ACS has no more requests and answers with an empty HTTP response (204), and HoldRequests is false | Empty POST + nothing to send → `204 No Content`, session row deleted. The `termination` quirk is dropped as redundant | ⬜ |
| SD-02 (P-01) | Unit id is URL-decoded | Inform `DeviceId` fields are plain XML strings with no percent-encoding | Only XML entity decoding. Percent-decoding would corrupt serials that contain `%` | ⬜ |
| SD-03 (P-01) | InformResponse MaxEnvelopes not enforced; `cwmp:ID` header handling ad hoc | §3.5: `cwmp:ID` with `mustUnderstand="1"` echoed in the response; InformResponse `MaxEnvelopes` MUST be 1 | Typed `SoapHeader { id: Option<CwmpId>, … }` echoed on every response; MaxEnvelopes is the const 1 | ⬜ |
| SD-04 (P-09) | `0 BOOTSTRAP` handled like any other Inform | §3.7.1.5 / Table 7: BOOTSTRAP means the CPE lost its ACS-related state, so a prior ParameterKey and attributes are meaningless | BOOTSTRAP disables the ParameterKey fast path and forces a full provisioning (and re-discovery when the unit type has no params) | ⬜ |
| SD-05 (P-02, J-08) | SOFTWARE jobs verified only by comparing SoftwareVersion on the next session | `TransferComplete` carries `CommandKey` + `FaultStruct`; `7 TRANSFER COMPLETE` / `M Download` events | Verification uses the TransferComplete fault code first (non-zero → CONFIRMED_FAILED with the fault string), then the software version as a secondary check | ⬜ |
| SD-06 (P-12) | Confidential (C) params diffed by value, re-sent unless ParameterKey matches | GPV of a password-type param returns an empty string (A.3.2.2, *hidden* values) | C params are never diffed by value. They are sent when the desired-config hash changes or after BOOTSTRAP | ⬜ |
| SD-07 (P-16) | Only PeriodicInformInterval set | `PeriodicInformEnable` must be true for periodic Informs to happen | SPV sets `ManagementServer.PeriodicInformEnable=true` together with the PII when it is not already true | ⬜ |
| SD-08 (P-12) | SPV response Status ignored | SPVResponse `Status` 1 = validated and committed but not yet applied (takes effect after reboot) | Status 1 is a success with `reboot_required`; a Reboot is scheduled in the disruptive window when the job/param has the B flag | ⬜ |
| SD-09 (P-12) | SPV CPE fault → generic job failure | SPV Fault 9003 carries `SetParameterValuesFault` per parameter | Per-parameter fault codes stored on the device job and shown in the UI; the session continues | ⬜ |
| SD-10 (W-01) | TimeWindow evaluated in the JVM's default timezone | (ACS policy) | The window carries an explicit UTC offset (profile setting), so it behaves the same on every node | ⬜ |
| SD-11 (S-06) | Syslog expression compiled as a Java regex after replacing `*`, `%`, `_`; other regex metacharacters (`.`, `(`, `[`) leak through, and a silent fallback hides syntax errors | (ACS policy) | Own literal matcher: only `*`, `_`, `^`, `$` and a leading `!` are special. Invalid expressions are rejected at save time | ⬜ |
| SD-12 (D-09) | `_` and `%` are always wildcards in group `=`/`!=`, so a literal underscore (e.g. SSID `my_wifi`) can't be matched exactly | (ACS policy) | Separate operators: `Eq`/`Ne` are exact and case-insensitive; `Like`/`NotLike` take wildcards. TEXT ordering operators (`<`…) are not representable; ordering is NUMBER-only | ⬜ |
| SD-13 (C-01) | Connection request tries basic or digest as configured | §3.2.2: the CPE MUST authenticate connection requests with HTTP digest | The client follows the CPE's `WWW-Authenticate` challenge (digest with MD5/SHA-256, qop=auth, or basic), retries once, and treats 200/204 as success | ⬜ |
| SD-14 (C-02) | TR-111 UDP message assembled ad hoc | TR-069 Annex G: `GET http://host:port?ts=&id=&un=&cn=&sig= HTTP/1.1`, `sig = HMAC-SHA1(key=password, ts‖id‖un‖cn)` hex, unique `id`, `ts` in seconds | Implemented to Annex G, with golden test vectors; sent 3 times with backoff | ⬜ |
| SD-15 (C-05) | STUN binding learned from any request | TR-111 Part 2: the CPE sends Binding Requests carrying `CONNECTION-REQUEST-BINDING` ("dslforum.org/TR-111 ") and `BINDING-CHANGE` when the mapping changed, authenticated with USERNAME (and MESSAGE-INTEGRITY when the ACS requests it) | Only requests carrying CONNECTION-REQUEST-BINDING update the binding. USERNAME maps to the device; MESSAGE-INTEGRITY is validated when a STUN password is configured | ⬜ |
| SD-16 (P-18) | Digest nonces derived from a static `digest.secret` | RFC 7616 | Stateless HMAC nonce (timestamp + node-independent server key), 5-minute expiry, `qop=auth`; MD5 for CPE compatibility | ⬜ |
| SD-17 (P-03) | GetRPCMethods response lists ACS methods inconsistently | §A.4.1: ACS methods are Inform, GetRPCMethods, TransferComplete, AutonomousTransferComplete (+ optional RequestDownload, Kicked) | Exact list from the `AcsMethod` enum | ⬜ |
| SD-18 (P-10) | A CPE without PeriodicInformInterval gets an Empty reply and is never provisioned | PII is mandatory in the data model; its absence is a CPE defect, not a reason to refuse service | Provisioned normally; an error is logged on the device | ⬜ |
| SD-19 (P-14) | Download response `Status` ignored | DownloadResponse Status 0 = done; 1 = TransferComplete will follow in a later session | Status 1 keeps the device job STARTED until TransferComplete arrives or the unconfirmed timeout expires | ⬜ |
| SD-20 (USP) | n/a | TR-369: Notify with `send_resp=true` MUST be answered with NotifyResp; records whose `to_id` isn't the controller's endpoint id MUST be discarded | Enforced in the `ferroacs-usp` record layer | ⬜ |
| SD-21 (W-01) | A window crossing midnight (`sa:2200-0200`) was cut at midnight, because the weekday check used the current day; `HHMM` was not validated (`0899` accepted) | (ACS policy) | A slice belongs to the day it starts on; `HHMM` is validated | ✅ `window::tests::contains`, proptest |
| SD-22 (J-13) | `calculateNextRepeatableTms` loops forever when the interval never lands inside the window, and ignores `ServiceWindow.Enable` | (ACS policy) | Bounded search returning `None` (job not repeated, warning shown); honours `enabled` | ✅ `window::tests::repeatable_terminates_when_never_inside` |
| SD-23 (J-12) | A job dependency counts as satisfied once the dependency is in the unit's history, even if it failed | (ACS policy; the purpose of chains is ordering successful steps) | Satisfied only when the dependency ended COMPLETED_OK on that device | ✅ `job::tests::selection_priority_and_filters` |
| SD-24 (J-08) | RESTART/RESET marked OK on any return; a SOFTWARE job is CONFIRMED_FAILED at the next session even while the download is still in progress | TR-069 Inform events: `M Reboot` (CommandKey), `1 BOOT`, `0 BOOTSTRAP` after a factory reset, `7 TRANSFER COMPLETE` + TransferComplete | Verified from events. Without evidence the job stays STARTED (Pending) until evidence arrives or the unconfirmed timeout fires | ✅ `job::tests::verification` |
| SD-25 (J-17) | Concurrent download limit kept in a static, non-thread-safe `LinkedList` per JVM, so the limit isn't cluster-wide | (architecture rule) | Download slots stored as Postgres lease rows | ⬜ |
| SD-26 (P-16) | A freshly jittered PII sent every session, so every session needed an SPV | (performance; spread only needs to be applied once) | The current PII is kept while it is within the spread tolerance and no job or window fitting needs a change | ✅ `provision::tests::steady_pii_is_not_rewritten_within_spread` |
| SD-27 (J-09) | A tripped stop rule logs "Job will get STOPPED status" but actually sets PAUSED | n/a | A tripped rule PAUSES the job (it can be resumed) and the log says so. `tN` is modelled as a typed deadline | ✅ `job::tests::stop_rule_*` |
| SD-28 (C-02) | TR-111 UDP connection request: `ts` in **milliseconds**, Request-URI `http://addr/?ts=…` (extra `/`), no `Host` header, and a literal `"password"` when the CR password is unset | TR-069 Annex G: `ts` = seconds since the epoch; `GET http://<UDPConnectionRequestAddress>?ts=&id=&un=&cn=&sig= HTTP/1.1` with a `Host` header; sig = HMAC-SHA1(password, ts‖id‖un‖cn) as hex | Annex G format, with golden test vectors. Sent 3× (0 s, 1 s, 2 s) | ⬜ |
| SD-29 (C-04) | Connection-request credentials were whatever the device happened to have; weak fallbacks | §3.2.2: the ACS SHOULD know the CR credentials | At registration ferroacs generates a per-device CR username (the serial) and a random 20-char password. They go into the desired config (`ManagementServer.ConnectionRequestUsername/Password`), so the first session sets them on the CPE | ⬜ |
| SD-30 (J-08, USP) | n/a | TR-369: OperationComplete for `FirmwareImage.Download()` arrives *before* the image is activated | A successful transfer stays Pending until a Boot shows the new version; it fails only if the device rebooted on the old version | ✅ `job::tests::verification`, `e2e_usp` |
