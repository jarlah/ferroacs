-- ferroacs core schema. See docs/adr/0003-device-row.md.
CREATE EXTENSION IF NOT EXISTS timescaledb;

CREATE TABLE unit_types (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name         TEXT NOT NULL UNIQUE,
    vendor       TEXT NOT NULL DEFAULT '',
    description  TEXT NOT NULL DEFAULT '',
    protocol     TEXT NOT NULL CHECK (protocol IN ('cwmp', 'usp')),
    -- Parameter schema: path -> {path, ty, flags, constraint}. One row per unit type, so a
    -- session loads the schema with the device in a single query.
    params       JSONB NOT NULL DEFAULT '{}',
    quirks       JSONB NOT NULL DEFAULT '[]',
    -- Quirks overriding the unit type ones for specific software versions: {"1.2.3": [...]}
    version_quirks JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE files (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    kind         TEXT NOT NULL CHECK (kind IN ('firmware', 'vendor_config', 'misc')),
    version      TEXT,
    description  TEXT NOT NULL DEFAULT '',
    target_name  TEXT,
    content      BYTEA NOT NULL,
    size         BIGINT NOT NULL,
    sha256       TEXT NOT NULL,
    owner        TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (unit_type_id, name)
);
CREATE UNIQUE INDEX files_firmware_version ON files (unit_type_id, kind, version) WHERE version IS NOT NULL;

CREATE TABLE profiles (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id     BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    -- Desired values: path -> {t, v}
    params           JSONB NOT NULL DEFAULT '{}',
    service_window   JSONB NOT NULL DEFAULT '{"enabled":true,"regular":"mo-su:0000-2400","disruptive":"mo-su:0000-2400","spread":20,"utc_offset_minutes":0}',
    firmware_file_id BIGINT REFERENCES files (id) ON DELETE SET NULL,
    -- Provisioning rules source (ferroacs-rules); validated before it is stored.
    rules            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (unit_type_id, name)
);

CREATE TABLE groups (
    id               BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id     BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    name             TEXT NOT NULL,
    description      TEXT NOT NULL DEFAULT '',
    parent_id        BIGINT REFERENCES groups (id) ON DELETE RESTRICT,
    profile_id       BIGINT REFERENCES profiles (id) ON DELETE SET NULL,
    -- Own conditions (GroupFilter JSON).
    filter           JSONB NOT NULL DEFAULT '[]',
    -- Own ⊕ all ancestors' conditions, maintained by the storage layer on every change.
    effective_filter JSONB NOT NULL DEFAULT '[]',
    -- effective_filter rendered to jsonpath (ADR-0005).
    jsonpath         TEXT NOT NULL DEFAULT 'true',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (unit_type_id, name)
);

-- One row per device (ADR-0003), hash partitioned.
CREATE TABLE devices (
    device_id          TEXT NOT NULL,
    protocol           TEXT NOT NULL CHECK (protocol IN ('cwmp', 'usp')),
    unit_type_id       BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    profile_id         BIGINT NOT NULL REFERENCES profiles (id) ON DELETE RESTRICT,
    oui                TEXT,
    product_class      TEXT,
    serial             TEXT,
    software_version   TEXT,
    hardware_version   TEXT,
    first_seen_at      TIMESTAMPTZ,
    last_inform_at     TIMESTAMPTZ,
    next_inform_due    TIMESTAMPTZ,
    ip                 TEXT,
    connection_request_url TEXT,
    udp_connection_request_address TEXT,
    periodic_interval  INTEGER,
    -- Parameter tree: path -> {v, t, w}
    params             JSONB NOT NULL DEFAULT '{}',
    -- Unit-level desired values: path -> {t, v}
    overrides          JSONB NOT NULL DEFAULT '{}',
    provisioning_mode  TEXT NOT NULL DEFAULT 'regular' CHECK (provisioning_mode IN ('regular', 'read_all')),
    pending_action     TEXT CHECK (pending_action IN ('reboot', 'factory_reset')),
    discover_requested BOOLEAN NOT NULL DEFAULT false,
    comment            TEXT NOT NULL DEFAULT '',
    inspection_message TEXT,
    applied_key        TEXT,
    last_verified_at   TIMESTAMPTZ,
    current_job        JSONB,
    job_history        JSONB NOT NULL DEFAULT '{}',
    in_disruptive_chain BOOLEAN NOT NULL DEFAULT false,
    -- CPE authentication: argon2 PHC string (basic) and digest HA1, either may be null.
    cpe_username       TEXT,
    cpe_password_hash  TEXT,
    cpe_digest_ha1     TEXT,
    -- Connection-request credentials the ACS uses towards the CPE.
    cr_username        TEXT,
    cr_password        TEXT,
    debug_until        TIMESTAMPTZ,
    -- USP reply-to (MTP + address) of the agent.
    usp_reply_to       JSONB,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (device_id)
) PARTITION BY HASH (device_id);

DO $$
BEGIN
    FOR i IN 0..15 LOOP
        EXECUTE format('CREATE TABLE devices_p%s PARTITION OF devices FOR VALUES WITH (MODULUS 16, REMAINDER %s)', i, i);
    END LOOP;
END $$;

CREATE INDEX devices_unit_type_profile ON devices (unit_type_id, profile_id);
CREATE INDEX devices_serial ON devices (serial);
CREATE INDEX devices_software_version ON devices (unit_type_id, software_version);
CREATE INDEX devices_last_inform ON devices (last_inform_at);
CREATE INDEX devices_next_due ON devices (next_inform_due);
CREATE INDEX devices_ip ON devices (ip);
CREATE INDEX devices_params ON devices USING GIN (params jsonb_path_ops);

CREATE TABLE jobs (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id          BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    group_id              BIGINT NOT NULL REFERENCES groups (id) ON DELETE RESTRICT,
    name                  TEXT NOT NULL,
    description           TEXT NOT NULL DEFAULT '',
    kind                  TEXT NOT NULL CHECK (kind IN ('config', 'kick', 'reset', 'restart', 'software', 'vendor_config')),
    action_class          TEXT NOT NULL CHECK (action_class IN ('regular', 'disruptive')),
    status                TEXT NOT NULL DEFAULT 'ready' CHECK (status IN ('ready', 'started', 'paused', 'completed')),
    file_id               BIGINT REFERENCES files (id) ON DELETE RESTRICT,
    params                JSONB NOT NULL DEFAULT '{}',
    stop_rules            TEXT NOT NULL DEFAULT '',
    unconfirmed_timeout_secs INTEGER NOT NULL DEFAULT 3600,
    depends_on            BIGINT REFERENCES jobs (id) ON DELETE SET NULL,
    repeat_count          INTEGER,
    repeat_interval_secs  INTEGER,
    stages                JSONB NOT NULL DEFAULT '[]',
    current_stage         INTEGER NOT NULL DEFAULT 0,
    stage_filled_at       TIMESTAMPTZ,
    started_count         BIGINT NOT NULL DEFAULT 0,
    completed_ok          BIGINT NOT NULL DEFAULT 0,
    confirmed_failed      BIGINT NOT NULL DEFAULT 0,
    unconfirmed_failed    BIGINT NOT NULL DEFAULT 0,
    paused_reason         TEXT,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at            TIMESTAMPTZ,
    completed_at          TIMESTAMPTZ,
    UNIQUE (unit_type_id, name),
    CHECK ((repeat_count IS NULL) = (repeat_interval_secs IS NULL))
);
CREATE INDEX jobs_active ON jobs (unit_type_id) WHERE status = 'started';

-- Per device × job (latest run). History of all runs is in job_device_events.
CREATE TABLE job_devices (
    job_id       BIGINT NOT NULL REFERENCES jobs (id) ON DELETE CASCADE,
    device_id    TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('started', 'completed_ok', 'confirmed_failed', 'unconfirmed_failed', 'stopped')),
    runs         INTEGER NOT NULL DEFAULT 1,
    reason       TEXT,
    started_at   TIMESTAMPTZ NOT NULL,
    finished_at  TIMESTAMPTZ,
    PRIMARY KEY (job_id, device_id)
);
CREATE INDEX job_devices_status ON job_devices (job_id, status, finished_at DESC);
CREATE INDEX job_devices_started ON job_devices (started_at) WHERE status = 'started';
CREATE INDEX job_devices_device ON job_devices (device_id);

-- Protocol session state (ADR-0009). UNLOGGED: losing it on crash only costs a retry.
CREATE UNLOGGED TABLE cwmp_sessions (
    id          UUID PRIMARY KEY,
    device_id   TEXT NOT NULL,
    client_ip   TEXT,
    state       JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX cwmp_sessions_ip ON cwmp_sessions (client_ip, created_at DESC);
CREATE INDEX cwmp_sessions_expiry ON cwmp_sessions (expires_at);

CREATE TABLE usp_requests (
    msg_id      TEXT PRIMARY KEY,
    device_id   TEXT NOT NULL,
    -- serde state of the controller-side provisioning step this request belongs to
    state       JSONB NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX usp_requests_device ON usp_requests (device_id);
CREATE INDEX usp_requests_expiry ON usp_requests (expires_at);

-- Cluster-wide concurrent download limit (SD-25).
CREATE TABLE download_slots (
    device_id  TEXT PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);

-- Connection request queue, claimed with FOR UPDATE SKIP LOCKED.
CREATE TABLE cr_queue (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id   TEXT NOT NULL,
    reason      TEXT NOT NULL,
    job_id      BIGINT REFERENCES jobs (id) ON DELETE CASCADE,
    not_before  TIMESTAMPTZ NOT NULL DEFAULT now(),
    attempts    INTEGER NOT NULL DEFAULT 0,
    last_error  TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cr_queue_due ON cr_queue (not_before);

-- Leases for singleton background tasks (claimed with SKIP LOCKED / expiry).
CREATE TABLE leases (
    name        TEXT PRIMARY KEY,
    holder      TEXT,
    expires_at  TIMESTAMPTZ NOT NULL DEFAULT '-infinity',
    last_run_at TIMESTAMPTZ
);

CREATE TABLE nodes (
    node_id      TEXT PRIMARY KEY,
    hostname     TEXT NOT NULL,
    version      TEXT NOT NULL,
    started_at   TIMESTAMPTZ NOT NULL,
    heartbeat_at TIMESTAMPTZ NOT NULL,
    info         JSONB NOT NULL DEFAULT '{}'
);
