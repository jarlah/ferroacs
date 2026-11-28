-- Users, permissions, syslog events, triggers, heartbeats.

CREATE TABLE users (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    full_name     TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'operator', 'read_only')),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Scope of a non-admin user: a unit type, optionally narrowed to one profile.
CREATE TABLE permissions (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id      BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    unit_type_id BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    profile_id   BIGINT REFERENCES profiles (id) ON DELETE CASCADE,
    UNIQUE NULLS NOT DISTINCT (user_id, unit_type_id, profile_id)
);

CREATE TABLE api_tokens (
    id          BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    -- SHA-256 of the token; the token itself is shown once.
    token_hash  TEXT NOT NULL UNIQUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at TIMESTAMPTZ,
    expires_at  TIMESTAMPTZ
);

CREATE TABLE ui_sessions (
    id_hash     TEXT PRIMARY KEY,
    user_id     BIGINT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);

CREATE TABLE syslog_events (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    -- Operator-visible number (FreeACS syslog_event_id), unique per unit type.
    event_no     INTEGER NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT NOT NULL DEFAULT '',
    group_id     BIGINT REFERENCES groups (id) ON DELETE SET NULL,
    expression   TEXT NOT NULL,
    store_policy TEXT NOT NULL DEFAULT 'store' CHECK (store_policy IN ('store', 'duplicate', 'discard')),
    delete_limit INTEGER,
    UNIQUE (unit_type_id, event_no)
);

CREATE TABLE heartbeats (
    id            BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id  BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    group_id      BIGINT NOT NULL REFERENCES groups (id) ON DELETE CASCADE,
    expression    TEXT NOT NULL,
    timeout_hours INTEGER NOT NULL CHECK (timeout_hours BETWEEN 1 AND 168),
    UNIQUE (unit_type_id, name)
);

CREATE TABLE triggers (
    id                    BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    unit_type_id          BIGINT NOT NULL REFERENCES unit_types (id) ON DELETE CASCADE,
    name                  TEXT NOT NULL,
    description           TEXT NOT NULL DEFAULT '',
    kind                  TEXT NOT NULL CHECK (kind IN ('basic', 'composite')),
    notify                TEXT NOT NULL CHECK (notify IN ('alarm', 'report', 'silent')),
    active                BOOLEAN NOT NULL DEFAULT false,
    group_id              BIGINT REFERENCES groups (id) ON DELETE SET NULL,
    parent_id             BIGINT REFERENCES triggers (id) ON DELETE CASCADE,
    syslog_event_id       BIGINT REFERENCES syslog_events (id) ON DELETE CASCADE,
    eval_period_minutes   INTEGER NOT NULL CHECK (eval_period_minutes BETWEEN 15 AND 120),
    notify_interval_hours INTEGER CHECK (notify_interval_hours BETWEEN 1 AND 168),
    no_events             INTEGER,
    no_events_per_device  INTEGER,
    no_devices            INTEGER,
    -- Typed actions (ADR-0006): [{"kind":"email","to":[...]}, {"kind":"webhook","url":...}, ...]
    actions               JSONB NOT NULL DEFAULT '[]',
    last_evaluated_at     TIMESTAMPTZ,
    last_notified_at      TIMESTAMPTZ,
    UNIQUE (unit_type_id, name),
    CHECK ((kind = 'basic') = (syslog_event_id IS NOT NULL))
);

CREATE TABLE trigger_releases (
    id                  BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    trigger_id          BIGINT NOT NULL REFERENCES triggers (id) ON DELETE CASCADE,
    no_events           INTEGER NOT NULL,
    no_events_per_device INTEGER NOT NULL,
    no_devices          INTEGER NOT NULL,
    first_event_at      TIMESTAMPTZ NOT NULL,
    released_at         TIMESTAMPTZ NOT NULL,
    notified_at         TIMESTAMPTZ,
    action_results      JSONB NOT NULL DEFAULT '[]'
);
CREATE INDEX trigger_releases_trigger ON trigger_releases (trigger_id, released_at DESC);
