-- On-demand device commands (TR-069 & TR-369 RPCs) and USP E2E SessionContext state.

CREATE TABLE device_commands (
    id           BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    device_id    TEXT NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    status       TEXT NOT NULL DEFAULT 'pending',
    command_key  TEXT,
    upload_token TEXT,
    payload      JSONB NOT NULL,
    result       JSONB,
    error        TEXT,
    created_by   TEXT,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    started_at   TIMESTAMPTZ,
    finished_at  TIMESTAMPTZ
);

CREATE INDEX device_commands_device_status_idx
    ON device_commands (device_id, status, created_at);

CREATE INDEX device_commands_command_key_idx
    ON device_commands (device_id, command_key)
    WHERE command_key IS NOT NULL;

CREATE TABLE usp_sessions (
    device_id    TEXT PRIMARY KEY,
    session_id   BIGINT NOT NULL,
    next_seq     BIGINT NOT NULL DEFAULT 1,
    expected_seq BIGINT NOT NULL DEFAULT 1,
    sar_buf      BYTEA NOT NULL DEFAULT ''::bytea,
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
