-- Time-series data in TimescaleDB hypertables. Continuous aggregates and retention policies
-- need the TSL (Community) edition; they are created only when it is available, otherwise
-- ferroacs' retention worker deletes old rows and reports query the raw tables (ADR-0002).

CREATE TABLE syslog (
    time         TIMESTAMPTZ NOT NULL,
    device_id    TEXT,
    unit_type_id BIGINT,
    ip           TEXT NOT NULL,
    facility     SMALLINT NOT NULL,
    severity     SMALLINT NOT NULL,
    hostname     TEXT NOT NULL DEFAULT '',
    tag          TEXT NOT NULL DEFAULT '',
    message      TEXT NOT NULL,
    event_no     INTEGER
);
SELECT create_hypertable('syslog', by_range('time', INTERVAL '1 day'));
CREATE INDEX syslog_device ON syslog (device_id, time DESC);
CREATE INDEX syslog_event ON syslog (unit_type_id, event_no, time DESC) WHERE event_no IS NOT NULL;

CREATE TABLE provisioning_events (
    time         TIMESTAMPTZ NOT NULL,
    device_id    TEXT NOT NULL,
    unit_type_id BIGINT NOT NULL,
    profile_id   BIGINT NOT NULL,
    protocol     TEXT NOT NULL,
    outcome      TEXT NOT NULL,
    events       TEXT[] NOT NULL DEFAULT '{}',
    duration_ms  INTEGER NOT NULL,
    rpcs         SMALLINT NOT NULL DEFAULT 0,
    job_id       BIGINT,
    error        TEXT
);
SELECT create_hypertable('provisioning_events', by_range('time', INTERVAL '1 day'));
CREATE INDEX provisioning_events_device ON provisioning_events (device_id, time DESC);

CREATE TABLE job_device_events (
    time       TIMESTAMPTZ NOT NULL,
    job_id     BIGINT NOT NULL,
    device_id  TEXT NOT NULL,
    status     TEXT NOT NULL,
    reason     TEXT
);
SELECT create_hypertable('job_device_events', by_range('time', INTERVAL '7 days'));
CREATE INDEX job_device_events_job ON job_device_events (job_id, time DESC);

-- Numeric KPI samples from always-read (A) parameters (replaces report_hw_tr/gateway_tr/voip_tr).
CREATE TABLE param_samples (
    time         TIMESTAMPTZ NOT NULL,
    device_id    TEXT NOT NULL,
    unit_type_id BIGINT NOT NULL,
    path         TEXT NOT NULL,
    value        DOUBLE PRECISION NOT NULL
);
SELECT create_hypertable('param_samples', by_range('time', INTERVAL '1 day'));
CREATE INDEX param_samples_device ON param_samples (device_id, path, time DESC);

-- Hourly snapshot of device counts (replaces report_unit / report_group).
CREATE TABLE device_counts (
    time             TIMESTAMPTZ NOT NULL,
    unit_type_id     BIGINT NOT NULL,
    profile_id       BIGINT NOT NULL,
    software_version TEXT NOT NULL,
    devices          BIGINT NOT NULL,
    active_24h       BIGINT NOT NULL
);
SELECT create_hypertable('device_counts', by_range('time', INTERVAL '30 days'));

CREATE TABLE group_counts (
    time      TIMESTAMPTZ NOT NULL,
    group_id  BIGINT NOT NULL,
    devices   BIGINT NOT NULL
);
SELECT create_hypertable('group_counts', by_range('time', INTERVAL '30 days'));

CREATE TABLE trigger_events (
    time       TIMESTAMPTZ NOT NULL,
    trigger_id BIGINT NOT NULL,
    device_id  TEXT NOT NULL
);
SELECT create_hypertable('trigger_events', by_range('time', INTERVAL '1 day'));
CREATE INDEX trigger_events_trigger ON trigger_events (trigger_id, time DESC);

-- Raw protocol exchanges for devices in debug mode.
CREATE TABLE session_log (
    time       TIMESTAMPTZ NOT NULL,
    device_id  TEXT NOT NULL,
    direction  TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    body       TEXT NOT NULL
);
SELECT create_hypertable('session_log', by_range('time', INTERVAL '1 day'));
CREATE INDEX session_log_device ON session_log (device_id, time DESC);

DO $$
BEGIN
    IF current_setting('timescaledb.license', true) IS DISTINCT FROM 'timescale' THEN
        RAISE NOTICE 'TimescaleDB TSL features unavailable: skipping continuous aggregates and retention policies';
        RETURN;
    END IF;

    EXECUTE $q$
        CREATE MATERIALIZED VIEW provisioning_hourly WITH (timescaledb.continuous) AS
        SELECT time_bucket(INTERVAL '1 hour', time) AS bucket, unit_type_id, outcome,
               count(*) AS sessions, avg(duration_ms)::DOUBLE PRECISION AS avg_duration_ms,
               sum(rpcs) AS rpcs
        FROM provisioning_events GROUP BY bucket, unit_type_id, outcome
        WITH NO DATA $q$;
    PERFORM add_continuous_aggregate_policy('provisioning_hourly',
        start_offset => INTERVAL '3 days', end_offset => INTERVAL '1 minute', schedule_interval => INTERVAL '1 minute');

    EXECUTE $q$
        CREATE MATERIALIZED VIEW syslog_hourly WITH (timescaledb.continuous) AS
        SELECT time_bucket(INTERVAL '1 hour', time) AS bucket, unit_type_id, severity, facility, event_no,
               count(*) AS messages
        FROM syslog GROUP BY bucket, unit_type_id, severity, facility, event_no
        WITH NO DATA $q$;
    PERFORM add_continuous_aggregate_policy('syslog_hourly',
        start_offset => INTERVAL '3 days', end_offset => INTERVAL '1 minute', schedule_interval => INTERVAL '1 minute');

    EXECUTE $q$
        CREATE MATERIALIZED VIEW job_hourly WITH (timescaledb.continuous) AS
        SELECT time_bucket(INTERVAL '1 hour', time) AS bucket, job_id, status, count(*) AS devices
        FROM job_device_events GROUP BY bucket, job_id, status
        WITH NO DATA $q$;
    PERFORM add_continuous_aggregate_policy('job_hourly',
        start_offset => INTERVAL '30 days', end_offset => INTERVAL '1 minute', schedule_interval => INTERVAL '1 minute');

    EXECUTE $q$
        CREATE MATERIALIZED VIEW param_samples_hourly WITH (timescaledb.continuous) AS
        SELECT time_bucket(INTERVAL '1 hour', time) AS bucket, unit_type_id, path,
               avg(value) AS avg_value, min(value) AS min_value, max(value) AS max_value, count(*) AS samples
        FROM param_samples GROUP BY bucket, unit_type_id, path
        WITH NO DATA $q$;
    PERFORM add_continuous_aggregate_policy('param_samples_hourly',
        start_offset => INTERVAL '3 days', end_offset => INTERVAL '1 minute', schedule_interval => INTERVAL '5 minutes');

    PERFORM add_retention_policy('syslog', INTERVAL '90 days');
    PERFORM add_retention_policy('provisioning_events', INTERVAL '90 days');
    PERFORM add_retention_policy('job_device_events', INTERVAL '365 days');
    PERFORM add_retention_policy('param_samples', INTERVAL '90 days');
    PERFORM add_retention_policy('session_log', INTERVAL '7 days');
    PERFORM add_retention_policy('trigger_events', INTERVAL '90 days');
    PERFORM add_retention_policy('device_counts', INTERVAL '730 days');
    PERFORM add_retention_policy('group_counts', INTERVAL '730 days');
END $$;
