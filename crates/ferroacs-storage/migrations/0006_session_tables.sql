-- Hot-path tuning found by the load test (docs/PERFORMANCE.md).
--
-- cwmp_sessions / usp_requests churn: every session inserts, updates and deletes a row, so the
-- tables hold a handful of live rows and many dead ones. Two problems followed:
--  1. `supersede` (DELETE ... WHERE device_id = $1) had no index and scanned the whole table.
--  2. When autovacuum found the table empty it truncated it to zero pages; the planner then
--     priced a sequential scan at zero and prepared statements kept that plan, so primary-key
--     lookups scanned the dead rows (13 ms each at 1,160 sessions/s).
-- Fixes: index device_id; never truncate (the PK plan stays cheapest); vacuum this table
-- aggressively (the maintenance worker also vacuums it every 30 s); drop the expires_at index
-- (the expiry sweep is rare and may scan) and leave page space so state updates are HOT.

CREATE INDEX IF NOT EXISTS cwmp_sessions_device ON cwmp_sessions (device_id);
DROP INDEX IF EXISTS cwmp_sessions_expiry;
ALTER TABLE cwmp_sessions SET (
    vacuum_truncate = false, fillfactor = 70,
    autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 1000,
    autovacuum_analyze_scale_factor = 0, autovacuum_analyze_threshold = 1000,
    autovacuum_vacuum_cost_delay = 0
);
ALTER TABLE usp_requests SET (
    vacuum_truncate = false,
    autovacuum_vacuum_scale_factor = 0, autovacuum_vacuum_threshold = 1000,
    autovacuum_analyze_scale_factor = 0, autovacuum_analyze_threshold = 1000,
    autovacuum_vacuum_cost_delay = 0
);

-- devices: last_inform_at and next_inform_due change every session. Indexing them made every
-- session's UPDATE non-HOT, re-inserting the row into all indexes, including the GIN index
-- over the parameter tree. They are only used for fleet counts, which can scan.
DROP INDEX IF EXISTS devices_last_inform;
DROP INDEX IF EXISTS devices_next_due;
DO $$
BEGIN
    FOR i IN 0..15 LOOP
        EXECUTE format('ALTER TABLE devices_p%s SET (fillfactor = 85)', i);
    END LOOP;
END $$;
