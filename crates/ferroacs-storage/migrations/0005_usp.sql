-- Records for agents whose WebSocket is held by another node (ADR-0018). The row id is sent
-- with NOTIFY usp_outbox; the owning node takes the row and forwards the record.
CREATE TABLE usp_outbox (
    id         BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    node_id    TEXT NOT NULL,
    device_id  TEXT NOT NULL,
    record     BYTEA NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX usp_outbox_node ON usp_outbox (node_id, id);
