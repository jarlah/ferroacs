-- Numbers WebSocket connections in the order they opened, across nodes, so that a message read
-- late from an old connection cannot take the reply route back from a newer one.
CREATE SEQUENCE usp_ws_connections;
-- Set when the agent connected again while the request was outstanding. The round no longer
-- counts as in progress, but a response that still arrives resumes it.
ALTER TABLE usp_requests ADD COLUMN superseded BOOLEAN NOT NULL DEFAULT false;
