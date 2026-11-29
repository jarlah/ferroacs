# ADR-0009: Protocol session state in Postgres

Status: accepted

CWMP: on Inform the server creates a `cwmp_sessions` row keyed by a random 128-bit session
id (cookie `ferroacs_sid`); state is a serde enum (`SessionState`) in JSONB plus `expires_at`.
Each POST loads the row (any node), lifts it into a typestate `Session<S>` whose methods are
the only legal transitions, and stores the result. The table is `UNLOGGED`: losing sessions
on a crash only costs the CPE a retry, and it halves write cost. Expired rows are swept by
a leased worker.

CPEs that drop cookies: fallback lookup by `(device_id, client ip)` of the most recent open
session.

USP: outstanding requests in `usp_requests` keyed by `msg_id`; any node that receives the
response (MQTT shared subscription or the WS node) completes it.

An agent can connect again while the server still has unread messages or unanswered requests
from before, as after a firmware reboot. On the Connect record the outstanding requests are
marked superseded: they no longer hold back a new round, which also takes over any transfer
results they were told of, but a late response still completes them. Replies go to the newest
WebSocket connection: connections are numbered as they open, and an older one cannot take the
reply route back while a newer one is open.
