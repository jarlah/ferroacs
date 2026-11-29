-- Sessions a provider ended by back-channel logout, remembered long enough that a login still
-- being completed cannot bring one back (design/OIDC.md §6). Each row names an IdP session
-- (`sid`) or all of a subject's sessions begun up to `ended_at`; both are stored hashed.
CREATE TABLE oidc_ended_sessions (
    issuer       TEXT NOT NULL,
    sid_hash     TEXT,
    subject_hash TEXT,
    ended_at     TIMESTAMPTZ NOT NULL,      -- `iat` of the logout token, by the IdP's clock
    expires_at   TIMESTAMPTZ NOT NULL,
    CHECK ((sid_hash IS NULL) <> (subject_hash IS NULL))
);
CREATE INDEX ON oidc_ended_sessions (issuer, sid_hash) WHERE sid_hash IS NOT NULL;
CREATE INDEX ON oidc_ended_sessions (issuer, subject_hash) WHERE subject_hash IS NOT NULL;
