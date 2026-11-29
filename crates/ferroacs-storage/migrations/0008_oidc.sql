-- OIDC login (ADR-0018, design/OIDC.md §3).

-- Users who sign in through an IdP have no password; password login treats NULL as a mismatch.
ALTER TABLE users ALTER COLUMN password_hash DROP NOT NULL;
ALTER TABLE users
    ADD COLUMN oidc_issuer  TEXT,                   -- `iss` the subject belongs to
    ADD COLUMN oidc_subject TEXT,                   -- value of claims.subject
    ADD CONSTRAINT users_oidc_identity UNIQUE (oidc_issuer, oidc_subject),
    ADD CONSTRAINT users_oidc_pair CHECK ((oidc_issuer IS NULL) = (oidc_subject IS NULL));

ALTER TABLE ui_sessions
    ADD COLUMN oidc_issuer   TEXT,          -- provider of this session (logout, back-channel)
    ADD COLUMN oidc_sid      TEXT,          -- IdP session id, for back-channel logout
    ADD COLUMN oidc_subject  TEXT,          -- raw `sub` of the ID token
    ADD COLUMN id_token      TEXT,          -- for id_token_hint on RP-initiated logout
    ADD COLUMN last_seen_at  TIMESTAMPTZ;   -- for the sessions list; updated at most every 5 min
CREATE INDEX ON ui_sessions (oidc_issuer, oidc_sid) WHERE oidc_sid IS NOT NULL;

-- Pending authorization requests. Nodes are stateless (ADR-0001), so the callback may hit
-- another node than the one that started the login.
CREATE TABLE oidc_login_states (
    state_hash    TEXT PRIMARY KEY,
    provider_id   TEXT NOT NULL,            -- provider the flow started with (mix-up protection)
    browser_hash  TEXT NOT NULL,            -- binds the flow to the browser that started it
    nonce         TEXT NOT NULL,
    pkce_verifier TEXT NOT NULL,
    return_to     TEXT NOT NULL,            -- relative path only
    expires_at    TIMESTAMPTZ NOT NULL
);

-- Replay protection for back-channel logout tokens. `jti` is only unique per issuer.
CREATE TABLE oidc_seen_jti (
    issuer     TEXT NOT NULL,
    jti        TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (issuer, jti)
);
