-- Tokens issued by a password login (`POST /api/v1/login/token`). Unlike personal API tokens
-- they are revoked by logging out, swept once expired, and refused while OIDC is on.
ALTER TABLE api_tokens ADD COLUMN password_login BOOLEAN NOT NULL DEFAULT false;
