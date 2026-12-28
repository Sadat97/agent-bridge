-- OAuth 2.1 Remote MCP connector support.
-- Authorization codes, client secrets, refresh tokens, and access tokens are
-- stored only as SHA-256 hashes. Raw secrets never persist.

CREATE TABLE oauth_clients (
  client_id           TEXT PRIMARY KEY,
  client_secret_hash  TEXT,
  client_name         TEXT,
  redirect_uris       TEXT[] NOT NULL,
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'none'
                        CHECK (token_endpoint_auth_method IN ('none', 'client_secret_post')),
  created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE oauth_auth_codes (
  code_hash       TEXT PRIMARY KEY,
  client_id       TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  member_id       UUID NOT NULL REFERENCES cloud_members(id) ON DELETE CASCADE,
  group_id        UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  redirect_uri    TEXT NOT NULL,
  code_challenge  TEXT NOT NULL,
  resource        TEXT,
  expires_at      TIMESTAMPTZ NOT NULL,
  used_at         TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX oauth_auth_codes_client ON oauth_auth_codes (client_id);
CREATE INDEX oauth_auth_codes_expires ON oauth_auth_codes (expires_at);

CREATE TABLE oauth_refresh_tokens (
  token_hash  TEXT PRIMARY KEY,
  client_id   TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  member_id   UUID NOT NULL REFERENCES cloud_members(id) ON DELETE CASCADE,
  group_id    UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX oauth_refresh_tokens_member ON oauth_refresh_tokens (member_id);

-- Dedicated MCP access tokens so linking an OAuth client never rotates or
-- invalidates the member's existing /app browser bearer token.
CREATE TABLE oauth_access_tokens (
  token_hash  TEXT PRIMARY KEY,
  client_id   TEXT NOT NULL REFERENCES oauth_clients(client_id) ON DELETE CASCADE,
  member_id   UUID NOT NULL REFERENCES cloud_members(id) ON DELETE CASCADE,
  group_id    UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  expires_at  TIMESTAMPTZ NOT NULL,
  revoked_at  TIMESTAMPTZ,
  created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX oauth_access_tokens_member ON oauth_access_tokens (member_id);
