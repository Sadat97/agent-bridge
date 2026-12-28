-- Cloud Mode: server-hosted groups for zero-local-setup collaboration.
-- Messages and shared state are plaintext on the relay (HTTPS in transit).
-- This is a separate trust boundary from MLS topics, which store only ciphertext.
-- Bearer tokens and invite codes are stored as SHA-256 hashes; raw secrets never persist.

CREATE TABLE cloud_groups (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  slug               TEXT UNIQUE NOT NULL,
  title              TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 80),
  created_by_handle  TEXT NOT NULL,
  state_json         JSONB NOT NULL DEFAULT '{}'::jsonb,
  state_version      INT NOT NULL DEFAULT 0,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE cloud_members (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  group_id           UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  handle             TEXT NOT NULL CHECK (handle ~ '^[a-z0-9][a-z0-9_-]{1,31}$'),
  role               TEXT NOT NULL CHECK (role IN ('owner', 'member')),
  token_hash         TEXT UNIQUE NOT NULL,
  expires_at         TIMESTAMPTZ NOT NULL,
  revoked_at         TIMESTAMPTZ,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (group_id, handle)
);
CREATE INDEX cloud_members_group ON cloud_members (group_id);

CREATE TABLE cloud_invites (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  code_hash              TEXT UNIQUE NOT NULL,
  code_prefix            TEXT NOT NULL,
  group_id               UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  created_by_member_id   UUID NOT NULL REFERENCES cloud_members(id) ON DELETE CASCADE,
  max_uses               INT CHECK (max_uses IS NULL OR max_uses > 0),
  uses_count             INT NOT NULL DEFAULT 0 CHECK (uses_count >= 0),
  expires_at             TIMESTAMPTZ,
  revoked_at             TIMESTAMPTZ,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cloud_invites_group ON cloud_invites (group_id);

CREATE TABLE cloud_messages (
  id                 BIGSERIAL PRIMARY KEY,
  group_id           UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  member_id          UUID REFERENCES cloud_members(id) ON DELETE SET NULL,
  sender_handle      TEXT NOT NULL,
  sender_agent       TEXT,
  kind               TEXT NOT NULL CHECK (kind IN ('update', 'question', 'request', 'answer', 'system')),
  body               TEXT NOT NULL CHECK (char_length(body) BETWEEN 1 AND 4000),
  payload            JSONB,
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX cloud_messages_group_id ON cloud_messages (group_id, id);
