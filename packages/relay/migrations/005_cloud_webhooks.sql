-- Per-member outbound webhooks for Cloud Mode groups.
-- Secrets are stored so the relay can HMAC-sign deliveries; API responses never return them.

CREATE TABLE cloud_webhooks (
  member_id          UUID PRIMARY KEY REFERENCES cloud_members(id) ON DELETE CASCADE,
  group_id           UUID NOT NULL REFERENCES cloud_groups(id) ON DELETE CASCADE,
  url                TEXT NOT NULL,
  secret             TEXT,
  events             TEXT[] NOT NULL DEFAULT ARRAY['message.created', 'state.updated'],
  created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_delivered_at  TIMESTAMPTZ,
  last_error         TEXT
);

CREATE INDEX cloud_webhooks_group ON cloud_webhooks (group_id);
