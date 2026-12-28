import { createHmac, randomUUID } from 'node:crypto';
import type { Pool } from '../db.ts';
import type { RelayContext } from '../context.ts';
import { badRequest, notFound } from '../errors.ts';
import { resolveSafeWebhookTarget } from './ssrf.ts';
import { postPinnedWebhook } from './webhook-http.ts';
import type { CloudMember } from './store.ts';
import { loadGroup } from './store.ts';

export const WEBHOOK_EVENTS = ['message.created', 'state.updated', 'member.joined'] as const;
export type WebhookEvent = (typeof WEBHOOK_EVENTS)[number];
export const DEFAULT_WEBHOOK_EVENTS: WebhookEvent[] = ['message.created', 'state.updated'];

const SECRET_MAX = 256;
const ATTEMPTS = 3;
const BACKOFF_MS = [500, 1500];
const ATTEMPT_TIMEOUT_MS = 5000;
const ERROR_MAX = 500;

export interface CloudWebhookRow {
  member_id: string;
  group_id: string;
  url: string;
  secret: string | null;
  events: string[];
  created_at: Date;
  updated_at: Date;
  last_delivered_at: Date | null;
  last_error: string | null;
}

export interface WebhookPublic {
  url: string;
  events: string[];
  has_secret: boolean;
  updated_at: string;
  last_delivered_at: string | null;
  last_error: string | null;
}

export interface WebhookJob {
  event: WebhookEvent;
  groupId: string;
  actorMemberId: string | null;
  data: Record<string, unknown>;
}

export function parseWebhookEvents(value: unknown, fallback: WebhookEvent[] = DEFAULT_WEBHOOK_EVENTS): WebhookEvent[] {
  if (value === undefined || value === null) return [...fallback];
  if (!Array.isArray(value) || value.length === 0) {
    throw badRequest('invalid_webhook', 'events must be a non-empty array');
  }
  const events: WebhookEvent[] = [];
  for (const item of value) {
    if (typeof item !== 'string' || !(WEBHOOK_EVENTS as readonly string[]).includes(item)) {
      throw badRequest('invalid_webhook', 'events may only include message.created, state.updated, and member.joined');
    }
    if (!events.includes(item as WebhookEvent)) events.push(item as WebhookEvent);
  }
  return events;
}

export function parseWebhookSecret(value: unknown): string | null | undefined {
  if (value === undefined) return undefined;
  if (value === null || value === '') return null;
  if (typeof value !== 'string') throw badRequest('invalid_webhook', 'secret must be a string');
  if (value.length > SECRET_MAX) throw badRequest('invalid_webhook', `secret must be at most ${SECRET_MAX} characters`);
  return value;
}

function serializeWebhook(row: CloudWebhookRow): WebhookPublic {
  return {
    url: row.url,
    events: row.events,
    has_secret: Boolean(row.secret),
    updated_at: row.updated_at.toISOString(),
    last_delivered_at: row.last_delivered_at ? row.last_delivered_at.toISOString() : null,
    last_error: row.last_error,
  };
}

export async function upsertWebhook(
  ctx: RelayContext,
  member: CloudMember,
  input: { url: unknown; secret?: unknown; events?: unknown },
): Promise<{ url: string; events: string[]; has_secret: boolean; updated_at: string }> {
  const { url } = await resolveSafeWebhookTarget(input.url, { allowInsecureWebhooks: ctx.allowInsecureWebhooks });
  const secret = parseWebhookSecret(input.secret);
  const existing = await ctx.pool.query<{ events: string[] }>(
    'SELECT events FROM cloud_webhooks WHERE member_id = $1 AND group_id = $2',
    [member.id, member.groupId],
  );
  const events = parseWebhookEvents(
    input.events,
    existing.rows[0] ? (existing.rows[0].events as WebhookEvent[]) : DEFAULT_WEBHOOK_EVENTS,
  );
  const secretProvided = input.secret !== undefined;

  const { rows } = await ctx.pool.query<CloudWebhookRow>(
    `INSERT INTO cloud_webhooks (member_id, group_id, url, secret, events, updated_at)
     VALUES ($1, $2, $3, $4, $5, now())
     ON CONFLICT (member_id) DO UPDATE SET
       group_id = EXCLUDED.group_id,
       url = EXCLUDED.url,
       secret = CASE WHEN $6 THEN EXCLUDED.secret ELSE cloud_webhooks.secret END,
       events = EXCLUDED.events,
       updated_at = now()
     RETURNING member_id, group_id, url, secret, events, created_at, updated_at, last_delivered_at, last_error`,
    [member.id, member.groupId, url.toString(), secretProvided ? secret : null, events, secretProvided],
  );
  const row = rows[0]!;
  return {
    url: row.url,
    events: row.events,
    has_secret: Boolean(row.secret),
    updated_at: row.updated_at.toISOString(),
  };
}

export async function getWebhook(pool: Pool, member: CloudMember): Promise<WebhookPublic> {
  const { rows } = await pool.query<CloudWebhookRow>(
    `SELECT member_id, group_id, url, secret, events, created_at, updated_at, last_delivered_at, last_error
       FROM cloud_webhooks WHERE member_id = $1 AND group_id = $2`,
    [member.id, member.groupId],
  );
  const row = rows[0];
  if (!row) throw notFound('webhook not found');
  return serializeWebhook(row);
}

export async function deleteWebhook(pool: Pool, member: CloudMember): Promise<void> {
  const { rowCount } = await pool.query('DELETE FROM cloud_webhooks WHERE member_id = $1 AND group_id = $2', [
    member.id,
    member.groupId,
  ]);
  if (!rowCount) throw notFound('webhook not found');
}

const inflight = new Set<Promise<void>>();

export function scheduleCloudWebhooks(ctx: RelayContext, job: WebhookJob): void {
  const task = new Promise<void>((resolve) => {
    setImmediate(() => {
      void deliverGroupWebhooks(ctx, job)
        .catch(() => {})
        .finally(resolve);
    });
  });
  inflight.add(task);
  void task.finally(() => inflight.delete(task));
}

/** Test helper: wait until scheduled webhook deliveries finish. */
export async function flushCloudWebhooks(): Promise<void> {
  while (inflight.size > 0) {
    await Promise.allSettled([...inflight]);
  }
}

async function deliverGroupWebhooks(ctx: RelayContext, job: WebhookJob): Promise<void> {
  const group = await loadGroup(ctx.pool, job.groupId);
  if (!group) return;

  const now = ctx.now();
  const { rows } = await ctx.pool.query<
    CloudWebhookRow & { revoked_at: Date | null; expires_at: Date }
  >(
    `SELECT w.member_id, w.group_id, w.url, w.secret, w.events, w.created_at, w.updated_at, w.last_delivered_at, w.last_error,
            m.revoked_at, m.expires_at
       FROM cloud_webhooks w
       JOIN cloud_members m ON m.id = w.member_id
      WHERE w.group_id = $1`,
    [job.groupId],
  );

  const timestamp = now.toISOString();
  const payload = {
    event: job.event,
    group_id: job.groupId,
    group_title: group.title,
    timestamp,
    data: job.data,
  };
  const rawBody = JSON.stringify(payload);

  await Promise.allSettled(
    rows.map(async (row) => {
      if (job.actorMemberId && row.member_id === job.actorMemberId) return;
      if (row.revoked_at) return;
      if (row.expires_at.getTime() <= now.getTime()) return;
      if (!row.events.includes(job.event)) return;
      await deliverOne(ctx, row, job.event, rawBody);
    }),
  );
}

async function recordDeliverySuccess(ctx: RelayContext, memberId: string): Promise<void> {
  try {
    await ctx.pool.query(
      `UPDATE cloud_webhooks SET last_delivered_at = now(), last_error = NULL WHERE member_id = $1`,
      [memberId],
    );
  } catch {
    // The POST already succeeded; never retry because bookkeeping failed.
  }
}

async function recordDeliveryFailure(ctx: RelayContext, memberId: string, lastError: string): Promise<void> {
  try {
    await ctx.pool.query(`UPDATE cloud_webhooks SET last_error = $2 WHERE member_id = $1`, [
      memberId,
      lastError.slice(0, ERROR_MAX),
    ]);
  } catch {
    // Status write failures must not crash the worker or trigger another POST.
  }
}

async function deliverOne(ctx: RelayContext, row: CloudWebhookRow, event: WebhookEvent, rawBody: string): Promise<void> {
  const deliveryId = randomUUID();
  let lastError = 'delivery failed';

  for (let attempt = 1; attempt <= ATTEMPTS; attempt++) {
    try {
      const target = await resolveSafeWebhookTarget(row.url, { allowInsecureWebhooks: ctx.allowInsecureWebhooks });
      const headers: Record<string, string> = {
        'content-type': 'application/json',
        'x-agent-bridge-event': event,
        'x-agent-bridge-delivery': deliveryId,
      };
      if (row.secret) {
        const digest = createHmac('sha256', row.secret).update(rawBody).digest('hex');
        headers['x-agent-bridge-signature'] = `sha256=${digest}`;
        headers['x-hub-signature-256'] = `sha256=${digest}`;
        const unixSeconds = Math.floor(Date.now() / 1000);
        const v1 = createHmac('sha256', row.secret).update(`${unixSeconds}.${rawBody}`).digest('hex');
        headers['x-agent-bridge-signature-v1'] = `t=${unixSeconds},v1=${v1}`;
      }
      const response = await postPinnedWebhook(
        target.url,
        target.address,
        target.family,
        headers,
        rawBody,
        ATTEMPT_TIMEOUT_MS,
      );
      if (response.status >= 200 && response.status < 300) {
        await recordDeliverySuccess(ctx, row.member_id);
        return;
      }
      lastError = `http ${response.status}`;
      const retryable = response.status === 429 || response.status >= 500;
      if (!retryable || attempt === ATTEMPTS) break;
    } catch (err) {
      lastError = err instanceof Error ? err.message : 'delivery failed';
      if (attempt === ATTEMPTS) break;
    }
    const wait = BACKOFF_MS[attempt - 1] ?? 1500;
    await new Promise((resolve) => setTimeout(resolve, wait));
  }

  await recordDeliveryFailure(ctx, row.member_id, lastError);
}

export function messageCreatedData(message: {
  id: number;
  sender_handle: string;
  sender_agent: string | null;
  kind: string;
  body: string;
  payload: unknown;
  created_at: string;
}): Record<string, unknown> {
  return {
    message_id: message.id,
    sender_handle: message.sender_handle,
    sender_agent: message.sender_agent,
    kind: message.kind,
    body: message.body,
    payload: message.payload,
    created_at: message.created_at,
  };
}

export function notifyMessageCreated(
  ctx: RelayContext,
  groupId: string,
  actorMemberId: string | null,
  message: {
    id: number;
    sender_handle: string;
    sender_agent: string | null;
    kind: string;
    body: string;
    payload: unknown;
    created_at: string;
  },
): void {
  scheduleCloudWebhooks(ctx, {
    event: 'message.created',
    groupId,
    actorMemberId,
    data: messageCreatedData(message),
  });
}

export function notifyStateUpdated(
  ctx: RelayContext,
  member: CloudMember,
  input: { state_version: number; summary: string | null; state: unknown },
): void {
  scheduleCloudWebhooks(ctx, {
    event: 'state.updated',
    groupId: member.groupId,
    actorMemberId: member.id,
    data: {
      state_version: input.state_version,
      updated_by_handle: member.handle,
      summary: input.summary,
      state: input.state,
    },
  });
}

export function notifyMemberJoined(
  ctx: RelayContext,
  groupId: string,
  member: { id: string; handle: string },
  createdAt: string,
  message: {
    id: number;
    sender_handle: string;
    sender_agent: string | null;
    kind: string;
    body: string;
    payload: unknown;
    created_at: string;
  },
): void {
  scheduleCloudWebhooks(ctx, {
    event: 'member.joined',
    groupId,
    actorMemberId: member.id,
    data: {
      member_id: member.id,
      handle: member.handle,
      created_at: createdAt,
    },
  });
  notifyMessageCreated(ctx, groupId, member.id, message);
}
