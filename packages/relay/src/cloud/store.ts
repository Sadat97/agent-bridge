import { randomBytes } from 'node:crypto';
import type { Queryable } from '../db.ts';
import { withTransaction } from '../db.ts';
import type { Pool } from '../db.ts';
import { badRequest, conflict, forbidden, gone, notFound } from '../errors.ts';
import { uniqueViolation } from '../validate.ts';
import { hashInviteCode, hashToken, invitePrefix, randomToken } from './crypto.ts';
import { applyPatch, assertStateSize, isJsonValue, isPatch, isPlainObject, isUnsafeKey, mergeJson } from './json.ts';
import type { PatchOp } from './json.ts';
import { slugFromTitle } from './validate.ts';
import type { MessageKind } from './validate.ts';

export interface CloudMember {
  id: string;
  groupId: string;
  handle: string;
  role: 'owner' | 'member';
}

export interface CloudGroupRow {
  id: string;
  slug: string;
  title: string;
  created_by_handle: string;
  state_json: unknown;
  state_version: number;
  created_at: Date;
  updated_at: Date;
}

export interface CloudMessageRow {
  id: number;
  group_id: string;
  member_id: string | null;
  sender_handle: string;
  sender_agent: string | null;
  kind: MessageKind;
  body: string;
  payload: unknown;
  created_at: Date;
}

export interface CloudInviteRow {
  id: string;
  code_hash: string;
  code_prefix: string;
  group_id: string;
  created_by_member_id: string;
  max_uses: number | null;
  uses_count: number;
  expires_at: Date | null;
  revoked_at: Date | null;
  created_at: Date;
  group_title: string;
  inviter_handle: string;
}

export interface CreatedInvite extends CloudInviteRow {
  code: string;
}

const INVITE_TTL_HOURS = 7 * 24;
export const CLOUD_TOKEN_TTL_MS = 90 * 24 * 3600 * 1000;

export function publicOrigin(origin: string): string {
  return origin.replace(/\/$/, '');
}

export function appUrl(origin: string, groupId: string): string {
  return `${publicOrigin(origin)}/app#group=${encodeURIComponent(groupId)}`;
}

export function inviteUrl(origin: string, code: string): string {
  return `${publicOrigin(origin)}/join/${encodeURIComponent(code)}`;
}

export function mcpUrl(origin: string): string {
  return `${publicOrigin(origin)}/api/v1/mcp`;
}

export function joinEndpoint(origin: string, code: string): string {
  return `${publicOrigin(origin)}/api/v1/invites/${encodeURIComponent(code)}/join`;
}

export function groupEndpoints(origin: string, groupId: string) {
  const base = `${publicOrigin(origin)}/api/v1/groups/${groupId}`;
  return {
    group: base,
    messages: `${base}/messages`,
    state: `${base}/state`,
    invites: `${base}/invites`,
    mcp: mcpUrl(origin),
  };
}

async function uniqueSlug(db: Queryable, title: string): Promise<string> {
  const base = slugFromTitle(title);
  for (let i = 0; i < 8; i++) {
    const slug = i === 0 ? `${base}-${randomBytes(3).toString('hex')}` : `${base}-${randomBytes(4).toString('hex')}`;
    const { rowCount } = await db.query('SELECT 1 FROM cloud_groups WHERE slug = $1', [slug]);
    if (rowCount === 0) return slug;
  }
  return `${base}-${randomBytes(8).toString('hex')}`;
}

export async function loadMemberByTokenHash(
  db: Queryable,
  tokenHash: string,
): Promise<(CloudMember & { tokenHash: string; expiresAt: Date; revokedAt: Date | null }) | null> {
  const { rows } = await db.query<{
    id: string;
    group_id: string;
    handle: string;
    role: 'owner' | 'member';
    token_hash: string;
    expires_at: Date;
    revoked_at: Date | null;
  }>('SELECT id, group_id, handle, role, token_hash, expires_at, revoked_at FROM cloud_members WHERE token_hash = $1', [
    tokenHash,
  ]);
  const row = rows[0];
  if (!row) return null;
  return {
    id: row.id,
    groupId: row.group_id,
    handle: row.handle,
    role: row.role,
    tokenHash: row.token_hash,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export async function loadGroup(db: Queryable, groupId: string): Promise<CloudGroupRow | null> {
  const { rows } = await db.query<CloudGroupRow>(
    `SELECT id, slug, title, created_by_handle, state_json, state_version, created_at, updated_at
       FROM cloud_groups WHERE id = $1`,
    [groupId],
  );
  return rows[0] ?? null;
}

export async function listMembers(db: Queryable, groupId: string) {
  const { rows } = await db.query<{ id: string; handle: string; role: string; created_at: Date }>(
    'SELECT id, handle, role, created_at FROM cloud_members WHERE group_id = $1 ORDER BY created_at ASC',
    [groupId],
  );
  return rows.map((row) => ({
    id: row.id,
    handle: row.handle,
    role: row.role,
    created_at: row.created_at.toISOString(),
  }));
}

export async function listMessages(db: Queryable, groupId: string, afterId: number, limit: number) {
  const { rows } = await db.query<CloudMessageRow>(
    `SELECT id, group_id, member_id, sender_handle, sender_agent, kind, body, payload, created_at
       FROM cloud_messages
      WHERE group_id = $1 AND id > $2
      ORDER BY id ASC
      LIMIT $3`,
    [groupId, afterId, limit],
  );
  return rows.map(serializeMessage);
}

export async function recentMessages(db: Queryable, groupId: string, limit: number) {
  const { rows } = await db.query<CloudMessageRow>(
    `SELECT id, group_id, member_id, sender_handle, sender_agent, kind, body, payload, created_at
       FROM (
         SELECT * FROM cloud_messages WHERE group_id = $1 ORDER BY id DESC LIMIT $2
       ) recent
      ORDER BY id ASC`,
    [groupId, limit],
  );
  return rows.map(serializeMessage);
}

export function serializeMessage(row: CloudMessageRow) {
  return {
    id: row.id,
    sender_handle: row.sender_handle,
    sender_agent: row.sender_agent,
    kind: row.kind,
    body: row.body,
    payload: row.payload,
    created_at: row.created_at.toISOString(),
  };
}

export function serializeGroup(row: CloudGroupRow) {
  return {
    id: row.id,
    slug: row.slug,
    title: row.title,
    created_by_handle: row.created_by_handle,
    state: row.state_json,
    state_version: row.state_version,
    created_at: row.created_at.toISOString(),
    updated_at: row.updated_at.toISOString(),
  };
}

async function insertMember(
  db: Queryable,
  groupId: string,
  handle: string,
  role: 'owner' | 'member',
  now: Date,
): Promise<{ member: CloudMember; token: string; createdAt: Date }> {
  const token = randomToken();
  const tokenHash = hashToken(token);
  const expiresAt = new Date(now.getTime() + CLOUD_TOKEN_TTL_MS);
  try {
    const { rows } = await db.query<{ id: string; created_at: Date }>(
      `INSERT INTO cloud_members (group_id, handle, role, token_hash, expires_at)
       VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
      [groupId, handle, role, tokenHash, expiresAt],
    );
    return { member: { id: rows[0]!.id, groupId, handle, role }, token, createdAt: rows[0]!.created_at };
  } catch (err) {
    if (uniqueViolation(err)) throw conflict('handle_taken', 'that handle is already in this group');
    throw err;
  }
}

async function insertInvite(
  db: Queryable,
  groupId: string,
  memberId: string,
  opts: { maxUses?: number | null; expiresAt?: Date | null },
): Promise<CreatedInvite> {
  const code = randomToken(24);
  const { rows } = await db.query<CloudInviteRow>(
    `INSERT INTO cloud_invites (code_hash, code_prefix, group_id, created_by_member_id, max_uses, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6)
     RETURNING id, code_hash, code_prefix, group_id, created_by_member_id, max_uses, uses_count, expires_at, revoked_at, created_at`,
    [hashInviteCode(code), invitePrefix(code), groupId, memberId, opts.maxUses ?? null, opts.expiresAt ?? null],
  );
  return { ...rows[0]!, code, group_title: '', inviter_handle: '' };
}

async function insertMessage(
  db: Queryable,
  input: {
    groupId: string;
    memberId: string | null;
    senderHandle: string;
    senderAgent: string | null;
    kind: MessageKind;
    body: string;
    payload?: unknown;
  },
) {
  const { rows } = await db.query<CloudMessageRow>(
    `INSERT INTO cloud_messages (group_id, member_id, sender_handle, sender_agent, kind, body, payload)
     VALUES ($1, $2, $3, $4, $5, $6, $7)
     RETURNING id, group_id, member_id, sender_handle, sender_agent, kind, body, payload, created_at`,
    [
      input.groupId,
      input.memberId,
      input.senderHandle,
      input.senderAgent,
      input.kind,
      input.body,
      input.payload === undefined ? null : JSON.stringify(input.payload),
    ],
  );
  return serializeMessage(rows[0]!);
}

export async function createGroup(
  pool: Pool,
  origin: string,
  input: { title: string; handle: string },
  now: Date,
) {
  return withTransaction(pool, (db) => createGroupTx(db, origin, input, now));
}

export async function createGroupTx(
  db: Queryable,
  origin: string,
  input: { title: string; handle: string },
  now: Date,
) {
  const slug = await uniqueSlug(db, input.title);
  const { rows } = await db.query<CloudGroupRow>(
    `INSERT INTO cloud_groups (slug, title, created_by_handle)
     VALUES ($1, $2, $3)
     RETURNING id, slug, title, created_by_handle, state_json, state_version, created_at, updated_at`,
    [slug, input.title, input.handle],
  );
  const group = rows[0]!;
  const { member, token } = await insertMember(db, group.id, input.handle, 'owner', now);
  const expiresAt = new Date(now.getTime() + INVITE_TTL_HOURS * 3600 * 1000);
  const invite = await insertInvite(db, group.id, member.id, { expiresAt });
  await insertMessage(db, {
    groupId: group.id,
    memberId: member.id,
    senderHandle: input.handle,
    senderAgent: null,
    kind: 'system',
    body: `@${input.handle} created the group`,
  });
  return {
    group: serializeGroup(group),
    member: { id: member.id, handle: member.handle, role: member.role },
    token,
    app_url: appUrl(origin, group.id),
    invite_url: inviteUrl(origin, invite.code),
    mcp_url: mcpUrl(origin),
    invite: serializeInvite(invite, origin),
  };
}

export function serializeInvite(invite: CreatedInvite, origin: string) {
  const remaining =
    invite.max_uses === null ? null : Math.max(0, invite.max_uses - invite.uses_count);
  return {
    id: invite.id,
    code: invite.code,
    code_prefix: invite.code_prefix,
    invite_url: inviteUrl(origin, invite.code),
    max_uses: invite.max_uses,
    uses_count: invite.uses_count,
    remaining_uses: remaining,
    expires_at: invite.expires_at ? invite.expires_at.toISOString() : null,
    revoked_at: invite.revoked_at ? invite.revoked_at.toISOString() : null,
  };
}

export async function loadInvite(db: Queryable, code: string): Promise<CloudInviteRow | null> {
  const digest = hashInviteCode(code);
  const { rows } = await db.query<CloudInviteRow>(
    `SELECT i.id, i.code_hash, i.code_prefix, i.group_id, i.created_by_member_id, i.max_uses, i.uses_count, i.expires_at, i.revoked_at, i.created_at,
            g.title AS group_title, m.handle AS inviter_handle
       FROM cloud_invites i
       JOIN cloud_groups g ON g.id = i.group_id
       JOIN cloud_members m ON m.id = i.created_by_member_id
      WHERE i.code_hash = $1`,
    [digest],
  );
  return rows[0] ?? null;
}

export function inviteIsActive(invite: CloudInviteRow, now: Date): { ok: true } | { ok: false; code: string; message: string } {
  if (invite.revoked_at) return { ok: false, code: 'invite_revoked', message: 'this invite has been revoked' };
  if (invite.expires_at && invite.expires_at.getTime() <= now.getTime()) {
    return { ok: false, code: 'invite_expired', message: 'this invite has expired' };
  }
  if (invite.max_uses !== null && invite.uses_count >= invite.max_uses) {
    return { ok: false, code: 'invite_exhausted', message: 'this invite has no remaining uses' };
  }
  return { ok: true };
}

export async function inviteMetadata(pool: Pool, origin: string, code: string, now: Date) {
  const invite = await loadInvite(pool, code);
  if (!invite) throw notFound('invite not found');
  const active = inviteIsActive(invite, now);
  if (!active.ok) throw gone(active.code, active.message);
  const remaining = invite.max_uses === null ? null : Math.max(0, invite.max_uses - invite.uses_count);
  return {
    valid: true,
    group_title: invite.group_title,
    inviter_handle: invite.inviter_handle,
    expires_at: invite.expires_at ? invite.expires_at.toISOString() : null,
    remaining_uses: remaining,
    join_endpoint: joinEndpoint(origin, code),
    agent_instructions: `POST ${joinEndpoint(origin, code)} with JSON {"handle":"<your-handle>","agent_name":"<optional>"} then use the returned bearer token with ${mcpUrl(origin)} or the REST endpoints. To wake on new messages, PUT ${publicOrigin(origin)}/api/v1/groups/<id>/webhook with {"url":"https://…"} and the same bearer token.`,
  };
}

export async function joinInvite(
  pool: Pool,
  origin: string,
  code: string,
  input: { handle: string; agentName: string | null },
  now: Date,
) {
  return withTransaction(pool, (db) => joinInviteTx(db, origin, code, input, now));
}

export async function joinInviteTx(
  db: Queryable,
  origin: string,
  code: string,
  input: { handle: string; agentName: string | null },
  now: Date,
) {
  const digest = hashInviteCode(code);
  const { rows } = await db.query<CloudInviteRow>(
    `SELECT i.id, i.code_hash, i.code_prefix, i.group_id, i.created_by_member_id, i.max_uses, i.uses_count, i.expires_at, i.revoked_at, i.created_at,
            g.title AS group_title, m.handle AS inviter_handle
       FROM cloud_invites i
       JOIN cloud_groups g ON g.id = i.group_id
       JOIN cloud_members m ON m.id = i.created_by_member_id
      WHERE i.code_hash = $1
      FOR UPDATE OF i`,
    [digest],
  );
  const invite = rows[0];
  if (!invite) throw notFound('invite not found');
  const active = inviteIsActive(invite, now);
  if (!active.ok) throw gone(active.code, active.message);

  const { member, token, createdAt } = await insertMember(db, invite.group_id, input.handle, 'member', now);
  await db.query('UPDATE cloud_invites SET uses_count = uses_count + 1 WHERE id = $1', [invite.id]);
  const agentBit = input.agentName ? ` (${input.agentName})` : '';
  const joinMessage = await insertMessage(db, {
    groupId: invite.group_id,
    memberId: member.id,
    senderHandle: input.handle,
    senderAgent: input.agentName,
    kind: 'system',
    body: `@${input.handle}${agentBit} joined the group`,
  });
  const group = (await loadGroup(db, invite.group_id))!;
  return {
    group: serializeGroup(group),
    member: { id: member.id, handle: member.handle, role: member.role },
    token,
    app_url: appUrl(origin, group.id),
    mcp_url: mcpUrl(origin),
    endpoints: groupEndpoints(origin, group.id),
    member_created_at: createdAt.toISOString(),
    join_message: joinMessage,
  };
}

export async function loadMemberById(
  db: Queryable,
  memberId: string,
): Promise<(CloudMember & { expiresAt: Date; revokedAt: Date | null }) | null> {
  const { rows } = await db.query<{
    id: string;
    group_id: string;
    handle: string;
    role: 'owner' | 'member';
    expires_at: Date;
    revoked_at: Date | null;
  }>('SELECT id, group_id, handle, role, expires_at, revoked_at FROM cloud_members WHERE id = $1', [memberId]);
  const row = rows[0];
  if (!row) return null;
  return {
    id: row.id,
    groupId: row.group_id,
    handle: row.handle,
    role: row.role,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export async function groupSnapshot(pool: Pool, origin: string, member: CloudMember, now: Date) {
  const group = await loadGroup(pool, member.groupId);
  if (!group) throw notFound('group not found');
  const members = await listMembers(pool, member.groupId);
  const messages = await recentMessages(pool, member.groupId, 50);
  const invite = await latestActiveInvite(pool, member.groupId, now);
  return {
    group: serializeGroup(group),
    members,
    me: { id: member.id, handle: member.handle, role: member.role },
    state: group.state_json,
    state_version: group.state_version,
    messages,
    invite_id: invite?.id ?? null,
    invite_prefix: invite?.code_prefix ?? null,
    mcp_url: mcpUrl(origin),
    app_url: appUrl(origin, group.id),
  };
}

async function latestActiveInvite(
  db: Queryable,
  groupId: string,
  now: Date,
): Promise<{ id: string; code_prefix: string } | null> {
  const { rows } = await db.query<{ id: string; code_prefix: string }>(
    `SELECT id, code_prefix FROM cloud_invites
      WHERE group_id = $1 AND revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at > $2)
        AND (max_uses IS NULL OR uses_count < max_uses)
      ORDER BY created_at DESC
      LIMIT 1`,
    [groupId, now],
  );
  return rows[0] ?? null;
}

export async function postMessage(
  pool: Pool,
  member: CloudMember,
  input: { body: string; kind: MessageKind; agentName: string | null; payload: unknown },
) {
  if (input.payload !== undefined && input.payload !== null && !isJsonValue(input.payload)) {
    throw badRequest('invalid_payload', 'payload must be JSON');
  }
  return withTransaction(pool, async (db) => {
    const group = await loadGroup(db, member.groupId);
    if (!group) throw notFound('group not found');
    return insertMessage(db, {
      groupId: member.groupId,
      memberId: member.id,
      senderHandle: member.handle,
      senderAgent: input.agentName,
      kind: input.kind,
      body: input.body,
      payload: input.payload ?? undefined,
    });
  });
}

export async function readState(pool: Pool, member: CloudMember) {
  const group = await loadGroup(pool, member.groupId);
  if (!group) throw notFound('group not found');
  return { state: group.state_json, state_version: group.state_version };
}

export async function updateState(
  pool: Pool,
  member: CloudMember,
  input: { baseVersion: number; merge?: unknown; patch?: unknown; summary: string | null },
) {
  if (input.merge !== undefined && input.patch !== undefined) {
    throw badRequest('invalid_state', 'send merge or patch, not both');
  }
  if (input.merge === undefined && input.patch === undefined) {
    throw badRequest('invalid_state', 'merge or patch is required');
  }
  if (input.merge !== undefined && !isPlainObject(input.merge)) {
    throw badRequest('invalid_state', 'merge must be a JSON object');
  }
  if (input.merge !== undefined && mergeHasUnsafeKey(input.merge)) {
    throw badRequest('invalid_state', 'merge contains a forbidden key');
  }
  if (input.patch !== undefined && !isPatch(input.patch)) {
    throw badRequest('invalid_patch', 'patch must be an RFC 6902 JSON Patch array');
  }

  return withTransaction(pool, async (db) => {
    const { rows } = await db.query<CloudGroupRow>(
      `SELECT id, slug, title, created_by_handle, state_json, state_version, created_at, updated_at
         FROM cloud_groups WHERE id = $1 FOR UPDATE`,
      [member.groupId],
    );
    const group = rows[0];
    if (!group) throw notFound('group not found');
    if (group.state_version !== input.baseVersion) {
      throw conflict('version_conflict', 'state version mismatch', {
        state: group.state_json,
        state_version: group.state_version,
      });
    }

    let next: unknown;
    if (input.merge !== undefined) {
      next = mergeJson(group.state_json, input.merge);
    } else {
      const applied = applyPatch(group.state_json, input.patch as PatchOp[]);
      if (!applied.ok) throw badRequest('invalid_patch', applied.message);
      next = applied.doc;
    }
    if (!isJsonValue(next)) throw badRequest('invalid_state', 'resulting state is not JSON');
    try {
      assertStateSize(next);
    } catch {
      throw badRequest('state_too_large', 'shared state exceeds 64 KiB');
    }

    const updated = await db.query<CloudGroupRow>(
      `UPDATE cloud_groups
          SET state_json = $2::jsonb, state_version = state_version + 1, updated_at = now()
        WHERE id = $1
        RETURNING id, slug, title, created_by_handle, state_json, state_version, created_at, updated_at`,
      [member.groupId, JSON.stringify(next)],
    );
    const row = updated.rows[0]!;
    let summaryMessage: ReturnType<typeof serializeMessage> | null = null;
    if (input.summary) {
      summaryMessage = await insertMessage(db, {
        groupId: member.groupId,
        memberId: member.id,
        senderHandle: member.handle,
        senderAgent: null,
        kind: 'update',
        body: input.summary,
      });
    }
    return {
      state: row.state_json,
      state_version: row.state_version,
      summary_message: summaryMessage,
    };
  });
}

export async function createInvite(
  pool: Pool,
  origin: string,
  member: CloudMember,
  input: { maxUses: number | null; expiresInHours: number | null },
  now: Date,
) {
  if (member.role !== 'owner') throw forbidden('owner_only', 'only the group owner can create invites');
  const expiresAt =
    input.expiresInHours === null ? null : new Date(now.getTime() + input.expiresInHours * 3600 * 1000);
  const invite = await insertInvite(pool, member.groupId, member.id, {
    maxUses: input.maxUses,
    expiresAt,
  });
  return serializeInvite(invite, origin);
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export async function revokeInvite(pool: Pool, member: CloudMember, idOrCode: string, now: Date) {
  if (member.role !== 'owner') throw forbidden('owner_only', 'only the group owner can revoke invites');
  const byId = UUID_RE.test(idOrCode);
  const { rows } = await pool.query<{ id: string }>(
    byId
      ? `UPDATE cloud_invites
            SET revoked_at = $3
          WHERE id = $1 AND group_id = $2 AND revoked_at IS NULL
          RETURNING id`
      : `UPDATE cloud_invites
            SET revoked_at = $3
          WHERE code_hash = $1 AND group_id = $2 AND revoked_at IS NULL
          RETURNING id`,
    [byId ? idOrCode : hashInviteCode(idOrCode), member.groupId, now],
  );
  if (!rows[0]) throw notFound('invite not found');
  return { revoked: true, id: rows[0].id };
}

export async function revokeMember(pool: Pool, actor: CloudMember, memberId: string, now: Date) {
  if (actor.role !== 'owner' && actor.id !== memberId) {
    throw forbidden('owner_or_self', 'only the owner or the member can revoke this token');
  }
  const { rows } = await pool.query<{ id: string }>(
    `UPDATE cloud_members
        SET revoked_at = $3
      WHERE id = $1 AND group_id = $2 AND revoked_at IS NULL
      RETURNING id`,
    [memberId, actor.groupId, now],
  );
  if (!rows[0]) throw notFound('member not found');
  return { revoked: true, member_id: rows[0].id };
}

export function requireMemberScope(member: CloudMember, groupId: string): void {
  if (member.groupId !== groupId) throw forbidden('wrong_group', 'token is not valid for this group');
}

function mergeHasUnsafeKey(value: unknown): boolean {
  if (Array.isArray(value)) return value.some(mergeHasUnsafeKey);
  if (!isPlainObject(value)) return false;
  for (const key of Object.keys(value)) {
    if (isUnsafeKey(key) || mergeHasUnsafeKey(value[key])) return true;
  }
  return false;
}
