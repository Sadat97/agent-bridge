import type { FastifyInstance, FastifyRequest } from 'fastify';
import { requireCloudMember } from '../cloud/auth.ts';
import { cloudCreateLimit, cloudJoinLimit, cloudWriteLimit, enforceLimit } from '../cloud/limits.ts';
import {
  createGroup,
  createInvite,
  groupSnapshot,
  inviteMetadata,
  joinInvite,
  listMessages,
  postMessage,
  readState,
  requireMemberScope,
  revokeInvite,
  revokeMember,
  updateState,
} from '../cloud/store.ts';
import {
  deleteWebhook,
  getWebhook,
  notifyMemberJoined,
  notifyMessageCreated,
  notifyStateUpdated,
  upsertWebhook,
} from '../cloud/webhooks.ts';
import {
  optionalAgent,
  optionalSummary,
  parseInviteCode,
  parseKind,
  requireBody,
  requireHandle,
  requireTitle,
} from '../cloud/validate.ts';
import type { RelayContext } from '../context.ts';
import { badRequest } from '../errors.ts';
import { parseUuid } from '../validate.ts';

function memberOf(request: FastifyRequest) {
  const member = request.cloudMember;
  if (!member) throw badRequest('unauthorized', 'authentication required');
  return member;
}

function parseLimit(value: unknown, fallback: number, max: number): number {
  if (value === undefined || value === null || value === '') return fallback;
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 1) throw badRequest('invalid_limit', 'limit must be a positive integer');
  return Math.min(n, max);
}

function parseAfterId(value: unknown): number {
  if (value === undefined || value === null || value === '') return 0;
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 0) throw badRequest('invalid_after_id', 'after_id must be a non-negative integer');
  return n;
}

export function cloudApiRoutes(app: FastifyInstance, ctx: RelayContext): void {
  const origin = () => ctx.config.origin;
  const auth = { onRequest: requireCloudMember(ctx) };

  app.post('/api/v1/groups', async (request, reply) => {
    enforceLimit(cloudCreateLimit, request, 'create');
    const body = (request.body ?? {}) as Record<string, unknown>;
    const created = await createGroup(
      ctx.pool,
      origin(),
      { title: requireTitle(body.title), handle: requireHandle(body.handle) },
      ctx.now(),
    );
    return reply.code(201).send(created);
  });

  app.get<{ Params: { code: string } }>('/api/v1/invites/:code', async (request) => {
    const code = parseInviteCode(request.params.code);
    return inviteMetadata(ctx.pool, origin(), code, ctx.now());
  });

  app.post<{ Params: { code: string } }>('/api/v1/invites/:code/join', async (request, reply) => {
    enforceLimit(cloudJoinLimit, request, 'join');
    const code = parseInviteCode(request.params.code);
    const body = (request.body ?? {}) as Record<string, unknown>;
    const joined = await joinInvite(
      ctx.pool,
      origin(),
      code,
      { handle: requireHandle(body.handle), agentName: optionalAgent(body.agent_name) },
      ctx.now(),
    );
    notifyMemberJoined(ctx, joined.group.id, joined.member, joined.member_created_at, joined.join_message);
    const { member_created_at: _createdAt, join_message: _joinMessage, ...bodyOut } = joined;
    return reply.code(201).send(bodyOut);
  });

  app.get<{ Params: { id: string } }>('/api/v1/groups/:id', auth, async (request) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    return groupSnapshot(ctx.pool, origin(), member, ctx.now());
  });

  app.get<{ Params: { id: string }; Querystring: { after_id?: string; limit?: string } }>(
    '/api/v1/groups/:id/messages',
    auth,
    async (request) => {
      const member = memberOf(request);
      const groupId = parseUuid('id', request.params.id);
      requireMemberScope(member, groupId);
      const afterId = parseAfterId(request.query.after_id);
      const limit = parseLimit(request.query.limit, 50, 100);
      const messages = await listMessages(ctx.pool, groupId, afterId, limit);
      return { messages };
    },
  );

  app.post<{ Params: { id: string } }>('/api/v1/groups/:id/messages', auth, async (request, reply) => {
    enforceLimit(cloudWriteLimit, request, 'write');
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    const body = (request.body ?? {}) as Record<string, unknown>;
    const message = await postMessage(ctx.pool, member, {
      body: requireBody(body.body),
      kind: parseKind(body.kind),
      agentName: optionalAgent(body.agent_name),
      payload: body.payload,
    });
    notifyMessageCreated(ctx, member.groupId, member.id, message);
    return reply.code(201).send({ message });
  });

  app.get<{ Params: { id: string } }>('/api/v1/groups/:id/state', auth, async (request) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    return readState(ctx.pool, member);
  });

  app.patch<{ Params: { id: string } }>('/api/v1/groups/:id/state', auth, async (request) => {
    enforceLimit(cloudWriteLimit, request, 'write');
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    const body = (request.body ?? {}) as Record<string, unknown>;
    if (typeof body.base_version !== 'number' || !Number.isInteger(body.base_version) || body.base_version < 0) {
      throw badRequest('invalid_state', 'base_version must be a non-negative integer');
    }
    const summary = optionalSummary(body.summary);
    const updated = await updateState(ctx.pool, member, {
      baseVersion: body.base_version,
      merge: body.merge,
      patch: body.patch,
      summary,
    });
    notifyStateUpdated(ctx, member, { state_version: updated.state_version, summary, state: updated.state });
    if (updated.summary_message) {
      notifyMessageCreated(ctx, member.groupId, member.id, updated.summary_message);
    }
    return { state: updated.state, state_version: updated.state_version };
  });

  app.post<{ Params: { id: string } }>('/api/v1/groups/:id/invites', auth, async (request, reply) => {
    enforceLimit(cloudWriteLimit, request, 'write');
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    const body = (request.body ?? {}) as Record<string, unknown>;
    let maxUses: number | null = null;
    if (body.max_uses !== undefined && body.max_uses !== null) {
      if (typeof body.max_uses !== 'number' || !Number.isInteger(body.max_uses) || body.max_uses < 1 || body.max_uses > 10_000) {
        throw badRequest('invalid_invite', 'max_uses must be an integer from 1 to 10000');
      }
      maxUses = body.max_uses;
    }
    let expiresInHours: number | null = 7 * 24;
    if (body.expires_in_hours !== undefined && body.expires_in_hours !== null) {
      if (
        typeof body.expires_in_hours !== 'number' ||
        !Number.isFinite(body.expires_in_hours) ||
        body.expires_in_hours <= 0 ||
        body.expires_in_hours > 24 * 90
      ) {
        throw badRequest('invalid_invite', 'expires_in_hours must be between 0 and 2160');
      }
      expiresInHours = body.expires_in_hours;
    }
    const invite = await createInvite(ctx.pool, origin(), member, { maxUses, expiresInHours }, ctx.now());
    return reply.code(201).send(invite);
  });

  app.delete<{ Params: { id: string; code: string } }>('/api/v1/groups/:id/invites/:code', auth, async (request) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    const idOrCode = request.params.code;
    if (!/^[0-9a-f-]{36}$/i.test(idOrCode)) parseInviteCode(idOrCode);
    return revokeInvite(ctx.pool, member, idOrCode, ctx.now());
  });

  app.post<{ Params: { id: string; memberId: string } }>(
    '/api/v1/groups/:id/members/:memberId/revoke',
    auth,
    async (request) => {
      const member = memberOf(request);
      const groupId = parseUuid('id', request.params.id);
      requireMemberScope(member, groupId);
      const memberId = parseUuid('memberId', request.params.memberId);
      return revokeMember(ctx.pool, member, memberId, ctx.now());
    },
  );

  app.put<{ Params: { id: string } }>('/api/v1/groups/:id/webhook', auth, async (request) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    const body = (request.body ?? {}) as Record<string, unknown>;
    return upsertWebhook(ctx, member, { url: body.url, secret: body.secret, events: body.events });
  });

  app.get<{ Params: { id: string } }>('/api/v1/groups/:id/webhook', auth, async (request) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    return getWebhook(ctx.pool, member);
  });

  app.delete<{ Params: { id: string } }>('/api/v1/groups/:id/webhook', auth, async (request, reply) => {
    const member = memberOf(request);
    const groupId = parseUuid('id', request.params.id);
    requireMemberScope(member, groupId);
    await deleteWebhook(ctx.pool, member);
    return reply.code(204).send();
  });
}
