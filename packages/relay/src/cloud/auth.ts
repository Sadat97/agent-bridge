import type { FastifyRequest } from 'fastify';
import type { RelayContext } from '../context.ts';
import { unauthorized } from '../errors.ts';
import { digestsEqual, hashToken } from './crypto.ts';
import { loadAccessToken } from './oauth-store.ts';
import { loadMemberByTokenHash } from './store.ts';
import type { CloudMember } from './store.ts';

declare module 'fastify' {
  interface FastifyRequest {
    cloudMember?: CloudMember;
  }
}

const BEARER = /^Bearer ([A-Za-z0-9._~+/-]+=*)$/;

export function readBearer(request: FastifyRequest): string | null {
  const header = request.headers.authorization;
  if (!header) return null;
  const match = header.match(BEARER);
  return match?.[1] ?? null;
}

export async function authenticateCloudMember(ctx: RelayContext, request: FastifyRequest): Promise<CloudMember> {
  const token = readBearer(request);
  if (!token) throw unauthorized();
  const digest = hashToken(token);
  const row = await loadMemberByTokenHash(ctx.pool, digest);
  if (!row || !digestsEqual(row.tokenHash, digest)) throw unauthorized('invalid cloud token');
  if (row.revokedAt) throw unauthorized('cloud token revoked');
  if (row.expiresAt.getTime() <= ctx.now().getTime()) throw unauthorized('cloud token expired');
  return { id: row.id, groupId: row.groupId, handle: row.handle, role: row.role };
}

/** MCP accepts both /app member tokens and OAuth access tokens. */
export async function authenticateCloudMcp(ctx: RelayContext, request: FastifyRequest): Promise<CloudMember> {
  const token = readBearer(request);
  if (!token) throw unauthorized();
  const digest = hashToken(token);
  const now = ctx.now().getTime();

  const oauth = await loadAccessToken(ctx.pool, digest);
  if (oauth && digestsEqual(oauth.tokenHash, digest)) {
    if (oauth.revokedAt) throw unauthorized('oauth token revoked');
    if (oauth.expiresAt.getTime() <= now) throw unauthorized('oauth token expired');
    if (oauth.memberRevokedAt) throw unauthorized('cloud token revoked');
    if (oauth.memberExpiresAt.getTime() <= now) throw unauthorized('cloud token expired');
    return { id: oauth.memberId, groupId: oauth.groupId, handle: oauth.handle, role: oauth.role };
  }

  const row = await loadMemberByTokenHash(ctx.pool, digest);
  if (!row || !digestsEqual(row.tokenHash, digest)) throw unauthorized('invalid cloud token');
  if (row.revokedAt) throw unauthorized('cloud token revoked');
  if (row.expiresAt.getTime() <= now) throw unauthorized('cloud token expired');
  return { id: row.id, groupId: row.groupId, handle: row.handle, role: row.role };
}

export function requireCloudMember(ctx: RelayContext) {
  return async (request: FastifyRequest): Promise<void> => {
    request.cloudMember = await authenticateCloudMember(ctx, request);
  };
}
