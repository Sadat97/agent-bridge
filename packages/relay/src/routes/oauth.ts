import type { FastifyInstance, FastifyReply } from 'fastify';
import { withTransaction } from '../db.ts';
import type { RelayContext } from '../context.ts';
import { RelayError } from '../errors.ts';
import { digestsEqual, hashToken, randomToken, stringsEqual } from '../cloud/crypto.ts';
import {
  cloudCreateLimit,
  cloudJoinLimit,
  enforceLimit,
  oauthAuthorizeLimit,
  oauthRegisterLimit,
  oauthTokenLimit,
} from '../cloud/limits.ts';
import {
  asStringRecord,
  authorizationServerMetadata,
  csrfCookie,
  CSRF_COOKIE,
  expectedResource,
  isAllowedRedirectUri,
  isPkceChallenge,
  isPkceVerifier,
  normalizeResource,
  oauthError,
  pkceS256,
  protectedResourceMetadata,
  queryRecord,
  readCookie,
  sendOauthJson,
} from '../cloud/oauth.ts';
import {
  consumeAuthCode,
  consumeRefreshToken,
  insertAuthCode,
  insertOauthClient,
  issueTokenPair,
  loadAuthCode,
  loadOauthClient,
  loadRefreshToken,
  revokeOauthFamily,
} from '../cloud/oauth-store.ts';
import {
  newNonce,
  renderAuthorizeErrorPage,
  renderAuthorizePage,
  sendOauthHtml,
} from '../cloud/pages.ts';
import {
  createGroupTx,
  joinInviteTx,
  loadMemberById,
  loadMemberByTokenHash,
} from '../cloud/store.ts';
import { notifyMemberJoined } from '../cloud/webhooks.ts';
import { parseInviteInput, requireHandle, requireTitle } from '../cloud/validate.ts';

interface AuthorizeRequest {
  clientId: string;
  redirectUri: string;
  state: string | null;
  codeChallenge: string;
  resource: string | null;
  clientName: string | null;
}

async function readAuthorizeRequest(
  ctx: RelayContext,
  raw: Record<string, string>,
): Promise<{ ok: true; value: AuthorizeRequest } | { ok: false; message: string }> {
  const responseType = raw.response_type ?? '';
  const clientId = raw.client_id ?? '';
  const redirectUri = raw.redirect_uri ?? '';
  const challenge = raw.code_challenge ?? '';
  const method = raw.code_challenge_method ?? '';
  const state = raw.state && raw.state.length > 0 ? raw.state : null;
  const resourceRaw = raw.resource && raw.resource.length > 0 ? raw.resource : null;

  if (responseType !== 'code') return { ok: false, message: 'response_type must be code' };
  if (!clientId) return { ok: false, message: 'client_id is required' };
  if (!redirectUri) return { ok: false, message: 'redirect_uri is required' };
  if (method !== 'S256') return { ok: false, message: 'code_challenge_method must be S256' };
  if (!isPkceChallenge(challenge)) return { ok: false, message: 'code_challenge is required for PKCE S256' };

  const client = await loadOauthClient(ctx.pool, clientId);
  if (!client) return { ok: false, message: 'unknown client_id' };
  if (!client.redirectUris.includes(redirectUri)) {
    return { ok: false, message: 'redirect_uri does not match a registered URI' };
  }

  let resource: string | null = null;
  if (resourceRaw) {
    const expected = expectedResource(ctx.config.origin);
    if (normalizeResource(resourceRaw) !== expected) {
      return { ok: false, message: 'invalid_target' };
    }
    resource = expected;
  }

  return {
    ok: true,
    value: {
      clientId,
      redirectUri,
      state,
      codeChallenge: challenge,
      resource,
      clientName: client.clientName,
    },
  };
}

function redirectWithCode(reply: FastifyReply, redirectUri: string, code: string, state: string | null) {
  const url = new URL(redirectUri);
  url.searchParams.set('code', code);
  if (state) url.searchParams.set('state', state);
  return reply.code(302).header('Location', url.toString()).header('Cache-Control', 'no-store').send();
}

function showAuthorize(
  reply: FastifyReply,
  ctx: RelayContext,
  req: AuthorizeRequest,
  csrf: string,
  error?: string,
  status = 200,
) {
  const nonce = newNonce();
  reply.header('Set-Cookie', csrfCookie(ctx.config.origin, csrf));
  return sendOauthHtml(
    reply,
    renderAuthorizePage(ctx.config.origin, nonce, {
      csrf,
      clientId: req.clientId,
      clientName: req.clientName,
      redirectUri: req.redirectUri,
      state: req.state,
      codeChallenge: req.codeChallenge,
      resource: req.resource,
      error,
    }),
    nonce,
    status,
    new URL(req.redirectUri).origin,
  );
}

async function authenticateClient(
  ctx: RelayContext,
  params: Record<string, string>,
): Promise<{ ok: true; clientId: string } | { ok: false; status: number; error: string; description: string }> {
  const clientId = params.client_id ?? '';
  if (!clientId) return { ok: false, status: 401, error: 'invalid_client', description: 'client_id is required' };
  const client = await loadOauthClient(ctx.pool, clientId);
  if (!client) return { ok: false, status: 401, error: 'invalid_client', description: 'unknown client' };
  if (client.tokenEndpointAuthMethod === 'client_secret_post') {
    const secret = params.client_secret ?? '';
    if (!secret || !client.clientSecretHash || !digestsEqual(hashToken(secret), client.clientSecretHash)) {
      return { ok: false, status: 401, error: 'invalid_client', description: 'invalid client_secret' };
    }
  }
  return { ok: true, clientId };
}

function memberActive(
  member: { revokedAt: Date | null; expiresAt: Date },
  now: Date,
): boolean {
  if (member.revokedAt) return false;
  if (member.expiresAt.getTime() <= now.getTime()) return false;
  return true;
}

export function oauthRoutes(app: FastifyInstance, ctx: RelayContext): void {
  const origin = () => ctx.config.origin;

  app.get('/.well-known/oauth-protected-resource', async (_request, reply) => {
    return sendOauthJson(reply, 200, protectedResourceMetadata(origin()));
  });
  app.get('/.well-known/oauth-protected-resource/api/v1/mcp', async (_request, reply) => {
    return sendOauthJson(reply, 200, protectedResourceMetadata(origin()));
  });
  app.get('/.well-known/oauth-authorization-server', async (_request, reply) => {
    return sendOauthJson(reply, 200, authorizationServerMetadata(origin()));
  });

  app.post('/oauth/register', async (request, reply) => {
    enforceLimit(oauthRegisterLimit, request, 'oauth-register');
    const body = (request.body ?? {}) as Record<string, unknown>;
    const redirectUris = body.redirect_uris;
    if (!Array.isArray(redirectUris) || redirectUris.length === 0 || redirectUris.length > 10) {
      return oauthError(reply, 400, 'invalid_client_metadata', 'redirect_uris must be a non-empty array');
    }
    const uris: string[] = [];
    for (const item of redirectUris) {
      if (typeof item !== 'string' || !isAllowedRedirectUri(item)) {
        return oauthError(
          reply,
          400,
          'invalid_redirect_uri',
          'redirect_uris must be https URLs, or http://localhost / http://127.0.0.1, without fragments or wildcards',
        );
      }
      uris.push(item);
    }

    const authMethodRaw = body.token_endpoint_auth_method;
    const authMethod =
      authMethodRaw === undefined || authMethodRaw === null || authMethodRaw === ''
        ? 'none'
        : authMethodRaw;
    if (authMethod !== 'none' && authMethod !== 'client_secret_post') {
      return oauthError(reply, 400, 'invalid_client_metadata', 'token_endpoint_auth_method must be none or client_secret_post');
    }

    if (body.grant_types !== undefined) {
      if (!Array.isArray(body.grant_types) || body.grant_types.some((g) => g !== 'authorization_code' && g !== 'refresh_token')) {
        return oauthError(reply, 400, 'invalid_client_metadata', 'grant_types may only include authorization_code and refresh_token');
      }
    }
    if (body.response_types !== undefined) {
      if (!Array.isArray(body.response_types) || body.response_types.some((t) => t !== 'code')) {
        return oauthError(reply, 400, 'invalid_client_metadata', 'response_types may only include code');
      }
    }

    let clientName: string | null = null;
    if (body.client_name !== undefined && body.client_name !== null && body.client_name !== '') {
      if (typeof body.client_name !== 'string') {
        return oauthError(reply, 400, 'invalid_client_metadata', 'client_name must be a string');
      }
      clientName = body.client_name.trim().slice(0, 80) || null;
    }

    const { client, clientSecret } = await insertOauthClient(ctx.pool, {
      clientName,
      redirectUris: uris,
      tokenEndpointAuthMethod: authMethod,
    });

    const stored = await ctx.pool.query<{ client_secret_hash: string | null }>(
      'SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1',
      [client.clientId],
    );
    if (clientSecret && stored.rows[0]?.client_secret_hash === clientSecret) {
      throw new Error('refusing to persist a plaintext client secret');
    }

    return sendOauthJson(reply, 201, {
      client_id: client.clientId,
      ...(clientSecret ? { client_secret: clientSecret, client_secret_expires_at: 0 } : {}),
      client_id_issued_at: Math.floor(client.createdAt.getTime() / 1000),
      client_name: client.clientName ?? undefined,
      redirect_uris: client.redirectUris,
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: client.tokenEndpointAuthMethod,
    });
  });

  app.get('/oauth/authorize', async (request, reply) => {
    enforceLimit(oauthAuthorizeLimit, request, 'oauth-authorize');
    const parsed = await readAuthorizeRequest(ctx, queryRecord(request.query));
    if (!parsed.ok) {
      if (parsed.message === 'invalid_target') {
        return oauthError(reply, 400, 'invalid_target', 'resource does not match this MCP server');
      }
      const nonce = newNonce();
      return sendOauthHtml(reply, renderAuthorizeErrorPage(nonce, parsed.message), nonce, 400);
    }
    return showAuthorize(reply, ctx, parsed.value, randomToken(24));
  });

  app.post('/oauth/authorize', async (request, reply) => {
    enforceLimit(oauthAuthorizeLimit, request, 'oauth-authorize');
    const body = asStringRecord(request.body);
    const parsed = await readAuthorizeRequest(ctx, body);
    if (!parsed.ok) {
      if (parsed.message === 'invalid_target') {
        return oauthError(reply, 400, 'invalid_target', 'resource does not match this MCP server');
      }
      const nonce = newNonce();
      return sendOauthHtml(reply, renderAuthorizeErrorPage(nonce, parsed.message), nonce, 400);
    }

    const cookie = readCookie(request.headers.cookie, CSRF_COOKIE);
    const csrf = body.csrf ?? '';
    if (!cookie || !csrf || !stringsEqual(cookie, csrf)) {
      return showAuthorize(reply, ctx, parsed.value, randomToken(24), 'Security check failed. Reload and try again.', 403);
    }

    const mode = body.mode ?? '';
    const now = ctx.now();
    if (mode === 'invite') enforceLimit(cloudJoinLimit, request, 'join');
    if (mode === 'create') enforceLimit(cloudCreateLimit, request, 'create');

    try {
      let joinedNotify:
        | {
            groupId: string;
            member: { id: string; handle: string };
            createdAt: string;
            message: {
              id: number;
              sender_handle: string;
              sender_agent: string | null;
              kind: string;
              body: string;
              payload: unknown;
              created_at: string;
            };
          }
        | undefined;
      const code = await withTransaction(ctx.pool, async (db) => {
        let memberId: string;
        let groupId: string;

        if (mode === 'invite') {
          const invite = parseInviteInput(body.invite);
          const handle = requireHandle(body.invite_handle || body.handle);
          const joined = await joinInviteTx(db, origin(), invite, { handle, agentName: null }, now);
          memberId = joined.member.id;
          groupId = joined.group.id;
          joinedNotify = {
            groupId: joined.group.id,
            member: joined.member,
            createdAt: joined.member_created_at,
            message: joined.join_message,
          };
        } else if (mode === 'create') {
          const created = await createGroupTx(
            db,
            origin(),
            { title: requireTitle(body.title), handle: requireHandle(body.create_handle || body.handle) },
            now,
          );
          memberId = created.member.id;
          groupId = created.group.id;
        } else if (mode === 'token') {
          const token = (body.token ?? '').trim();
          if (!token) throw new RelayError(400, 'invalid_token', 'paste an existing member token');
          const digest = hashToken(token);
          const row = await loadMemberByTokenHash(db, digest);
          if (!row || !digestsEqual(row.tokenHash, digest)) {
            throw new RelayError(401, 'unauthorized', 'that member token is not valid');
          }
          if (!memberActive(row, now)) {
            throw new RelayError(401, 'unauthorized', 'that member token is revoked or expired');
          }
          memberId = row.id;
          groupId = row.groupId;
        } else {
          throw new RelayError(400, 'invalid_request', 'choose invite, create, or token');
        }

        return insertAuthCode(db, {
          clientId: parsed.value.clientId,
          memberId,
          groupId,
          redirectUri: parsed.value.redirectUri,
          codeChallenge: parsed.value.codeChallenge,
          resource: parsed.value.resource,
          now,
        });
      });
      if (joinedNotify) {
        notifyMemberJoined(
          ctx,
          joinedNotify.groupId,
          joinedNotify.member,
          joinedNotify.createdAt,
          joinedNotify.message,
        );
      }
      return redirectWithCode(reply, parsed.value.redirectUri, code, parsed.value.state);
    } catch (err) {
      const message = err instanceof RelayError ? err.message : 'Could not authorize this connector';
      const status = err instanceof RelayError && err.statusCode < 500 ? err.statusCode : 400;
      return showAuthorize(reply, ctx, parsed.value, csrf, message, status === 401 ? 401 : 400);
    }
  });

  app.post('/oauth/token', async (request, reply) => {
    enforceLimit(oauthTokenLimit, request, 'oauth-token');
    const params = asStringRecord(request.body);
    const grant = params.grant_type ?? '';
    const auth = await authenticateClient(ctx, params);
    if (!auth.ok) return oauthError(reply, auth.status, auth.error, auth.description);

    const now = ctx.now();

    if (grant === 'authorization_code') {
      const code = params.code ?? '';
      const redirectUri = params.redirect_uri ?? '';
      const verifier = params.code_verifier ?? '';
      if (!code || !redirectUri || !verifier) {
        return oauthError(reply, 400, 'invalid_request', 'code, redirect_uri, and code_verifier are required');
      }
      if (!isPkceVerifier(verifier)) {
        return oauthError(reply, 400, 'invalid_grant', 'code_verifier is invalid');
      }

      const digest = hashToken(code);
      const pending = await loadAuthCode(ctx.pool, digest);
      if (!pending || pending.clientId !== auth.clientId) {
        return oauthError(reply, 400, 'invalid_grant', 'authorization code is invalid');
      }
      if (pending.redirectUri !== redirectUri) {
        return oauthError(reply, 400, 'invalid_grant', 'redirect_uri does not match');
      }
      const expected = pkceS256(verifier);
      if (!stringsEqual(expected, pending.codeChallenge)) {
        return oauthError(reply, 400, 'invalid_grant', 'PKCE verification failed');
      }
      if (params.resource) {
        const expectedRes = expectedResource(origin());
        if (normalizeResource(params.resource) !== expectedRes) {
          return oauthError(reply, 400, 'invalid_target', 'resource does not match this MCP server');
        }
      }

      const consumed = await consumeAuthCode(ctx.pool, digest, now);
      if (!consumed) {
        return oauthError(reply, 400, 'invalid_grant', 'authorization code is expired or already used');
      }

      const member = await loadMemberById(ctx.pool, consumed.memberId);
      if (!member || !memberActive(member, now)) {
        return oauthError(reply, 400, 'invalid_grant', 'member is revoked or expired');
      }

      const issued = await withTransaction(ctx.pool, (db) =>
        issueTokenPair(db, { clientId: auth.clientId, member, now }),
      );
      return sendOauthJson(reply, 200, {
        access_token: issued.accessToken,
        token_type: 'Bearer',
        expires_in: issued.expiresIn,
        refresh_token: issued.refreshToken,
        scope: 'mcp:tools',
      });
    }

    if (grant === 'refresh_token') {
      const refresh = params.refresh_token ?? '';
      if (!refresh) return oauthError(reply, 400, 'invalid_request', 'refresh_token is required');
      if (params.resource) {
        const expectedRes = expectedResource(origin());
        if (normalizeResource(params.resource) !== expectedRes) {
          return oauthError(reply, 400, 'invalid_target', 'resource does not match this MCP server');
        }
      }
      const refreshHash = hashToken(refresh);
      const existing = await loadRefreshToken(ctx.pool, refreshHash);
      if (existing?.revokedAt) {
        await revokeOauthFamily(ctx.pool, existing.clientId, existing.memberId, now);
        return oauthError(reply, 400, 'invalid_grant', 'refresh_token is invalid');
      }
      const consumed = await consumeRefreshToken(ctx.pool, refreshHash, now);
      if (!consumed || consumed.clientId !== auth.clientId) {
        const again = await loadRefreshToken(ctx.pool, refreshHash);
        if (again?.revokedAt) await revokeOauthFamily(ctx.pool, again.clientId, again.memberId, now);
        return oauthError(reply, 400, 'invalid_grant', 'refresh_token is invalid');
      }
      const member = await loadMemberById(ctx.pool, consumed.memberId);
      if (!member || !memberActive(member, now)) {
        return oauthError(reply, 400, 'invalid_grant', 'member is revoked or expired');
      }
      const issued = await withTransaction(ctx.pool, (db) =>
        issueTokenPair(db, { clientId: auth.clientId, member, now }),
      );
      return sendOauthJson(reply, 200, {
        access_token: issued.accessToken,
        token_type: 'Bearer',
        expires_in: issued.expiresIn,
        refresh_token: issued.refreshToken,
        scope: 'mcp:tools',
      });
    }

    return oauthError(reply, 400, 'unsupported_grant_type', 'grant_type must be authorization_code or refresh_token');
  });
}
