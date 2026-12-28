import { createHash, randomBytes } from 'node:crypto';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import { resetCloudLimits } from '../src/cloud/limits.ts';
import { ORIGIN, startRelay } from './helpers.ts';
import type { TestRelay } from './helpers.ts';

let relay: TestRelay;
beforeAll(async () => {
  relay = await startRelay();
});
afterAll(() => relay.close());
beforeEach(() => resetCloudLimits());

const REDIRECT = 'https://claude.ai/api/mcp/auth_callback';

function pkce() {
  const verifier = randomBytes(32).toString('base64url');
  const challenge = createHash('sha256').update(verifier).digest('base64url');
  return { verifier, challenge };
}

async function json(method: string, path: string, body?: unknown, token?: string) {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (token) headers.authorization = `Bearer ${token}`;
  const res = await fetch(relay.baseUrl + path, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let parsed: unknown = undefined;
  try {
    parsed = text ? JSON.parse(text) : undefined;
  } catch {
    parsed = text;
  }
  return { status: res.status, body: parsed as any, headers: res.headers, text };
}

async function registerClient(redirect = REDIRECT) {
  const res = await json('POST', '/oauth/register', {
    client_name: 'Claude',
    redirect_uris: [redirect],
    grant_types: ['authorization_code', 'refresh_token'],
    response_types: ['code'],
    token_endpoint_auth_method: 'none',
  });
  expect(res.status).toBe(201);
  return res.body as { client_id: string; redirect_uris: string[] };
}

function cookieFrom(res: Response): string {
  const raw = res.headers.get('set-cookie') ?? '';
  const match = raw.match(/ab_oauth_csrf=([^;]+)/);
  return match?.[1] ? decodeURIComponent(match[1]) : '';
}

async function authorizeGet(clientId: string, challenge: string, extra: Record<string, string> = {}) {
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'xyz',
    resource: `${ORIGIN}/api/v1/mcp`,
    ...extra,
  });
  const res = await fetch(relay.baseUrl + `/oauth/authorize?${params}`, { redirect: 'manual' });
  const html = await res.text();
  return { res, html, csrf: cookieFrom(res) };
}

async function authorizePost(
  clientId: string,
  challenge: string,
  csrf: string,
  fields: Record<string, string>,
) {
  const body = new URLSearchParams({
    csrf,
    response_type: 'code',
    client_id: clientId,
    redirect_uri: REDIRECT,
    code_challenge: challenge,
    code_challenge_method: 'S256',
    state: 'xyz',
    resource: `${ORIGIN}/api/v1/mcp`,
    ...fields,
  });
  return fetch(relay.baseUrl + '/oauth/authorize', {
    method: 'POST',
    redirect: 'manual',
    headers: {
      'content-type': 'application/x-www-form-urlencoded',
      cookie: `ab_oauth_csrf=${encodeURIComponent(csrf)}`,
    },
    body,
  });
}

async function exchange(clientId: string, code: string, verifier: string, redirect = REDIRECT) {
  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    client_id: clientId,
    code,
    redirect_uri: redirect,
    code_verifier: verifier,
    resource: `${ORIGIN}/api/v1/mcp`,
  });
  const res = await fetch(relay.baseUrl + '/oauth/token', {
    method: 'POST',
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body,
  });
  return { status: res.status, body: (await res.json()) as any };
}

function codeFromRedirect(res: Response): string {
  expect(res.status).toBe(302);
  const location = res.headers.get('location') ?? '';
  const url = new URL(location);
  expect(url.origin + url.pathname).toBe(REDIRECT);
  expect(url.searchParams.get('state')).toBe('xyz');
  const code = url.searchParams.get('code');
  expect(code).toBeTruthy();
  return code!;
}

async function mcpCall(token: string) {
  return json(
    'POST',
    '/api/v1/mcp',
    { jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'get_group_summary', arguments: {} } },
    token,
  );
}

describe('OAuth 2.1 Remote MCP', () => {
  it('publishes protected-resource and authorization-server metadata', async () => {
    const resource = await json('GET', '/.well-known/oauth-protected-resource');
    expect(resource.status).toBe(200);
    expect(resource.body).toEqual({
      resource: `${ORIGIN}/api/v1/mcp`,
      authorization_servers: [ORIGIN],
      bearer_methods_supported: ['header'],
      scopes_supported: ['mcp:tools'],
    });

    const nested = await json('GET', '/.well-known/oauth-protected-resource/api/v1/mcp');
    expect(nested.status).toBe(200);
    expect(nested.body.resource).toBe(`${ORIGIN}/api/v1/mcp`);

    const as = await json('GET', '/.well-known/oauth-authorization-server');
    expect(as.status).toBe(200);
    expect(as.body).toEqual({
      issuer: ORIGIN,
      authorization_endpoint: `${ORIGIN}/oauth/authorize`,
      token_endpoint: `${ORIGIN}/oauth/token`,
      registration_endpoint: `${ORIGIN}/oauth/register`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
      code_challenge_methods_supported: ['S256'],
      scopes_supported: ['mcp:tools'],
    });
  });

  it('returns 401 WWW-Authenticate on unauthenticated MCP GET and POST', async () => {
    const post = await fetch(relay.baseUrl + '/api/v1/mcp', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'ping' }),
    });
    expect(post.status).toBe(401);
    expect(post.headers.get('www-authenticate')).toBe(
      `Bearer resource_metadata="${ORIGIN}/.well-known/oauth-protected-resource"`,
    );

    const get = await fetch(relay.baseUrl + '/api/v1/mcp');
    expect(get.status).toBe(401);
    expect(get.headers.get('www-authenticate')).toContain('resource_metadata=');
  });

  it('handles CORS preflight on well-known, oauth, and MCP and exposes auth headers', async () => {
    for (const path of ['/.well-known/oauth-protected-resource', '/oauth/token', '/api/v1/mcp']) {
      const res = await fetch(relay.baseUrl + path, {
        method: 'OPTIONS',
        headers: {
          origin: 'https://claude.ai',
          'access-control-request-method': 'POST',
          'access-control-request-headers': 'authorization,content-type',
        },
      });
      expect(res.status).toBe(204);
      expect(res.headers.get('access-control-allow-origin')).toBe('*');
      expect(res.headers.get('access-control-expose-headers') ?? '').toMatch(/WWW-Authenticate/i);
      expect(res.headers.get('access-control-expose-headers') ?? '').toMatch(/Mcp-Session-Id/i);
    }
  });

  it('registers a public client and rejects unsafe redirect URIs', async () => {
    const ok = await registerClient();
    expect(ok.client_id).toMatch(/^mcp_/);
    const stored = await relay.pool.query('SELECT client_secret_hash, redirect_uris FROM oauth_clients WHERE client_id = $1', [
      ok.client_id,
    ]);
    expect(stored.rows[0].client_secret_hash).toBeNull();
    expect(stored.rows[0].redirect_uris).toEqual([REDIRECT]);

    const confidential = await json('POST', '/oauth/register', {
      redirect_uris: ['http://127.0.0.1:8787/callback'],
      token_endpoint_auth_method: 'client_secret_post',
    });
    expect(confidential.status).toBe(201);
    expect(confidential.body.client_secret).toBeTruthy();
    const secretRow = await relay.pool.query('SELECT client_secret_hash FROM oauth_clients WHERE client_id = $1', [
      confidential.body.client_id,
    ]);
    expect(secretRow.rows[0].client_secret_hash).toHaveLength(64);
    expect(secretRow.rows[0].client_secret_hash).not.toBe(confidential.body.client_secret);

    for (const uri of [
      'javascript:alert(1)',
      'data:text/html,hi',
      'https://evil.example/cb#frag',
      'https://*.example/cb',
      'http://example.com/cb',
    ]) {
      const bad = await json('POST', '/oauth/register', { redirect_uris: [uri] });
      expect(bad.status).toBe(400);
    }
  });

  it('renders a Cipher Night consent page with CSRF and PKCE checks', async () => {
    const client = await registerClient();
    const { challenge } = pkce();
    const page = await authorizeGet(client.client_id, challenge);
    expect(page.res.status).toBe(200);
    expect(page.html).toContain('Join with an Invite Link');
    expect(page.html).toContain('Create a New Group');
    expect(page.html).toContain('Existing Group Token');
    expect(page.html).toContain(`${ORIGIN}/api/v1/mcp`);
    expect(page.html).toContain('Redirecting to:');
    expect(page.html).toContain('claude.ai');
    expect(page.html).not.toContain('https://fonts.');
    expect(page.csrf).toBeTruthy();
    const csp = page.res.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("form-action 'self' https://claude.ai");
    expect(csp).toMatch(/script-src 'nonce-[^']+'/);
    expect(csp).toContain("font-src 'none'");

    const missingPkce = await fetch(
      relay.baseUrl +
        `/oauth/authorize?response_type=code&client_id=${encodeURIComponent(client.client_id)}&redirect_uri=${encodeURIComponent(REDIRECT)}`,
    );
    expect(missingPkce.status).toBe(400);
  });

  it('completes PKCE for invite, create, and existing-token tabs', async () => {
    const owner = await json('POST', '/api/v1/groups', { title: 'OAuth trip', handle: 'owner' });
    expect(owner.status).toBe(201);
    const inviteUrl = owner.body.invite_url as string;
    const browserToken = owner.body.token as string;
    const groupId = owner.body.group.id as string;

    const client = await registerClient();

    // Tab 1: invite link
    {
      const { verifier, challenge } = pkce();
      const page = await authorizeGet(client.client_id, challenge);
      const posted = await authorizePost(client.client_id, challenge, page.csrf, {
        mode: 'invite',
        invite: inviteUrl,
        invite_handle: 'invitee',
      });
      const code = codeFromRedirect(posted);
      const hashed = await relay.pool.query('SELECT code_hash FROM oauth_auth_codes WHERE client_id = $1', [client.client_id]);
      expect(hashed.rows.some((row: { code_hash: string }) => row.code_hash !== code && row.code_hash.length === 64)).toBe(
        true,
      );

      const tokens = await exchange(client.client_id, code, verifier);
      expect(tokens.status).toBe(200);
      expect(tokens.body.token_type).toBe('Bearer');
      expect(tokens.body.access_token).toBeTruthy();
      expect(tokens.body.refresh_token).toBeTruthy();

      const replay = await exchange(client.client_id, code, verifier);
      expect(replay.status).toBe(400);
      expect(replay.body.error).toBe('invalid_grant');

      const mcp = await mcpCall(tokens.body.access_token);
      expect(mcp.status).toBe(200);
      expect(mcp.body.result.structuredContent.title).toBe('OAuth trip');
    }

    // Tab 2: create group
    {
      const { verifier, challenge } = pkce();
      const page = await authorizeGet(client.client_id, challenge);
      const posted = await authorizePost(client.client_id, challenge, page.csrf, {
        mode: 'create',
        title: 'Fresh OAuth group',
        create_handle: 'founder',
      });
      const code = codeFromRedirect(posted);
      const tokens = await exchange(client.client_id, code, verifier);
      expect(tokens.status).toBe(200);
      const mcp = await mcpCall(tokens.body.access_token);
      expect(mcp.body.result.structuredContent.title).toBe('Fresh OAuth group');
    }

    // Tab 3: existing token must keep working in /app REST
    {
      const { verifier, challenge } = pkce();
      const page = await authorizeGet(client.client_id, challenge);
      const posted = await authorizePost(client.client_id, challenge, page.csrf, {
        mode: 'token',
        token: browserToken,
      });
      const code = codeFromRedirect(posted);

      const badPkce = await exchange(client.client_id, code, randomBytes(32).toString('base64url'));
      expect(badPkce.status).toBe(400);

      const tokens = await exchange(client.client_id, code, verifier);
      expect(tokens.status).toBe(200);

      const stillBrowser = await json('GET', `/api/v1/groups/${groupId}`, undefined, browserToken);
      expect(stillBrowser.status).toBe(200);
      expect(stillBrowser.body.group.title).toBe('OAuth trip');

      const mcpOauth = await mcpCall(tokens.body.access_token);
      expect(mcpOauth.status).toBe(200);
      const mcpBrowser = await mcpCall(browserToken);
      expect(mcpBrowser.status).toBe(200);

      const accessHash = await relay.pool.query('SELECT token_hash FROM oauth_access_tokens WHERE token_hash = $1', [
        tokens.body.access_token,
      ]);
      expect(accessHash.rowCount).toBe(0);
      const refreshHash = await relay.pool.query('SELECT token_hash FROM oauth_refresh_tokens WHERE token_hash = $1', [
        tokens.body.refresh_token,
      ]);
      expect(refreshHash.rowCount).toBe(0);

      const refreshed = await fetch(relay.baseUrl + '/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: tokens.body.refresh_token,
        }),
      });
      expect(refreshed.status).toBe(200);
      const rotated = (await refreshed.json()) as { access_token: string; refresh_token: string };
      expect(rotated.refresh_token).not.toBe(tokens.body.refresh_token);
      expect(rotated.access_token).not.toBe(tokens.body.access_token);

      const reuse = await fetch(relay.baseUrl + '/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: tokens.body.refresh_token,
        }),
      });
      expect(reuse.status).toBe(400);

      const mcpRotated = await mcpCall(rotated.access_token);
      expect(mcpRotated.status).toBe(401);
      const refreshAfterReuse = await fetch(relay.baseUrl + '/oauth/token', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          grant_type: 'refresh_token',
          client_id: client.client_id,
          refresh_token: rotated.refresh_token,
        }),
      });
      expect(refreshAfterReuse.status).toBe(400);

      const relink = pkce();
      const relinkPage = await authorizeGet(client.client_id, relink.challenge);
      const relinkPost = await authorizePost(client.client_id, relink.challenge, relinkPage.csrf, {
        mode: 'token',
        token: browserToken,
      });
      const relinkTokens = await exchange(client.client_id, codeFromRedirect(relinkPost), relink.verifier);
      expect(relinkTokens.status).toBe(200);

      const members = await json('GET', `/api/v1/groups/${groupId}`, undefined, browserToken);
      const ownerMember = members.body.me.id as string;
      const revoked = await json('POST', `/api/v1/groups/${groupId}/members/${ownerMember}/revoke`, {}, browserToken);
      expect(revoked.status).toBe(200);

      const afterRevoke = await mcpCall(relinkTokens.body.access_token);
      expect(afterRevoke.status).toBe(401);
      const browserAfter = await json('GET', `/api/v1/groups/${groupId}`, undefined, browserToken);
      expect(browserAfter.status).toBe(401);
    }
  });

  it('returns 405 for authenticated GET /api/v1/mcp', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Get MCP', handle: 'getter' });
    const res = await fetch(relay.baseUrl + '/api/v1/mcp', {
      headers: { authorization: `Bearer ${created.body.token}` },
    });
    expect(res.status).toBe(405);
    expect(res.headers.get('allow')).toBe('POST');
  });

  it('rejects a mismatched resource on authorize and token', async () => {
    const client = await registerClient();
    const { verifier, challenge } = pkce();
    const badAuthorize = await authorizeGet(client.client_id, challenge, {
      resource: 'https://evil.example/mcp',
    });
    expect(badAuthorize.res.status).toBe(400);
    expect(JSON.parse(badAuthorize.html).error).toBe('invalid_target');

    const created = await json('POST', '/api/v1/groups', { title: 'Resource', handle: 'resuser' });
    const page = await authorizeGet(client.client_id, challenge);
    const posted = await authorizePost(client.client_id, challenge, page.csrf, {
      mode: 'token',
      token: created.body.token,
    });
    const code = codeFromRedirect(posted);
    const badToken = await fetch(relay.baseUrl + '/oauth/token', {
      method: 'POST',
      headers: { 'content-type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'authorization_code',
        client_id: client.client_id,
        code,
        redirect_uri: REDIRECT,
        code_verifier: verifier,
        resource: 'https://evil.example/mcp',
      }),
    });
    expect(badToken.status).toBe(400);
    expect(((await badToken.json()) as { error: string }).error).toBe('invalid_target');
  });

  it('shows the connector URL on /app and /join', async () => {
    const app = await fetch(relay.baseUrl + '/app');
    const appHtml = await app.text();
    expect(appHtml).toContain('Claude / ChatGPT Connector URL');
    expect(appHtml).toContain(`${ORIGIN}/api/v1/mcp`);

    const created = await json('POST', '/api/v1/groups', { title: 'Join oauth', handle: 'joiner' });
    const code = String(created.body.invite_url).split('/join/')[1];
    const join = await fetch(relay.baseUrl + `/join/${code}`, { headers: { accept: 'text/html' } });
    const joinHtml = await join.text();
    expect(joinHtml).toContain('Claude / ChatGPT Connector URL');
    expect(joinHtml).toContain(`${ORIGIN}/api/v1/mcp`);
  });
});
