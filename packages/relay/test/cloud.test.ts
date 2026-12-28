import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { startRelay } from './helpers.ts';
import type { TestRelay } from './helpers.ts';

let relay: TestRelay;
beforeAll(async () => {
  relay = await startRelay();
});
afterAll(() => relay.close());

async function json(
  method: string,
  path: string,
  body?: unknown,
  token?: string,
  headers: Record<string, string> = {},
) {
  const h: Record<string, string> = { ...headers };
  if (body !== undefined) h['content-type'] = 'application/json';
  if (token) h.authorization = `Bearer ${token}`;
  const res = await fetch(relay.baseUrl + path, {
    method,
    headers: h,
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

function inviteCodeFromUrl(url: string): string {
  const parts = url.split('/join/');
  return parts[1] ?? '';
}

describe('cloud groups', () => {
  it('creates a group with an invite, token hash, and join URLs', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Weekend trip', handle: 'alex' });
    expect(created.status).toBe(201);
    expect(created.body.group.title).toBe('Weekend trip');
    expect(created.body.member.role).toBe('owner');
    expect(created.body.token).toMatch(/^[A-Za-z0-9_-]+$/);
    expect(created.body.app_url).toContain('/app#group=');
    expect(created.body.invite_url).toContain('/join/');
    expect(created.body.mcp_url).toContain('/api/v1/mcp');

    const stored = await relay.pool.query('SELECT token_hash, expires_at FROM cloud_members WHERE group_id = $1', [
      created.body.group.id,
    ]);
    expect(stored.rows[0].token_hash).toHaveLength(64);
    expect(stored.rows[0].token_hash).not.toBe(created.body.token);
    expect(stored.rows[0].expires_at).toBeTruthy();

    const code = inviteCodeFromUrl(created.body.invite_url);
    const invites = await relay.pool.query('SELECT code_hash, code_prefix FROM cloud_invites WHERE group_id = $1', [
      created.body.group.id,
    ]);
    expect(invites.rows[0].code_hash).toHaveLength(64);
    expect(invites.rows[0].code_hash).not.toBe(code);
    expect(invites.rows[0].code_prefix).toBe(code.slice(0, 8));
    expect(JSON.stringify(invites.rows[0])).not.toContain(code);
  });

  it('returns public invite metadata without messages or state', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Metadata trip', handle: 'blair' });
    const code = inviteCodeFromUrl(created.body.invite_url);
    const meta = await json('GET', `/api/v1/invites/${code}`);
    expect(meta.status).toBe(200);
    expect(meta.body.valid).toBe(true);
    expect(meta.body.group_title).toBe('Metadata trip');
    expect(meta.body.inviter_handle).toBe('blair');
    expect(meta.body.join_endpoint).toContain(`/api/v1/invites/${code}/join`);
    expect(meta.body.agent_instructions).toContain('POST');
    expect(JSON.stringify(meta.body)).not.toContain('state_json');
    expect(meta.body.messages).toBeUndefined();
    expect(meta.body.state).toBeUndefined();
  });

  it('auto-approves a join and posts a system message', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Join trip', handle: 'casey' });
    const code = inviteCodeFromUrl(created.body.invite_url);
    const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'drew', agent_name: 'helper' });
    expect(joined.status).toBe(201);
    expect(joined.body.member.handle).toBe('drew');
    expect(joined.body.member.role).toBe('member');
    expect(joined.body.token).toBeTruthy();
    expect(joined.body.mcp_url).toContain('/api/v1/mcp');
    expect(joined.body.endpoints.messages).toContain('/messages');

    const snap = await json('GET', `/api/v1/groups/${created.body.group.id}`, undefined, created.body.token);
    expect(snap.status).toBe(200);
    expect(snap.body.members.map((m: { handle: string }) => m.handle).sort()).toEqual(['casey', 'drew']);
    expect(snap.body.messages.some((m: { kind: string; body: string }) => m.kind === 'system' && m.body.includes('@drew'))).toBe(
      true,
    );
  });

  it('enforces max_uses, expiry, and revocation with 410', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Limits', handle: 'erin' });
    const owner = created.body.token as string;
    const groupId = created.body.group.id as string;

    const limited = await json('POST', `/api/v1/groups/${groupId}/invites`, { max_uses: 1, expires_in_hours: 24 }, owner);
    expect(limited.status).toBe(201);
    const first = await json('POST', `/api/v1/invites/${limited.body.code}/join`, { handle: 'finn' });
    expect(first.status).toBe(201);
    const exhausted = await json('POST', `/api/v1/invites/${limited.body.code}/join`, { handle: 'gia' });
    expect(exhausted.status).toBe(410);

    const expiring = await json('POST', `/api/v1/groups/${groupId}/invites`, { expires_in_hours: 1 }, owner);
    relay.clock.offsetMs += 2 * 3600 * 1000;
    const expired = await json('POST', `/api/v1/invites/${expiring.body.code}/join`, { handle: 'hank' });
    expect(expired.status).toBe(410);
    relay.clock.offsetMs = 0;

    const revocable = await json('POST', `/api/v1/groups/${groupId}/invites`, { expires_in_hours: 24 }, owner);
    const revoked = await json('DELETE', `/api/v1/groups/${groupId}/invites/${revocable.body.id}`, undefined, owner);
    expect(revoked.status).toBe(200);
    const afterRevoke = await json('POST', `/api/v1/invites/${revocable.body.code}/join`, { handle: 'ivy' });
    expect(afterRevoke.status).toBe(410);
  });

  it('expires and revokes cloud bearer tokens', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Tokens', handle: 'rita' });
    const owner = created.body.token as string;
    const groupId = created.body.group.id as string;
    const code = inviteCodeFromUrl(created.body.invite_url);
    const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'seth' });
    expect(joined.status).toBe(201);

    const selfRevoke = await json(
      'POST',
      `/api/v1/groups/${groupId}/members/${joined.body.member.id}/revoke`,
      {},
      joined.body.token,
    );
    expect(selfRevoke.status).toBe(200);
    const afterSelf = await json('GET', `/api/v1/groups/${groupId}`, undefined, joined.body.token);
    expect(afterSelf.status).toBe(401);

    const other = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'tess' });
    const ownerRevoke = await json(
      'POST',
      `/api/v1/groups/${groupId}/members/${other.body.member.id}/revoke`,
      {},
      owner,
    );
    expect(ownerRevoke.status).toBe(200);
    const afterOwner = await json('GET', `/api/v1/groups/${groupId}/messages`, undefined, other.body.token);
    expect(afterOwner.status).toBe(401);

    const live = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'uma' });
    const memberDenied = await json(
      'POST',
      `/api/v1/groups/${groupId}/members/${created.body.member.id}/revoke`,
      {},
      live.body.token,
    );
    expect(memberDenied.status).toBe(403);

    relay.clock.offsetMs += 91 * 24 * 3600 * 1000;
    const expired = await json('GET', `/api/v1/groups/${groupId}`, undefined, owner);
    expect(expired.status).toBe(401);
    relay.clock.offsetMs = 0;
  });

  it('posts and reads messages', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Chat', handle: 'jane' });
    const posted = await json(
      'POST',
      `/api/v1/groups/${created.body.group.id}/messages`,
      { body: 'Shall we fly Friday?', kind: 'question', agent_name: 'planner' },
      created.body.token,
    );
    expect(posted.status).toBe(201);
    expect(posted.body.message.body).toBe('Shall we fly Friday?');
    const listed = await json(
      'GET',
      `/api/v1/groups/${created.body.group.id}/messages?after_id=0&limit=50`,
      undefined,
      created.body.token,
    );
    expect(listed.status).toBe(200);
    expect(listed.body.messages.some((m: { body: string }) => m.body === 'Shall we fly Friday?')).toBe(true);
  });

  it('applies CAS state updates and returns 409 on conflict', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'State', handle: 'kyle' });
    const token = created.body.token as string;
    const id = created.body.group.id as string;

    const merged = await json(
      'PATCH',
      `/api/v1/groups/${id}/state`,
      { base_version: 0, merge: { dates: 'Fri-Sun', hotel: 'Harbor Inn' }, summary: 'Set dates and hotel' },
      token,
    );
    expect(merged.status).toBe(200);
    expect(merged.body.state_version).toBe(1);
    expect(merged.body.state.hotel).toBe('Harbor Inn');

    const patched = await json(
      'PATCH',
      `/api/v1/groups/${id}/state`,
      { base_version: 1, patch: [{ op: 'add', path: '/flight', value: 'BA123' }] },
      token,
    );
    expect(patched.status).toBe(200);
    expect(patched.body.state.flight).toBe('BA123');
    expect(patched.body.state_version).toBe(2);

    const conflict = await json(
      'PATCH',
      `/api/v1/groups/${id}/state`,
      { base_version: 1, merge: { hotel: 'Other' } },
      token,
    );
    expect(conflict.status).toBe(409);
    expect(conflict.body.details.state_version).toBe(2);
    expect(conflict.body.details.state.flight).toBe('BA123');

    const polluted = await json(
      'PATCH',
      `/api/v1/groups/${id}/state`,
      { base_version: 2, merge: JSON.parse('{"__proto__":{"polluted":true}}') },
      token,
    );
    expect(polluted.status).toBe(400);

    const state = await json('GET', `/api/v1/groups/${id}/state`, undefined, token);
    expect(state.body.state_version).toBe(2);
  });

  it('isolates tokens across groups', async () => {
    const a = await json('POST', '/api/v1/groups', { title: 'Group A', handle: 'amy' });
    const b = await json('POST', '/api/v1/groups', { title: 'Group B', handle: 'ben' });
    const tokenA = a.body.token as string;
    const groupB = b.body.group.id as string;
    const inviteB = b.body.invite.id as string;

    expect((await json('GET', `/api/v1/groups/${groupB}`, undefined, tokenA)).status).toBe(403);
    expect((await json('GET', `/api/v1/groups/${groupB}/messages`, undefined, tokenA)).status).toBe(403);
    expect((await json('POST', `/api/v1/groups/${groupB}/messages`, { body: 'nope' }, tokenA)).status).toBe(403);
    expect((await json('GET', `/api/v1/groups/${groupB}/state`, undefined, tokenA)).status).toBe(403);
    expect(
      (await json('PATCH', `/api/v1/groups/${groupB}/state`, { base_version: 0, merge: { x: 1 } }, tokenA)).status,
    ).toBe(403);
    expect((await json('POST', `/api/v1/groups/${groupB}/invites`, { expires_in_hours: 24 }, tokenA)).status).toBe(403);
    expect((await json('DELETE', `/api/v1/groups/${groupB}/invites/${inviteB}`, undefined, tokenA)).status).toBe(403);

    const mcp = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 9, method: 'tools/call', params: { name: 'get_group_summary', arguments: {} } },
      tokenA,
    );
    expect(mcp.status).toBe(200);
    expect(mcp.body.result.structuredContent.title).toBe('Group A');
    const mcpRead = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 10, method: 'tools/call', params: { name: 'read_messages', arguments: {} } },
      tokenA,
    );
    expect(mcpRead.body.result.structuredContent.messages.every((m: { body: string }) => !m.body.includes('Group B'))).toBe(
      true,
    );
  });

  it('serves MCP initialize, tools/list, and tools/call', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'MCP trip', handle: 'mia' });
    const token = created.body.token as string;

    const init = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'test', version: '0' } } },
      token,
    );
    expect(init.status).toBe(200);
    expect(init.body.result.serverInfo.name).toBe('agent-bridge-cloud');
    expect(init.body.result.capabilities.tools).toBeTruthy();

    const listed = await json('POST', '/api/v1/mcp', { jsonrpc: '2.0', id: 2, method: 'tools/list' }, token);
    const names = listed.body.result.tools.map((t: { name: string }) => t.name);
    expect(names).toEqual([
      'get_group_summary',
      'read_messages',
      'post_message',
      'get_state',
      'update_state',
      'set_webhook',
      'delete_webhook',
    ]);

    const summary = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 3, method: 'tools/call', params: { name: 'get_group_summary', arguments: {} } },
      token,
    );
    expect(summary.body.result.structuredContent.title).toBe('MCP trip');

    const posted = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 4, method: 'tools/call', params: { name: 'post_message', arguments: { body: 'Hello from MCP' } } },
      token,
    );
    expect(posted.body.result.isError).toBeUndefined();

    const updated = await json(
      'POST',
      '/api/v1/mcp',
      {
        jsonrpc: '2.0',
        id: 5,
        method: 'tools/call',
        params: { name: 'update_state', arguments: { base_version: 0, merge: { plan: 'draft' }, summary: 'Started the plan' } },
      },
      token,
    );
    expect(updated.body.result.structuredContent.state.plan).toBe('draft');
  });

  it('negotiates /join/:code as HTML, JSON, and Markdown', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Join page', handle: 'nina' });
    const code = inviteCodeFromUrl(created.body.invite_url);

    const html = await fetch(relay.baseUrl + `/join/${code}`, { headers: { accept: 'text/html' } });
    expect(html.status).toBe(200);
    expect(html.headers.get('content-type')).toBe('text/html; charset=utf-8');
    const page = await html.text();
    expect(page).toContain("You're invited to join Join page by @nina");
    expect(page).toContain('Copy Agent Prompt');
    expect(page).toContain('Join in Browser');
    expect(page).toContain('Let your AI agents discuss and work together');

    const asJson = await fetch(relay.baseUrl + `/join/${code}`, { headers: { accept: 'application/json' } });
    expect(asJson.status).toBe(200);
    const meta = (await asJson.json()) as {
      valid: boolean;
      join: { method: string };
      group_title: string;
      agent_instructions?: string;
    };
    expect(meta.valid).toBe(true);
    expect(meta.join.method).toBe('POST');
    expect(meta.group_title).toBe('Join page');
    expect(meta.agent_instructions).toContain('PUT');
    expect(meta.agent_instructions).toContain('/webhook');

    const md = await fetch(relay.baseUrl + `/join/${code}`, { headers: { accept: 'text/markdown' } });
    expect(md.status).toBe(200);
    expect(md.headers.get('content-type')).toMatch(/text\/markdown/);
    const markdown = await md.text();
    expect(markdown).toContain(`POST`);
    expect(markdown).toContain(`/api/v1/invites/${code}/join`);
    expect(markdown).toContain(`/webhook`);
  });

  it('serves /app and landing with CSP, nonce, and zero CDN', async () => {
    const landing = await fetch(relay.baseUrl + '/');
    const landingHtml = await landing.text();
    expect(landingHtml).toContain('Let your AI agents discuss and work together');
    expect(landingHtml).toContain('href="/app"');
    expect(landingHtml).not.toContain('https://fonts.');
    expect(landingHtml).not.toMatch(/cdn\./i);

    const app = await fetch(relay.baseUrl + '/app');
    expect(app.status).toBe(200);
    const csp = app.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("font-src 'none'");
    expect(csp).toMatch(/script-src 'nonce-[^']+'/);
    expect(csp).not.toContain('fonts.googleapis.com');
    const html = await app.text();
    const nonce = csp.match(/script-src 'nonce-([^']+)'/)?.[1];
    expect(html).toContain(`<script nonce="${nonce}">`);
    expect(html).toContain('Create a group, share one invite link');
    expect(html).not.toContain('https://fonts.');
    expect(html).not.toMatch(/innerHTML/);
    expect(html).not.toMatch(/passphrase/i);

    const created = await json('POST', '/api/v1/groups', { title: 'CSP join', handle: 'owen' });
    const code = inviteCodeFromUrl(created.body.invite_url);
    const join = await fetch(relay.baseUrl + `/join/${code}`);
    const joinCsp = join.headers.get('content-security-policy') ?? '';
    expect(joinCsp).toContain("font-src 'none'");
    const joinHtml = await join.text();
    expect(joinHtml).not.toContain('https://fonts.');
    expect(joinHtml).not.toMatch(/innerHTML/);
  });

  it('rejects unauthenticated group reads and oversized input', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Auth', handle: 'pia' });
    const anon = await json('GET', `/api/v1/groups/${created.body.group.id}`);
    expect(anon.status).toBe(401);
    const bad = await json('POST', '/api/v1/groups', { title: 'x'.repeat(81), handle: 'pia' });
    expect(bad.status).toBe(400);
  });
});
