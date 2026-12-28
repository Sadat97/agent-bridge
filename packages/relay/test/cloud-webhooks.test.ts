import { createHmac } from 'node:crypto';
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { setWebhookDnsLookup } from '../src/cloud/ssrf.ts';
import { flushCloudWebhooks } from '../src/cloud/webhooks.ts';
import { startRelay } from './helpers.ts';
import type { TestRelay } from './helpers.ts';

interface Received {
  headers: IncomingMessage['headers'];
  raw: string;
  body: any;
}

interface Receiver {
  url: string;
  received: Received[];
  hits: number;
  setHandler(handler: (req: IncomingMessage, res: ServerResponse, raw: string) => void): void;
  close(): Promise<void>;
}

async function startReceiver(): Promise<Receiver> {
  const received: Received[] = [];
  let hits = 0;
  let handler = (_req: IncomingMessage, res: ServerResponse, _raw: string) => {
    res.writeHead(200, { 'content-type': 'application/json' });
    res.end('{"ok":true}');
  };
  const server: Server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk) => chunks.push(chunk as Buffer));
    req.on('end', () => {
      hits += 1;
      const raw = Buffer.concat(chunks).toString('utf8');
      let body: unknown = undefined;
      try {
        body = raw ? JSON.parse(raw) : undefined;
      } catch {
        body = raw;
      }
      received.push({ headers: req.headers, raw, body });
      handler(req, res, raw);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const { port } = server.address() as AddressInfo;
  return {
    url: `http://127.0.0.1:${port}/hook`,
    received,
    get hits() {
      return hits;
    },
    setHandler(next) {
      handler = next;
    },
    close() {
      return new Promise((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    },
  };
}

async function waitFor(predicate: () => boolean | Promise<boolean>, timeoutMs = 5000): Promise<void> {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (await predicate()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error('timed out waiting for webhook delivery');
}

function inviteCodeFromUrl(url: string): string {
  return url.split('/join/')[1] ?? '';
}

function headerValue(headers: IncomingMessage['headers'], name: string): string {
  const value = headers[name];
  expect(typeof value).toBe('string');
  return value as string;
}

function expectWebhookSignatures(row: Received, secret: string): void {
  const expected = createHmac('sha256', secret).update(row.raw).digest('hex');
  expect(row.headers['x-agent-bridge-signature']).toBe(`sha256=${expected}`);
  expect(row.headers['x-hub-signature-256']).toBe(`sha256=${expected}`);

  const v1Header = headerValue(row.headers, 'x-agent-bridge-signature-v1');
  const tMatch = /(?:^|,)t=(\d+)(?:,|$)/.exec(v1Header);
  const v1Match = /(?:^|,)v1=([0-9a-f]{64})(?:,|$)/.exec(v1Header);
  expect(tMatch).toBeTruthy();
  expect(v1Match).toBeTruthy();
  const t = tMatch![1]!;
  const v1 = v1Match![1]!;
  expect(v1Header).toBe(`t=${t},v1=${v1}`);
  const expectedV1 = createHmac('sha256', secret).update(`${t}.${row.raw}`).digest('hex');
  expect(expectedV1).toBe(v1);
}

describe('cloud webhook registration', () => {
  let relay: TestRelay;
  beforeAll(async () => {
    relay = await startRelay();
  });
  afterAll(async () => {
    setWebhookDnsLookup(null);
    await relay.close();
  });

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
    return { status: res.status, body: text ? JSON.parse(text) : undefined, text };
  }

  it('registers, reads, and deletes a webhook without ever returning the secret', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'Hooks', handle: 'ada' });
    const token = created.body.token as string;
    const groupId = created.body.group.id as string;
    const secret = 'webhook-secret-value';

    const missing = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token);
    expect(missing.status).toBe(404);

    const put = await json(
      'PUT',
      `/api/v1/groups/${groupId}/webhook`,
      { url: 'https://1.1.1.1/agent-bridge', secret, events: ['message.created', 'member.joined'] },
      token,
    );
    expect(put.status).toBe(200);
    expect(put.body).toEqual({
      url: 'https://1.1.1.1/agent-bridge',
      events: ['message.created', 'member.joined'],
      has_secret: true,
      updated_at: put.body.updated_at,
    });
    expect(put.text).not.toContain(secret);
    expect(put.body.secret).toBeUndefined();

    const stored = await relay.pool.query('SELECT secret FROM cloud_webhooks WHERE group_id = $1', [groupId]);
    expect(stored.rows[0].secret).toBe(secret);

    const got = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token);
    expect(got.status).toBe(200);
    expect(got.body.url).toBe('https://1.1.1.1/agent-bridge');
    expect(got.body.has_secret).toBe(true);
    expect(got.body.events).toEqual(['message.created', 'member.joined']);
    expect(got.body.last_delivered_at).toBeNull();
    expect(got.body.last_error).toBeNull();
    expect(got.text).not.toContain(secret);
    expect(got.body.secret).toBeUndefined();

    const rotated = await json(
      'PUT',
      `/api/v1/groups/${groupId}/webhook`,
      { url: 'https://1.1.1.1/agent-bridge-v2' },
      token,
    );
    expect(rotated.status).toBe(200);
    expect(rotated.body.has_secret).toBe(true);
    expect(rotated.body.events).toEqual(['message.created', 'member.joined']);
    expect(rotated.text).not.toContain(secret);

    const del = await fetch(relay.baseUrl + `/api/v1/groups/${groupId}/webhook`, {
      method: 'DELETE',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(del.status).toBe(204);
    expect((await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token)).status).toBe(404);
  });

  it('rejects SSRF webhook targets at registration', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'SSRF', handle: 'bev' });
    const token = created.body.token as string;
    const groupId = created.body.group.id as string;
    const blocked = [
      'http://example.com/hook',
      'https://127.0.0.1/hook',
      'https://169.254.169.254/latest/meta-data',
      'https://10.0.0.1/hook',
      'https://[::1]/hook',
      'https://[::ffff:127.0.0.1]/hook',
      'https://192.168.0.10/hook',
      'https://100.64.0.1/hook',
      'https://[64:ff9b::7f00:1]/hook',
      'https://[2002:7f00:1::]/hook',
      'https://[2001::1]/hook',
      'https://[::ffff:0:127.0.0.1]/hook',
    ];
    for (const url of blocked) {
      const res = await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url }, token);
      expect(res.status, url).toBe(400);
    }
    expect((await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token)).status).toBe(404);
  });

  it('blocks delivery when a hostname rebinds from a public IP to loopback', async () => {
    const receiver = await startReceiver();
    let lookups = 0;
    setWebhookDnsLookup(async (hostname) => {
      if (hostname !== 'webhook-rebinding.test') throw new Error(`unexpected lookup ${hostname}`);
      lookups += 1;
      if (lookups === 1) return [{ address: '1.1.1.1', family: 4 }];
      return [{ address: '127.0.0.1', family: 4 }];
    });
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Rebind', handle: 'owner' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const port = new URL(receiver.url).port;
      const put = await json(
        'PUT',
        `/api/v1/groups/${groupId}/webhook`,
        { url: `https://webhook-rebinding.test:${port}/hook` },
        created.body.token,
      );
      expect(put.status).toBe(200);

      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'guest' });
      const posted = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'rebind' }, joined.body.token);
      expect(posted.status).toBe(201);
      await flushCloudWebhooks();
      expect(receiver.hits).toBe(0);
      const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, created.body.token);
      expect(status.body.last_error).toBeTruthy();
    } finally {
      setWebhookDnsLookup(null);
      await receiver.close();
    }
  });

  it('isolates webhook config across groups', async () => {
    const a = await json('POST', '/api/v1/groups', { title: 'Group A', handle: 'amy' });
    const b = await json('POST', '/api/v1/groups', { title: 'Group B', handle: 'ben' });
    const tokenA = a.body.token as string;
    const tokenB = b.body.token as string;
    const groupB = b.body.group.id as string;

    expect(
      (await json('PUT', `/api/v1/groups/${groupB}/webhook`, { url: 'https://1.1.1.1/a' }, tokenA)).status,
    ).toBe(403);
    expect((await json('GET', `/api/v1/groups/${groupB}/webhook`, undefined, tokenA)).status).toBe(403);
    expect((await json('DELETE', `/api/v1/groups/${groupB}/webhook`, undefined, tokenA)).status).toBe(403);

    const own = await json('PUT', `/api/v1/groups/${groupB}/webhook`, { url: 'https://1.1.1.1/b' }, tokenB);
    expect(own.status).toBe(200);
    expect((await json('GET', `/api/v1/groups/${groupB}/webhook`, undefined, tokenB)).body.url).toBe('https://1.1.1.1/b');
  });

  it('exposes set_webhook and delete_webhook over MCP', async () => {
    const created = await json('POST', '/api/v1/groups', { title: 'MCP hooks', handle: 'mia' });
    const token = created.body.token as string;
    const groupId = created.body.group.id as string;

    const set = await json(
      'POST',
      '/api/v1/mcp',
      {
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: {
          name: 'set_webhook',
          arguments: { url: 'https://1.1.1.1/mcp-hook', secret: 'mcp-secret', events: ['state.updated'] },
        },
      },
      token,
    );
    expect(set.status).toBe(200);
    expect(set.body.result.structuredContent.has_secret).toBe(true);
    expect(set.body.result.structuredContent.events).toEqual(['state.updated']);
    expect(JSON.stringify(set.body)).not.toContain('mcp-secret');

    const got = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token);
    expect(got.body.url).toBe('https://1.1.1.1/mcp-hook');

    const del = await json(
      'POST',
      '/api/v1/mcp',
      { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'delete_webhook', arguments: {} } },
      token,
    );
    expect(del.body.result.structuredContent.deleted).toBe(true);
    expect((await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, token)).status).toBe(404);
  });
});

describe('cloud webhook delivery', () => {
  let relay: TestRelay;
  beforeAll(async () => {
    relay = await startRelay({}, { allowInsecureWebhooks: true });
  });
  afterAll(async () => {
    await flushCloudWebhooks();
    await relay.close();
  });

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
    return { status: res.status, body: text ? JSON.parse(text) : undefined, text };
  }

  it('delivers message.created, state.updated, and member.joined with a valid HMAC signature', async () => {
    const receiver = await startReceiver();
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Deliver', handle: 'owner' });
      const owner = created.body.token as string;
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const secret = 'delivery-secret';

      const put = await json(
        'PUT',
        `/api/v1/groups/${groupId}/webhook`,
        {
          url: receiver.url,
          secret,
          events: ['message.created', 'state.updated', 'member.joined'],
        },
        owner,
      );
      expect(put.status).toBe(200);

      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'guest', agent_name: 'bot' });
      expect(joined.status).toBe(201);
      await waitFor(() => receiver.received.some((row) => row.body?.event === 'member.joined'));
      const joinEvent = receiver.received.find((row) => row.body?.event === 'member.joined')!;
      expect(joinEvent.body.group_id).toBe(groupId);
      expect(joinEvent.body.group_title).toBe('Deliver');
      expect(joinEvent.body.data).toEqual({
        member_id: joined.body.member.id,
        handle: 'guest',
        created_at: joinEvent.body.data.created_at,
      });
      expect(joinEvent.headers['x-agent-bridge-event']).toBe('member.joined');
      expect(joinEvent.headers['x-agent-bridge-delivery']).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,
      );
      expectWebhookSignatures(joinEvent, secret);

      const posted = await json(
        'POST',
        `/api/v1/groups/${groupId}/messages`,
        { body: 'Need a hotel', kind: 'question', agent_name: 'planner', payload: { city: 'Oslo' } },
        joined.body.token,
      );
      expect(posted.status).toBe(201);
      await waitFor(() => receiver.received.some((row) => row.body?.event === 'message.created' && row.body?.data?.body === 'Need a hotel'));
      const messageEvent = receiver.received.find(
        (row) => row.body?.event === 'message.created' && row.body?.data?.body === 'Need a hotel',
      )!;
      expect(messageEvent.body.data).toEqual({
        message_id: posted.body.message.id,
        sender_handle: 'guest',
        sender_agent: 'planner',
        kind: 'question',
        body: 'Need a hotel',
        payload: { city: 'Oslo' },
        created_at: posted.body.message.created_at,
      });
      expectWebhookSignatures(messageEvent, secret);
      expect(messageEvent.headers['content-type']).toMatch(/application\/json/);

      const patched = await json(
        'PATCH',
        `/api/v1/groups/${groupId}/state`,
        { base_version: 0, merge: { hotel: 'Harbor' }, summary: 'Chose a hotel' },
        joined.body.token,
      );
      expect(patched.status).toBe(200);
      await waitFor(() => receiver.received.some((row) => row.body?.event === 'state.updated'));
      const stateEvent = receiver.received.find((row) => row.body?.event === 'state.updated')!;
      expect(stateEvent.body.data.state_version).toBe(1);
      expect(stateEvent.body.data.updated_by_handle).toBe('guest');
      expect(stateEvent.body.data.summary).toBe('Chose a hotel');
      expect(stateEvent.body.data.state.hotel).toBe('Harbor');
      expectWebhookSignatures(stateEvent, secret);

      const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, owner);
      expect(status.body.last_delivered_at).toBeTruthy();
      expect(status.body.last_error).toBeNull();
    } finally {
      await receiver.close();
    }
  });

  it('does not echo events back to the member who caused them', async () => {
    const authorHook = await startReceiver();
    const otherHook = await startReceiver();
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Echo', handle: 'author' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'listener' });

      expect(
        (
          await json(
            'PUT',
            `/api/v1/groups/${groupId}/webhook`,
            { url: authorHook.url, events: ['message.created', 'state.updated', 'member.joined'] },
            created.body.token,
          )
        ).status,
      ).toBe(200);
      expect(
        (
          await json(
            'PUT',
            `/api/v1/groups/${groupId}/webhook`,
            { url: otherHook.url, events: ['message.created', 'state.updated'] },
            joined.body.token,
          )
        ).status,
      ).toBe(200);

      const posted = await json(
        'POST',
        `/api/v1/groups/${groupId}/messages`,
        { body: 'from author' },
        created.body.token,
      );
      expect(posted.status).toBe(201);
      await waitFor(() => otherHook.received.some((row) => row.body?.data?.body === 'from author'));
      await new Promise((resolve) => setTimeout(resolve, 200));
      expect(authorHook.received.some((row) => row.body?.data?.body === 'from author')).toBe(false);
      expect(otherHook.received.some((row) => row.body?.data?.body === 'from author')).toBe(true);
    } finally {
      await authorHook.close();
      await otherHook.close();
    }
  });

  it('skips webhooks for revoked and expired members', async () => {
    const revokedHook = await startReceiver();
    const expiredHook = await startReceiver();
    const liveHook = await startReceiver();
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Skip', handle: 'owner' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const revoked = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'gone' });
      const expired = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'stale' });

      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: revokedHook.url }, revoked.body.token);
      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: expiredHook.url }, expired.body.token);

      expect(
        (
          await json(
            'POST',
            `/api/v1/groups/${groupId}/members/${revoked.body.member.id}/revoke`,
            {},
            created.body.token,
          )
        ).status,
      ).toBe(200);
      await relay.pool.query(`UPDATE cloud_members SET expires_at = now() - interval '1 hour' WHERE id = $1`, [
        expired.body.member.id,
      ]);
      await flushCloudWebhooks();
      const revokedHits = revokedHook.hits;
      const expiredHits = expiredHook.hits;

      const posted = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'still here' }, created.body.token);
      expect(posted.status).toBe(201);
      const listener = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'alive' });
      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: liveHook.url }, listener.body.token);
      const second = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'wake up' }, created.body.token);
      expect(second.status).toBe(201);
      await waitFor(() => liveHook.received.some((row) => row.body?.data?.body === 'wake up'));
      expect(revokedHook.hits).toBe(revokedHits);
      expect(expiredHook.hits).toBe(expiredHits);
    } finally {
      await liveHook.close();
      await revokedHook.close();
      await expiredHook.close();
    }
  });

  it('retries a 500 and succeeds on the second attempt', async () => {
    const receiver = await startReceiver();
    let attempts = 0;
    receiver.setHandler((_req, res) => {
      attempts += 1;
      if (attempts === 1) {
        res.writeHead(500);
        res.end('nope');
        return;
      }
      res.writeHead(200);
      res.end('ok');
    });
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Retry', handle: 'owner' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'guest' });
      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: receiver.url }, joined.body.token);

      const posted = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'retry me' }, created.body.token);
      expect(posted.status).toBe(201);
      await waitFor(() => attempts >= 2, 4000);
      expect(attempts).toBe(2);
      await waitFor(async () => {
        const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, joined.body.token);
        return Boolean(status.body.last_delivered_at) && status.body.last_error === null;
      });
      const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, joined.body.token);
      expect(status.body.last_delivered_at).toBeTruthy();
      expect(status.body.last_error).toBeNull();
    } finally {
      await receiver.close();
    }
  });

  it('does not follow redirects to blocked addresses', async () => {
    const target = await startReceiver();
    const redirector = await startReceiver();
    redirector.setHandler((_req, res) => {
      res.writeHead(302, { location: target.url });
      res.end();
    });
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Redirect', handle: 'owner' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'guest' });
      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: redirector.url }, joined.body.token);

      const posted = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'no redirect' }, created.body.token);
      expect(posted.status).toBe(201);
      await waitFor(() => redirector.hits >= 1, 4000);
      await waitFor(async () => {
        const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, joined.body.token);
        return Boolean(status.body.last_error);
      }, 6000);
      expect(target.hits).toBe(0);
      const status = await json('GET', `/api/v1/groups/${groupId}/webhook`, undefined, joined.body.token);
      expect(status.body.last_error).toBeTruthy();
    } finally {
      await redirector.close();
      await target.close();
    }
  });

  it('returns from POST /messages without waiting on a slow webhook', async () => {
    const receiver = await startReceiver();
    receiver.setHandler((_req, res) => {
      setTimeout(() => {
        res.writeHead(200);
        res.end('slow');
      }, 1500);
    });
    try {
      const created = await json('POST', '/api/v1/groups', { title: 'Async', handle: 'owner' });
      const groupId = created.body.group.id as string;
      const code = inviteCodeFromUrl(created.body.invite_url);
      const joined = await json('POST', `/api/v1/invites/${code}/join`, { handle: 'guest' });
      await json('PUT', `/api/v1/groups/${groupId}/webhook`, { url: receiver.url }, joined.body.token);

      const started = Date.now();
      const posted = await json('POST', `/api/v1/groups/${groupId}/messages`, { body: 'fast path' }, created.body.token);
      const elapsed = Date.now() - started;
      expect(posted.status).toBe(201);
      expect(elapsed).toBeLessThan(800);
      await waitFor(() => receiver.hits >= 1, 4000);
    } finally {
      await receiver.close();
    }
  });
});
