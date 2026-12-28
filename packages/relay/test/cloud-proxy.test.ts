import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { resetCloudLimits } from '../src/cloud/limits.ts';
import { startRelay } from './helpers.ts';
import type { TestRelay } from './helpers.ts';

async function createGroup(relay: TestRelay, forwardedFor?: string) {
  const headers: Record<string, string> = { 'content-type': 'application/json' };
  if (forwardedFor) headers['x-forwarded-for'] = forwardedFor;
  const res = await fetch(relay.baseUrl + '/api/v1/groups', {
    method: 'POST',
    headers,
    body: JSON.stringify({ title: 'Rate', handle: 'rateuser' }),
  });
  return res.status;
}

describe('cloud rate limits and TRUST_PROXY', () => {
  let proxied: TestRelay;
  let direct: TestRelay;

  beforeAll(async () => {
    proxied = await startRelay({ trustProxy: '127.0.0.1' });
    direct = await startRelay({ trustProxy: false });
  });
  afterAll(async () => {
    await proxied.close();
    await direct.close();
  });

  it('keys limits on the forwarded client IP when trustProxy is set', async () => {
    resetCloudLimits();
    for (let i = 0; i < 60; i++) {
      expect(await createGroup(proxied, '203.0.113.10')).toBe(201);
    }
    expect(await createGroup(proxied, '203.0.113.10')).toBe(429);
    expect(await createGroup(proxied, '203.0.113.11')).toBe(201);
  }, 60_000);

  it('ignores X-Forwarded-For when trustProxy is false', async () => {
    resetCloudLimits();
    for (let i = 0; i < 60; i++) {
      expect(await createGroup(direct, `198.51.100.${(i % 20) + 1}`)).toBe(201);
    }
    expect(await createGroup(direct, '198.51.100.200')).toBe(429);
  }, 60_000);
});
