import { afterEach, describe, expect, it } from 'vitest';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import {
  assertSafeWebhookUrl,
  isBlockedAddress,
  resolveSafeWebhookTarget,
  setWebhookDnsLookup,
} from '../src/cloud/ssrf.ts';
import { postPinnedWebhook } from '../src/cloud/webhook-http.ts';

afterEach(() => {
  setWebhookDnsLookup(null);
});

describe('cloud webhook SSRF address checks', () => {
  const blocked = [
    'https://[64:ff9b::7f00:1]/hook',
    'https://[64:ff9b::169.254.169.254]/hook',
    'https://[64:ff9b:1::8080:8080]/hook',
    'https://[2002:7f00:1::]/hook',
    'https://[2001:0:4136:e378:8000:63bf:3fff:fdd2]/hook',
    'https://[::ffff:0:127.0.0.1]/hook',
    'https://[::ffff:0:7f00:1]/hook',
    'https://[::127.0.0.1]/hook',
  ];

  it('rejects NAT64, 6to4, Teredo, IPv4-translated, and IPv4-compatible encodings', async () => {
    for (const url of blocked) {
      await expect(assertSafeWebhookUrl(url, { allowInsecureWebhooks: false }), url).rejects.toMatchObject({
        statusCode: 400,
      });
    }
    expect(isBlockedAddress('64:ff9b::7f00:1', false)).toBe(true);
    expect(isBlockedAddress('64:ff9b:1::a00:1', false)).toBe(true);
    expect(isBlockedAddress('2002:7f00:1::1', false)).toBe(true);
    expect(isBlockedAddress('2001:0000:4136:e378:8000:63bf:3fff:fdd2', false)).toBe(true);
    expect(isBlockedAddress('::ffff:0:10.0.0.1', false)).toBe(true);
  });

  it('still allows a public IPv4 literal and a public IPv4-mapped address', async () => {
    await expect(assertSafeWebhookUrl('https://1.1.1.1/hook', { allowInsecureWebhooks: false })).resolves.toBeInstanceOf(
      URL,
    );
    expect(isBlockedAddress('::ffff:1.1.1.1', false)).toBe(false);
  });
});

describe('pinned webhook connections', () => {
  it('connects to the validated IP rather than re-resolving the hostname', async () => {
    const hits: string[] = [];
    const server = createServer((req, res) => {
      hits.push(req.headers.host ?? '');
      req.resume();
      req.on('end', () => {
        res.writeHead(204);
        res.end();
      });
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    const { port } = server.address() as AddressInfo;
    try {
      const url = new URL(`http://webhook-pin.test:${port}/hook`);
      const result = await postPinnedWebhook(url, '127.0.0.1', 4, { 'content-type': 'application/json' }, '{}', 2000);
      expect(result.status).toBe(204);
      expect(hits).toEqual([`webhook-pin.test:${port}`]);
    } finally {
      await new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve())));
    }
  });

  it('blocks delivery when a hostname is public at registration and loopback later', async () => {
    let lookups = 0;
    setWebhookDnsLookup(async (hostname) => {
      if (hostname !== 'webhook-rebinding.test') {
        throw new Error(`unexpected lookup ${hostname}`);
      }
      lookups += 1;
      if (lookups === 1) return [{ address: '1.1.1.1', family: 4 }];
      return [{ address: '127.0.0.1', family: 4 }];
    });

    const registered = await resolveSafeWebhookTarget('https://webhook-rebinding.test/hook', {
      allowInsecureWebhooks: false,
    });
    expect(registered.address).toBe('1.1.1.1');

    await expect(
      resolveSafeWebhookTarget('https://webhook-rebinding.test/hook', { allowInsecureWebhooks: false }),
    ).rejects.toMatchObject({ statusCode: 400 });
  });
});
