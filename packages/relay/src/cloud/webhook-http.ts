import http from 'node:http';
import https from 'node:https';
import type { LookupFunction } from 'node:net';
import { hostnameOf } from './ssrf.ts';

export interface PinnedWebhookResponse {
  status: number;
}

function pinnedLookup(address: string, family: 4 | 6): LookupFunction {
  return (_hostname, options, callback) => {
    if (typeof options === 'object' && options !== null && 'all' in options && options.all) {
      (callback as (err: NodeJS.ErrnoException | null, addresses: Array<{ address: string; family: number }>) => void)(
        null,
        [{ address, family }],
      );
      return;
    }
    (callback as (err: NodeJS.ErrnoException | null, address: string, family: number) => void)(null, address, family);
  };
}

/** POST to a webhook URL, connecting only to the already-validated IP. Redirects are not followed. */
export function postPinnedWebhook(
  url: URL,
  address: string,
  family: 4 | 6,
  headers: Record<string, string>,
  body: string,
  timeoutMs: number,
): Promise<PinnedWebhookResponse> {
  const transport = url.protocol === 'https:' ? https : http;
  const host = hostnameOf(url);
  const port = url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80;

  return new Promise((resolve, reject) => {
    const req = transport.request(
      {
        protocol: url.protocol,
        hostname: host,
        port,
        path: `${url.pathname}${url.search}`,
        method: 'POST',
        headers: {
          ...headers,
          host: url.host,
          'content-length': Buffer.byteLength(body),
        },
        lookup: pinnedLookup(address, family),
        servername: url.protocol === 'https:' ? host : undefined,
        timeout: timeoutMs,
      },
      (res) => {
        res.resume();
        res.on('end', () => resolve({ status: res.statusCode ?? 0 }));
        res.on('error', reject);
      },
    );
    req.on('timeout', () => {
      req.destroy(new Error('webhook delivery timed out'));
    });
    req.on('error', reject);
    req.end(body);
  });
}
