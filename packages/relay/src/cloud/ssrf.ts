import { lookup } from 'node:dns/promises';
import { BlockList, isIP } from 'node:net';
import { badRequest } from '../errors.ts';

const URL_MAX = 2048;
const DNS_TIMEOUT_MS = 3000;

const blocked = new BlockList();
blocked.addSubnet('0.0.0.0', 8, 'ipv4');
blocked.addSubnet('10.0.0.0', 8, 'ipv4');
blocked.addSubnet('100.64.0.0', 10, 'ipv4');
blocked.addSubnet('127.0.0.0', 8, 'ipv4');
blocked.addSubnet('169.254.0.0', 16, 'ipv4');
blocked.addSubnet('172.16.0.0', 12, 'ipv4');
blocked.addSubnet('192.0.0.0', 24, 'ipv4');
blocked.addSubnet('192.168.0.0', 16, 'ipv4');
blocked.addSubnet('198.18.0.0', 15, 'ipv4');
blocked.addSubnet('224.0.0.0', 4, 'ipv4');
blocked.addSubnet('240.0.0.0', 4, 'ipv4');
blocked.addAddress('255.255.255.255', 'ipv4');
blocked.addAddress('::', 'ipv6');
blocked.addAddress('::1', 'ipv6');
blocked.addSubnet('fc00::', 7, 'ipv6');
blocked.addSubnet('fe80::', 10, 'ipv6');
blocked.addSubnet('ff00::', 8, 'ipv6');
blocked.addSubnet('2001:db8::', 32, 'ipv6');

export interface WebhookUrlOptions {
  allowInsecureWebhooks: boolean;
}

export function hostnameOf(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, '');
}

export function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

/** Unwrap IPv4-mapped IPv6 (`::ffff:127.0.0.1`, `::ffff:7f00:1`) to dotted IPv4. */
export function canonicalizeIp(address: string): { ip: string; family: 4 | 6 } {
  const family = isIP(address);
  if (family === 4) return { ip: address, family: 4 };
  if (family !== 6) return { ip: address, family: 6 };

  const lower = address.toLowerCase();
  const dotted = lower.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dotted?.[1] && isIP(dotted[1]) === 4) return { ip: dotted[1], family: 4 };

  const hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (hex?.[1] && hex[2]) {
    const hi = Number.parseInt(hex[1], 16);
    const lo = Number.parseInt(hex[2], 16);
    return {
      ip: `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`,
      family: 4,
    };
  }
  return { ip: address, family: 6 };
}

export function isBlockedAddress(address: string, allowLoopback: boolean): boolean {
  const { ip, family } = canonicalizeIp(address);
  if (family !== 4 && family !== 6) return true;
  if (allowLoopback && isLoopbackIp(ip, family)) return false;
  return blocked.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

function isLoopbackIp(ip: string, family: 4 | 6): boolean {
  if (family === 4) return ip === '127.0.0.1' || ip.startsWith('127.');
  return ip === '::1';
}

async function resolveAll(hostname: string): Promise<string[]> {
  if (isIP(hostname)) return [hostname];
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const records = await Promise.race([
      lookup(hostname, { all: true, verbatim: true }),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('dns lookup timed out')), DNS_TIMEOUT_MS);
      }),
    ]);
    return records.map((row) => row.address);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

export async function assertSafeWebhookUrl(raw: unknown, opts: WebhookUrlOptions): Promise<URL> {
  if (typeof raw !== 'string' || raw.trim() === '') {
    throw badRequest('invalid_webhook', 'url is required');
  }
  const value = raw.trim();
  if (value.length > URL_MAX) throw badRequest('invalid_webhook', `url must be at most ${URL_MAX} characters`);

  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw badRequest('invalid_webhook', 'url must be an absolute http(s) URL');
  }

  if (url.username || url.password) {
    throw badRequest('invalid_webhook', 'url must not include credentials');
  }

  const host = hostnameOf(url);
  if (!host) throw badRequest('invalid_webhook', 'url must include a hostname');

  const loopbackHost = isLoopbackHostname(host);
  const allowLoopback = opts.allowInsecureWebhooks && loopbackHost;

  if (url.protocol === 'http:') {
    if (!allowLoopback) {
      throw badRequest('invalid_webhook', 'webhook url must use https');
    }
  } else if (url.protocol !== 'https:') {
    throw badRequest('invalid_webhook', 'webhook url must use https');
  } else if (loopbackHost && !opts.allowInsecureWebhooks) {
    throw badRequest('invalid_webhook', 'webhook url must not target a private or local address');
  }

  let addresses: string[];
  try {
    addresses = await resolveAll(host);
  } catch {
    throw badRequest('invalid_webhook', 'webhook hostname could not be resolved');
  }
  if (addresses.length === 0) {
    throw badRequest('invalid_webhook', 'webhook hostname could not be resolved');
  }
  for (const address of addresses) {
    if (isBlockedAddress(address, allowLoopback)) {
      throw badRequest('invalid_webhook', 'webhook url must not target a private or local address');
    }
  }
  return url;
}
