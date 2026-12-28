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
// Transition / translation prefixes can embed a private IPv4 and bypass a naive IPv6 check.
blocked.addSubnet('64:ff9b::', 96, 'ipv6');
blocked.addSubnet('64:ff9b:1::', 48, 'ipv6');
blocked.addSubnet('2002::', 16, 'ipv6');
blocked.addSubnet('2001::', 32, 'ipv6');
blocked.addSubnet('::ffff:0:0:0', 96, 'ipv6');

export interface WebhookUrlOptions {
  allowInsecureWebhooks: boolean;
}

export interface ResolvedWebhookTarget {
  url: URL;
  address: string;
  family: 4 | 6;
}

export type WebhookLookup = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

async function defaultLookup(hostname: string): Promise<Array<{ address: string; family: number }>> {
  const records = await lookup(hostname, { all: true, verbatim: true });
  return records.map((row) => ({ address: row.address, family: row.family }));
}

let lookupAll: WebhookLookup = defaultLookup;

/** Test-only DNS override so rebinding cases do not depend on the system resolver. */
export function setWebhookDnsLookup(fn: WebhookLookup | null): void {
  lookupAll = fn ?? defaultLookup;
}

export function hostnameOf(url: URL): string {
  return url.hostname.replace(/^\[|\]$/g, '');
}

export function isLoopbackHostname(hostname: string): boolean {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return host === 'localhost' || host === '127.0.0.1' || host === '::1';
}

export function parseIpv6(input: string): number[] | null {
  let value = input.toLowerCase();
  const zone = value.indexOf('%');
  if (zone !== -1) value = value.slice(0, zone);

  const dotted = value.match(/^(.*:)(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (dotted?.[1] && dotted[2]) {
    const octets = dotted[2].split('.').map((part) => Number(part));
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    value = `${dotted[1]}${((octets[0]! << 8) | octets[1]!).toString(16)}:${((octets[2]! << 8) | octets[3]!).toString(16)}`;
  }

  const halves = value.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  if (head.some((part) => part === '') || tail.some((part) => part === '')) return null;
  if (halves.length === 1 && head.length !== 8) return null;
  const fill = 8 - head.length - tail.length;
  if (halves.length === 2) {
    if (fill < 1) return null;
  } else if (fill !== 0) {
    return null;
  }
  const hextets = [...head, ...Array(halves.length === 2 ? fill : 0).fill('0'), ...tail];
  if (hextets.length !== 8) return null;

  const bytes: number[] = [];
  for (const hextet of hextets) {
    if (!/^[0-9a-f]{1,4}$/.test(hextet)) return null;
    const n = Number.parseInt(hextet, 16);
    bytes.push((n >> 8) & 255, n & 255);
  }
  return bytes;
}

function ipv4FromBytes(bytes: number[], offset: number): string {
  return `${bytes[offset]}.${bytes[offset + 1]}.${bytes[offset + 2]}.${bytes[offset + 3]}`;
}

function isZero(bytes: number[], start: number, end: number): boolean {
  for (let i = start; i < end; i++) if (bytes[i] !== 0) return false;
  return true;
}

/** Unwrap IPv4-mapped, IPv4-translated, IPv4-compatible, NAT64, 6to4, and Teredo embeddings. */
export function canonicalizeIp(address: string): { ip: string; family: 4 | 6 } {
  const family = isIP(address);
  if (family === 4) return { ip: address, family: 4 };
  if (family !== 6) return { ip: address, family: 6 };

  const bytes = parseIpv6(address);
  if (!bytes) return { ip: address, family: 6 };

  // ::ffff:0:0/96 IPv4-mapped
  if (isZero(bytes, 0, 10) && bytes[10] === 0xff && bytes[11] === 0xff) {
    return { ip: ipv4FromBytes(bytes, 12), family: 4 };
  }
  // ::ffff:0:0:0/96 IPv4-translated
  if (isZero(bytes, 0, 8) && bytes[8] === 0xff && bytes[9] === 0xff && bytes[10] === 0 && bytes[11] === 0) {
    return { ip: ipv4FromBytes(bytes, 12), family: 4 };
  }
  // ::/96 IPv4-compatible, excluding :: and ::1
  if (isZero(bytes, 0, 12) && !(isZero(bytes, 12, 15) && (bytes[15] === 0 || bytes[15] === 1))) {
    return { ip: ipv4FromBytes(bytes, 12), family: 4 };
  }
  // NAT64 well-known prefix 64:ff9b::/96
  if (
    bytes[0] === 0x00 &&
    bytes[1] === 0x64 &&
    bytes[2] === 0xff &&
    bytes[3] === 0x9b &&
    isZero(bytes, 4, 12)
  ) {
    return { ip: ipv4FromBytes(bytes, 12), family: 4 };
  }
  // 6to4 2002::/16 embeds IPv4 in bytes 2-5
  if (bytes[0] === 0x20 && bytes[1] === 0x02) {
    return { ip: ipv4FromBytes(bytes, 2), family: 4 };
  }
  // Teredo 2001::/32: client IPv4 is the last 32 bits XOR 0xffffffff
  if (bytes[0] === 0x20 && bytes[1] === 0x01 && bytes[2] === 0x00 && bytes[3] === 0x00) {
    return {
      ip: `${bytes[12]! ^ 0xff}.${bytes[13]! ^ 0xff}.${bytes[14]! ^ 0xff}.${bytes[15]! ^ 0xff}`,
      family: 4,
    };
  }
  return { ip: address, family: 6 };
}

function isTransitionPrefix(address: string): boolean {
  if (isIP(address) !== 6) return false;
  return (
    inSubnet(address, '64:ff9b::', 96) ||
    inSubnet(address, '64:ff9b:1::', 48) ||
    inSubnet(address, '2002::', 16) ||
    inSubnet(address, '2001::', 32) ||
    inSubnet(address, '::ffff:0:0:0', 96)
  );
}

function inSubnet(address: string, subnet: string, prefix: number): boolean {
  const list = new BlockList();
  list.addSubnet(subnet, prefix, 'ipv6');
  return list.check(address, 'ipv6');
}

export function isBlockedAddress(address: string, allowLoopback: boolean): boolean {
  if (isIP(address) === 6 && isTransitionPrefix(address)) return true;
  const { ip, family } = canonicalizeIp(address);
  if (family !== 4 && family !== 6) return true;
  if (isIP(ip) === 6 && isTransitionPrefix(ip)) return true;
  if (allowLoopback && isLoopbackIp(ip, family)) return false;
  return blocked.check(ip, family === 4 ? 'ipv4' : 'ipv6');
}

function isLoopbackIp(ip: string, family: 4 | 6): boolean {
  if (family === 4) return ip === '127.0.0.1' || ip.startsWith('127.');
  return ip === '::1';
}

async function resolveAll(hostname: string): Promise<Array<{ address: string; family: 4 | 6 }>> {
  if (isIP(hostname)) {
    const family = isIP(hostname);
    return [{ address: hostname, family: family === 6 ? 6 : 4 }];
  }
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const records = await Promise.race([
      lookupAll(hostname),
      new Promise<never>((_, reject) => {
        timer = setTimeout(() => reject(new Error('dns lookup timed out')), DNS_TIMEOUT_MS);
      }),
    ]);
    return records
      .filter((row) => row.family === 4 || row.family === 6)
      .map((row) => ({ address: row.address, family: row.family === 6 ? 6 : 4 }));
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function parseWebhookUrl(raw: unknown, opts: WebhookUrlOptions): { url: URL; host: string; allowLoopback: boolean } {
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

  return { url, host, allowLoopback };
}

export async function resolveSafeWebhookTarget(raw: unknown, opts: WebhookUrlOptions): Promise<ResolvedWebhookTarget> {
  const { url, host, allowLoopback } = parseWebhookUrl(raw, opts);

  let addresses: Array<{ address: string; family: 4 | 6 }>;
  try {
    addresses = await resolveAll(host);
  } catch {
    throw badRequest('invalid_webhook', 'webhook hostname could not be resolved');
  }
  if (addresses.length === 0) {
    throw badRequest('invalid_webhook', 'webhook hostname could not be resolved');
  }
  for (const row of addresses) {
    if (isBlockedAddress(row.address, allowLoopback)) {
      throw badRequest('invalid_webhook', 'webhook url must not target a private or local address');
    }
  }
  const chosen = addresses[0]!;
  return { url, address: chosen.address, family: chosen.family };
}

export async function assertSafeWebhookUrl(raw: unknown, opts: WebhookUrlOptions): Promise<URL> {
  const target = await resolveSafeWebhookTarget(raw, opts);
  return target.url;
}
