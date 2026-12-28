import type { FastifyRequest } from 'fastify';
import { tooManyRequests } from '../errors.ts';

/** In-process sliding window. Fine for a single relay instance. */
export class SlidingWindow {
  readonly #hits = new Map<string, number[]>();
  readonly windowMs: number;
  readonly max: number;

  constructor(windowMs: number, max: number) {
    this.windowMs = windowMs;
    this.max = max;
  }

  reset(): void {
    this.#hits.clear();
  }

  allow(key: string, now = Date.now()): boolean {
    const cutoff = now - this.windowMs;
    const next = (this.#hits.get(key) ?? []).filter((t) => t > cutoff);
    if (next.length >= this.max) {
      this.#hits.set(key, next);
      return false;
    }
    next.push(now);
    this.#hits.set(key, next);
    return true;
  }
}

export const cloudCreateLimit = new SlidingWindow(60_000, 60);
export const cloudJoinLimit = new SlidingWindow(60_000, 40);
export const cloudWriteLimit = new SlidingWindow(60_000, 120);
export const oauthRegisterLimit = new SlidingWindow(60_000, 20);
export const oauthAuthorizeLimit = new SlidingWindow(60_000, 80);
export const oauthTokenLimit = new SlidingWindow(60_000, 60);

export function resetCloudLimits(): void {
  cloudCreateLimit.reset();
  cloudJoinLimit.reset();
  cloudWriteLimit.reset();
  oauthRegisterLimit.reset();
  oauthAuthorizeLimit.reset();
  oauthTokenLimit.reset();
}

export function clientKey(request: FastifyRequest): string {
  return request.ip || 'unknown';
}

export function enforceLimit(limiter: SlidingWindow, request: FastifyRequest, label: string): void {
  if (!limiter.allow(`${label}:${clientKey(request)}`)) {
    throw tooManyRequests(`too many ${label} requests`);
  }
}
