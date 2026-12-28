import { createHash } from 'node:crypto';
import type { FastifyReply } from 'fastify';
import { publicOrigin } from './store.ts';
import { mcpUrl } from './store.ts';

export const OAUTH_SCOPE = 'mcp:tools';
export const CSRF_COOKIE = 'ab_oauth_csrf';

const PKCE_VERIFIER_RE = /^[A-Za-z0-9._~-]{43,128}$/;
const PKCE_CHALLENGE_RE = /^[A-Za-z0-9_-]{43}$/;

export function resourceMetadataUrl(origin: string): string {
  return `${publicOrigin(origin)}/.well-known/oauth-protected-resource`;
}

export function wwwAuthenticateHeader(origin: string): string {
  return `Bearer resource_metadata="${resourceMetadataUrl(origin)}"`;
}

export function protectedResourceMetadata(origin: string) {
  const base = publicOrigin(origin);
  return {
    resource: `${base}/api/v1/mcp`,
    authorization_servers: [base],
    bearer_methods_supported: ['header'],
    scopes_supported: [OAUTH_SCOPE],
  };
}

export function authorizationServerMetadata(origin: string) {
  const base = publicOrigin(origin);
  return {
    issuer: base,
    authorization_endpoint: `${base}/oauth/authorize`,
    token_endpoint: `${base}/oauth/token`,
    registration_endpoint: `${base}/oauth/register`,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    token_endpoint_auth_methods_supported: ['none', 'client_secret_post'],
    code_challenge_methods_supported: ['S256'],
    scopes_supported: [OAUTH_SCOPE],
  };
}

export function expectedResource(origin: string): string {
  return mcpUrl(origin);
}

export function normalizeResource(value: string): string {
  return value.replace(/\/$/, '');
}

export function isAllowedRedirectUri(value: string): boolean {
  if (typeof value !== 'string' || value.length < 8 || value.length > 2048) return false;
  if (value.includes('*') || value.includes('#') || /\s/.test(value)) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (url.hash || url.username || url.password) return false;
  if (url.protocol === 'https:') return url.hostname.length > 0;
  if (url.protocol === 'http:') {
    const host = url.hostname.toLowerCase();
    return host === 'localhost' || host === '127.0.0.1';
  }
  return false;
}

export function pkceS256(verifier: string): string {
  return createHash('sha256').update(verifier, 'utf8').digest('base64url');
}

export function isPkceVerifier(value: string): boolean {
  return PKCE_VERIFIER_RE.test(value);
}

export function isPkceChallenge(value: string): boolean {
  return PKCE_CHALLENGE_RE.test(value);
}

export function readCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(';')) {
    const trimmed = part.trim();
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    if (trimmed.slice(0, eq) === name) return decodeURIComponent(trimmed.slice(eq + 1));
  }
  return null;
}

export function csrfCookie(origin: string, token: string): string {
  const secure = publicOrigin(origin).startsWith('https:') ? '; Secure' : '';
  return `${CSRF_COOKIE}=${encodeURIComponent(token)}; Path=/oauth; HttpOnly; SameSite=Lax; Max-Age=600${secure}`;
}

export function asStringRecord(body: unknown): Record<string, string> {
  if (!body || typeof body !== 'object' || Array.isArray(body)) return {};
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(body as Record<string, unknown>)) {
    if (typeof value === 'string') out[key] = value;
    else if (typeof value === 'number' || typeof value === 'boolean') out[key] = String(value);
  }
  return out;
}

export function queryRecord(query: unknown): Record<string, string> {
  return asStringRecord(query);
}

export function sendOauthJson(reply: FastifyReply, status: number, body: unknown) {
  return reply.code(status).type('application/json; charset=utf-8').header('Cache-Control', 'no-store').send(body);
}

export function oauthError(reply: FastifyReply, status: number, error: string, description: string) {
  return sendOauthJson(reply, status, { error, error_description: description });
}

export function parseUrlEncoded(raw: string): Record<string, string> {
  const params = new URLSearchParams(raw);
  const out: Record<string, string> = {};
  for (const [key, value] of params) out[key] = value;
  return out;
}

