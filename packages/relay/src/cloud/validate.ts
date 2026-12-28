import { badRequest } from '../errors.ts';

export const HANDLE_RE = /^[a-z0-9][a-z0-9_-]{1,31}$/;
export const TITLE_MAX = 80;
export const BODY_MAX = 4000;
export const AGENT_MAX = 64;
export const SUMMARY_MAX = 280;
export const INVITE_CODE_RE = /^[A-Za-z0-9_-]{16,128}$/;

export const MESSAGE_KINDS = ['update', 'question', 'request', 'answer', 'system'] as const;
export type MessageKind = (typeof MESSAGE_KINDS)[number];
export const POSTABLE_KINDS = ['update', 'question', 'request', 'answer'] as const;

export function requireHandle(value: unknown, field = 'handle'): string {
  if (typeof value !== 'string') throw badRequest('invalid_handle', `${field} is required`);
  const handle = value.trim().toLowerCase();
  if (!HANDLE_RE.test(handle)) {
    throw badRequest('invalid_handle', `${field} must be 2–32 chars: lowercase letters, digits, _ or -`);
  }
  return handle;
}

export function requireTitle(value: unknown): string {
  if (typeof value !== 'string') throw badRequest('invalid_title', 'title is required');
  const title = value.trim().replace(/\s+/g, ' ');
  if (title.length < 1 || title.length > TITLE_MAX) {
    throw badRequest('invalid_title', `title must be 1–${TITLE_MAX} characters`);
  }
  return title;
}

export function requireBody(value: unknown): string {
  if (typeof value !== 'string') throw badRequest('invalid_body', 'body is required');
  const body = value.trim();
  if (body.length < 1 || body.length > BODY_MAX) {
    throw badRequest('invalid_body', `body must be 1–${BODY_MAX} characters`);
  }
  return body;
}

export function optionalAgent(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw badRequest('invalid_agent', 'agent_name must be a string');
  const name = value.trim();
  if (name.length < 1 || name.length > AGENT_MAX) {
    throw badRequest('invalid_agent', `agent_name must be 1–${AGENT_MAX} characters`);
  }
  return name;
}

export function optionalSummary(value: unknown): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string') throw badRequest('invalid_summary', 'summary must be a string');
  const summary = value.trim();
  if (summary.length > SUMMARY_MAX) throw badRequest('invalid_summary', `summary must be at most ${SUMMARY_MAX} characters`);
  return summary;
}

export function parseKind(value: unknown, fallback: MessageKind = 'update'): MessageKind {
  if (value === undefined || value === null || value === '') return fallback;
  if (typeof value !== 'string' || !(POSTABLE_KINDS as readonly string[]).includes(value)) {
    throw badRequest('invalid_kind', 'kind must be update, question, request, or answer');
  }
  return value as MessageKind;
}

export function slugFromTitle(title: string): string {
  const base = title
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return base.length >= 2 ? base : 'group';
}

export function parseInviteCode(value: string): string {
  if (!INVITE_CODE_RE.test(value)) throw badRequest('invalid_invite', 'invite code is malformed');
  return value;
}

/** Accept a raw invite code, `/join/<code>`, or a full invite URL. */
export function parseInviteInput(value: unknown): string {
  if (typeof value !== 'string') throw badRequest('invalid_invite', 'invite link or code is required');
  const trimmed = value.trim();
  if (!trimmed) throw badRequest('invalid_invite', 'invite link or code is required');
  try {
    const url = new URL(trimmed);
    const match = url.pathname.match(/^\/join\/([^/]+)\/?$/);
    if (match?.[1]) return parseInviteCode(decodeURIComponent(match[1]));
  } catch {
    // not an absolute URL
  }
  const pathMatch = trimmed.match(/(?:^|\/)join\/([A-Za-z0-9_-]{16,128})\/?$/);
  if (pathMatch?.[1]) return parseInviteCode(pathMatch[1]);
  return parseInviteCode(trimmed);
}
