import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';

/** High-entropy URL-safe token. 32 bytes → 43 base64url characters. */
export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString('base64url');
}

/** SHA-256 hex digest of a bearer token or invite secret. */
export function sha256Hex(value: string): string {
  return createHash('sha256').update(value, 'utf8').digest('hex');
}

/** Constant-time compare of two SHA-256 hex digests. */
export function digestsEqual(left: string, right: string): boolean {
  if (left.length !== 64 || right.length !== 64) return false;
  const a = Buffer.from(left, 'hex');
  const b = Buffer.from(right, 'hex');
  if (a.length !== 32 || b.length !== 32) return false;
  return timingSafeEqual(a, b);
}

export function hashToken(token: string): string {
  return sha256Hex(token);
}

export function hashInviteCode(code: string): string {
  return sha256Hex(code);
}

/** Constant-time compare of two UTF-8 strings. Length mismatch still compares. */
export function stringsEqual(left: string, right: string): boolean {
  const a = Buffer.from(left);
  const b = Buffer.from(right);
  if (a.length !== b.length) {
    timingSafeEqual(a, a);
    return false;
  }
  return timingSafeEqual(a, b);
}

export function invitePrefix(code: string): string {
  return code.slice(0, 8);
}
