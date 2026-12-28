import type { Queryable } from '../db.ts';
import { hashToken, randomToken } from './crypto.ts';
import type { CloudMember } from './store.ts';

export const AUTH_CODE_TTL_MS = 5 * 60 * 1000;
export const ACCESS_TOKEN_TTL_MS = 60 * 60 * 1000;
export const REFRESH_TOKEN_TTL_MS = 90 * 24 * 3600 * 1000;

export interface OauthClient {
  clientId: string;
  clientSecretHash: string | null;
  clientName: string | null;
  redirectUris: string[];
  tokenEndpointAuthMethod: 'none' | 'client_secret_post';
  createdAt: Date;
}

export interface OauthAuthCode {
  codeHash: string;
  clientId: string;
  memberId: string;
  groupId: string;
  redirectUri: string;
  codeChallenge: string;
  resource: string | null;
  expiresAt: Date;
  usedAt: Date | null;
}

export async function insertOauthClient(
  db: Queryable,
  input: {
    clientName: string | null;
    redirectUris: string[];
    tokenEndpointAuthMethod: 'none' | 'client_secret_post';
  },
): Promise<{ client: OauthClient; clientSecret: string | null }> {
  const clientId = `mcp_${randomToken(18)}`;
  const clientSecret = input.tokenEndpointAuthMethod === 'client_secret_post' ? randomToken() : null;
  const { rows } = await db.query<{
    client_id: string;
    client_secret_hash: string | null;
    client_name: string | null;
    redirect_uris: string[];
    token_endpoint_auth_method: 'none' | 'client_secret_post';
    created_at: Date;
  }>(
    `INSERT INTO oauth_clients (client_id, client_secret_hash, client_name, redirect_uris, token_endpoint_auth_method)
     VALUES ($1, $2, $3, $4, $5)
     RETURNING client_id, client_secret_hash, client_name, redirect_uris, token_endpoint_auth_method, created_at`,
    [
      clientId,
      clientSecret ? hashToken(clientSecret) : null,
      input.clientName,
      input.redirectUris,
      input.tokenEndpointAuthMethod,
    ],
  );
  const row = rows[0]!;
  return {
    client: {
      clientId: row.client_id,
      clientSecretHash: row.client_secret_hash,
      clientName: row.client_name,
      redirectUris: row.redirect_uris,
      tokenEndpointAuthMethod: row.token_endpoint_auth_method,
      createdAt: row.created_at,
    },
    clientSecret,
  };
}

export async function loadOauthClient(db: Queryable, clientId: string): Promise<OauthClient | null> {
  const { rows } = await db.query<{
    client_id: string;
    client_secret_hash: string | null;
    client_name: string | null;
    redirect_uris: string[];
    token_endpoint_auth_method: 'none' | 'client_secret_post';
    created_at: Date;
  }>(
    `SELECT client_id, client_secret_hash, client_name, redirect_uris, token_endpoint_auth_method, created_at
       FROM oauth_clients WHERE client_id = $1`,
    [clientId],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    clientId: row.client_id,
    clientSecretHash: row.client_secret_hash,
    clientName: row.client_name,
    redirectUris: row.redirect_uris,
    tokenEndpointAuthMethod: row.token_endpoint_auth_method,
    createdAt: row.created_at,
  };
}

export async function insertAuthCode(
  db: Queryable,
  input: {
    clientId: string;
    memberId: string;
    groupId: string;
    redirectUri: string;
    codeChallenge: string;
    resource: string | null;
    now: Date;
  },
): Promise<string> {
  const code = randomToken();
  const expiresAt = new Date(input.now.getTime() + AUTH_CODE_TTL_MS);
  await db.query(
    `INSERT INTO oauth_auth_codes
       (code_hash, client_id, member_id, group_id, redirect_uri, code_challenge, resource, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
    [
      hashToken(code),
      input.clientId,
      input.memberId,
      input.groupId,
      input.redirectUri,
      input.codeChallenge,
      input.resource,
      expiresAt,
    ],
  );
  return code;
}

export async function consumeAuthCode(
  db: Queryable,
  codeHash: string,
  now: Date,
): Promise<OauthAuthCode | null> {
  const { rows } = await db.query<{
    code_hash: string;
    client_id: string;
    member_id: string;
    group_id: string;
    redirect_uri: string;
    code_challenge: string;
    resource: string | null;
    expires_at: Date;
    used_at: Date | null;
  }>(
    `UPDATE oauth_auth_codes
        SET used_at = $2
      WHERE code_hash = $1 AND used_at IS NULL AND expires_at > $2
      RETURNING code_hash, client_id, member_id, group_id, redirect_uri, code_challenge, resource, expires_at, used_at`,
    [codeHash, now],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    codeHash: row.code_hash,
    clientId: row.client_id,
    memberId: row.member_id,
    groupId: row.group_id,
    redirectUri: row.redirect_uri,
    codeChallenge: row.code_challenge,
    resource: row.resource,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
  };
}

export async function loadAuthCode(db: Queryable, codeHash: string): Promise<OauthAuthCode | null> {
  const { rows } = await db.query<{
    code_hash: string;
    client_id: string;
    member_id: string;
    group_id: string;
    redirect_uri: string;
    code_challenge: string;
    resource: string | null;
    expires_at: Date;
    used_at: Date | null;
  }>(
    `SELECT code_hash, client_id, member_id, group_id, redirect_uri, code_challenge, resource, expires_at, used_at
       FROM oauth_auth_codes WHERE code_hash = $1`,
    [codeHash],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    codeHash: row.code_hash,
    clientId: row.client_id,
    memberId: row.member_id,
    groupId: row.group_id,
    redirectUri: row.redirect_uri,
    codeChallenge: row.code_challenge,
    resource: row.resource,
    expiresAt: row.expires_at,
    usedAt: row.used_at,
  };
}

export async function issueTokenPair(
  db: Queryable,
  input: { clientId: string; member: CloudMember; now: Date },
): Promise<{ accessToken: string; refreshToken: string; expiresIn: number }> {
  const accessToken = randomToken();
  const refreshToken = randomToken();
  const accessExpires = new Date(input.now.getTime() + ACCESS_TOKEN_TTL_MS);
  const refreshExpires = new Date(input.now.getTime() + REFRESH_TOKEN_TTL_MS);
  await db.query(
    `INSERT INTO oauth_access_tokens (token_hash, client_id, member_id, group_id, expires_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [hashToken(accessToken), input.clientId, input.member.id, input.member.groupId, accessExpires],
  );
  await db.query(
    `INSERT INTO oauth_refresh_tokens (token_hash, client_id, member_id, group_id, expires_at)
     VALUES ($1, $2, $3, $4, $5)`,
    [hashToken(refreshToken), input.clientId, input.member.id, input.member.groupId, refreshExpires],
  );
  return { accessToken, refreshToken, expiresIn: Math.floor(ACCESS_TOKEN_TTL_MS / 1000) };
}

export async function loadAccessToken(
  db: Queryable,
  tokenHash: string,
): Promise<{
  tokenHash: string;
  clientId: string;
  memberId: string;
  groupId: string;
  expiresAt: Date;
  revokedAt: Date | null;
  handle: string;
  role: 'owner' | 'member';
  memberExpiresAt: Date;
  memberRevokedAt: Date | null;
} | null> {
  const { rows } = await db.query<{
    token_hash: string;
    client_id: string;
    member_id: string;
    group_id: string;
    expires_at: Date;
    revoked_at: Date | null;
    handle: string;
    role: 'owner' | 'member';
    member_expires_at: Date;
    member_revoked_at: Date | null;
  }>(
    `SELECT t.token_hash, t.client_id, t.member_id, t.group_id, t.expires_at, t.revoked_at,
            m.handle, m.role, m.expires_at AS member_expires_at, m.revoked_at AS member_revoked_at
       FROM oauth_access_tokens t
       JOIN cloud_members m ON m.id = t.member_id
      WHERE t.token_hash = $1`,
    [tokenHash],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    tokenHash: row.token_hash,
    clientId: row.client_id,
    memberId: row.member_id,
    groupId: row.group_id,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
    handle: row.handle,
    role: row.role,
    memberExpiresAt: row.member_expires_at,
    memberRevokedAt: row.member_revoked_at,
  };
}

export async function loadRefreshToken(
  db: Queryable,
  tokenHash: string,
): Promise<{
  tokenHash: string;
  clientId: string;
  memberId: string;
  groupId: string;
  expiresAt: Date;
  revokedAt: Date | null;
} | null> {
  const { rows } = await db.query<{
    token_hash: string;
    client_id: string;
    member_id: string;
    group_id: string;
    expires_at: Date;
    revoked_at: Date | null;
  }>(
    `SELECT token_hash, client_id, member_id, group_id, expires_at, revoked_at
       FROM oauth_refresh_tokens WHERE token_hash = $1`,
    [tokenHash],
  );
  const row = rows[0];
  if (!row) return null;
  return {
    tokenHash: row.token_hash,
    clientId: row.client_id,
    memberId: row.member_id,
    groupId: row.group_id,
    expiresAt: row.expires_at,
    revokedAt: row.revoked_at,
  };
}

export async function revokeOauthFamily(
  db: Queryable,
  clientId: string,
  memberId: string,
  now: Date,
): Promise<void> {
  await db.query(
    `UPDATE oauth_refresh_tokens
        SET revoked_at = $3
      WHERE client_id = $1 AND member_id = $2 AND revoked_at IS NULL`,
    [clientId, memberId, now],
  );
  await db.query(
    `UPDATE oauth_access_tokens
        SET revoked_at = $3
      WHERE client_id = $1 AND member_id = $2 AND revoked_at IS NULL`,
    [clientId, memberId, now],
  );
}

export async function consumeRefreshToken(
  db: Queryable,
  tokenHash: string,
  now: Date,
): Promise<{
  tokenHash: string;
  clientId: string;
  memberId: string;
  groupId: string;
  expiresAt: Date;
} | null> {
  const { rows } = await db.query<{
    token_hash: string;
    client_id: string;
    member_id: string;
    group_id: string;
    expires_at: Date;
  }>(
    `UPDATE oauth_refresh_tokens
        SET revoked_at = $2
      WHERE token_hash = $1 AND revoked_at IS NULL AND expires_at > $2
      RETURNING token_hash, client_id, member_id, group_id, expires_at`,
    [tokenHash, now],
  );
  return rows[0]
    ? {
        tokenHash: rows[0].token_hash,
        clientId: rows[0].client_id,
        memberId: rows[0].member_id,
        groupId: rows[0].group_id,
        expiresAt: rows[0].expires_at,
      }
    : null;
}
