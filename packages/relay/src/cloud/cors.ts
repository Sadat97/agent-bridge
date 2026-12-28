import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

const ALLOW_HEADERS = 'authorization, content-type, accept, mcp-session-id, mcp-protocol-version';
const ALLOW_METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';
const EXPOSE_HEADERS = 'WWW-Authenticate, Mcp-Session-Id';

export function applyCloudCors(reply: FastifyReply): void {
  reply.header('Access-Control-Allow-Origin', '*');
  reply.header('Access-Control-Allow-Headers', ALLOW_HEADERS);
  reply.header('Access-Control-Allow-Methods', ALLOW_METHODS);
  reply.header('Access-Control-Expose-Headers', EXPOSE_HEADERS);
  reply.header('Access-Control-Max-Age', '86400');
}

function corsPath(url: string): boolean {
  const path = url.split('?')[0] ?? url;
  return path.startsWith('/api/v1') || path.startsWith('/.well-known') || path.startsWith('/oauth');
}

export function registerCloudCors(app: FastifyInstance): void {
  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    if (!corsPath(request.url)) return;
    applyCloudCors(reply);
    if (request.method === 'OPTIONS') {
      return reply.code(204).send();
    }
  });
}
