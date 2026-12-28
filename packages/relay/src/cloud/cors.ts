import type { FastifyInstance, FastifyReply, FastifyRequest } from 'fastify';

const ALLOW_HEADERS = 'authorization, content-type, accept, mcp-session-id';
const ALLOW_METHODS = 'GET, POST, PUT, PATCH, DELETE, OPTIONS';

export function applyCloudCors(reply: FastifyReply): void {
  reply.header('Access-Control-Allow-Origin', '*');
  reply.header('Access-Control-Allow-Headers', ALLOW_HEADERS);
  reply.header('Access-Control-Allow-Methods', ALLOW_METHODS);
  reply.header('Access-Control-Max-Age', '86400');
}

export function registerCloudCors(app: FastifyInstance): void {
  app.addHook('onRequest', async (request: FastifyRequest, reply: FastifyReply) => {
    if (!request.url.startsWith('/api/v1')) return;
    applyCloudCors(reply);
    if (request.method === 'OPTIONS') {
      return reply.code(204).send();
    }
  });
}
