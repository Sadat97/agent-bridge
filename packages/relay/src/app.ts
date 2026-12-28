import Fastify from 'fastify';
import type { FastifyInstance, FastifyServerOptions } from 'fastify';
import websocket from '@fastify/websocket';
import type { RelayConfig } from './config.ts';
import type { RelayContext } from './context.ts';
import type { Pool } from './db.ts';
import { RelayError } from './errors.ts';
import { Hub } from './hub.ts';
import { registerCloudCors } from './cloud/cors.ts';
import { parseUrlEncoded } from './cloud/oauth.ts';
import { cloudApiRoutes } from './routes/cloud-api.ts';
import { cloudMcpRoutes } from './routes/cloud-mcp.ts';
import { cloudUiRoutes } from './routes/cloud-ui.ts';
import { oauthRoutes } from './routes/oauth.ts';
import { identityRoutes } from './routes/identity.ts';
import { inboxRoutes } from './routes/inbox.ts';
import { keyPackageRoutes } from './routes/key-packages.ts';
import { landingRoutes } from './routes/landing.ts';
import { messageRoutes } from './routes/messages.ts';
import { topicRoutes } from './routes/topics.ts';
import { wsRoutes } from './routes/ws.ts';

export type { RelayConfig } from './config.ts';
export type { RelayContext } from './context.ts';
export { loadConfig, defaults } from './config.ts';
export { createPool } from './db.ts';
export { migrate } from './migrate.ts';
export { runRetention } from './retention.ts';
export { Hub } from './hub.ts';

export interface BuildOptions {
  config: RelayConfig;
  pool: Pool;
  now?: () => Date;
  logger?: FastifyServerOptions['logger'];
  /** Test-only. Never enable in production: permits loopback webhook URLs. */
  allowInsecureWebhooks?: boolean;
}

export async function buildApp(opts: BuildOptions): Promise<{ app: FastifyInstance; ctx: RelayContext }> {
  const ctx: RelayContext = {
    config: opts.config,
    pool: opts.pool,
    hub: new Hub(),
    now: opts.now ?? (() => new Date()),
    allowInsecureWebhooks: opts.allowInsecureWebhooks === true,
  };

  const app = Fastify({
    logger: opts.logger ?? false,
    // A commit and its Welcome, base64-encoded, plus JSON overhead.
    bodyLimit: Math.ceil((opts.config.maxMessageBytes * 2 * 4) / 3) + 64 * 1024,
    trustProxy: opts.config.trustProxy,
  });

  // Client-to-server WebSocket frames are only acks and pings.
  await app.register(websocket, { options: { maxPayload: 4 * 1024 } });

  app.addContentTypeParser('application/x-www-form-urlencoded', { parseAs: 'string' }, (_req, body, done) => {
    try {
      done(null, parseUrlEncoded(typeof body === 'string' ? body : ''));
    } catch (err) {
      done(err as Error);
    }
  });

  app.setErrorHandler((err: Error & { statusCode?: number; validation?: unknown; code?: string }, request, reply) => {
    if (err instanceof RelayError) {
      return reply
        .code(err.statusCode)
        .send({ error: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) });
    }
    if (err.validation) return reply.code(400).send({ error: 'invalid_request', message: err.message });
    if (err.statusCode === 413) return reply.code(413).send({ error: 'payload_too_large', message: err.message });
    if (err.statusCode && err.statusCode >= 400 && err.statusCode < 500) {
      return reply.code(err.statusCode).send({ error: 'bad_request', message: err.message });
    }
    request.log.error({ err }, 'unhandled error');
    return reply.code(500).send({ error: 'internal', message: 'internal error' });
  });
  app.setNotFoundHandler((_request, reply) => reply.code(404).send({ error: 'not_found', message: 'no such route' }));

  app.get('/healthz', async () => {
    await ctx.pool.query('SELECT 1');
    return { ok: true, connected_devices: ctx.hub.connectedDevices };
  });

  registerCloudCors(app);
  landingRoutes(app, ctx);
  cloudUiRoutes(app, ctx);
  oauthRoutes(app, ctx);
  cloudApiRoutes(app, ctx);
  cloudMcpRoutes(app, ctx);
  identityRoutes(app, ctx);
  keyPackageRoutes(app, ctx);
  topicRoutes(app, ctx);
  messageRoutes(app, ctx);
  inboxRoutes(app, ctx);
  wsRoutes(app, ctx);

  app.options('/api/v1/*', async (_request, reply) => reply.code(204).send());
  app.options('/oauth/*', async (_request, reply) => reply.code(204).send());
  app.options('/.well-known/*', async (_request, reply) => reply.code(204).send());

  return { app, ctx };
}
