import type { FastifyInstance } from 'fastify';
import { joinMarkdown, negotiateJoinFormat, newNonce, renderAppPage, renderJoinPage, sendHtml } from '../cloud/pages.ts';
import { inviteMetadata, loadInvite } from '../cloud/store.ts';
import { parseInviteCode } from '../cloud/validate.ts';
import type { RelayContext } from '../context.ts';
import { RelayError } from '../errors.ts';

export function cloudUiRoutes(app: FastifyInstance, ctx: RelayContext): void {
  app.get('/app', async (_request, reply) => {
    const nonce = newNonce();
    return sendHtml(reply, renderAppPage(ctx.config.origin, nonce), nonce);
  });

  app.get<{ Params: { code: string } }>('/join/:code', async (request, reply) => {
    const format = negotiateJoinFormat(request.headers.accept);
    let code: string;
    try {
      code = parseInviteCode(request.params.code);
    } catch {
      if (format === 'json') return reply.code(404).send({ error: 'not_found', message: 'invite not found' });
      if (format === 'markdown') {
        return reply.code(404).type('text/markdown; charset=utf-8').send('# Invite not found\n');
      }
      const nonce = newNonce();
      return sendHtml(
        reply,
        renderJoinPage(ctx.config.origin, nonce, {
          code: request.params.code,
          groupTitle: '',
          inviterHandle: '',
          valid: false,
          error: 'Invite not found.',
        }),
        nonce,
        404,
      );
    }

    try {
      const meta = await inviteMetadata(ctx.pool, ctx.config.origin, code, ctx.now());
      if (format === 'json') {
        return reply.type('application/json; charset=utf-8').send({
          ...meta,
          join: {
            method: 'POST',
            url: meta.join_endpoint,
            body: { handle: '<your-handle>', agent_name: '<optional>' },
          },
        });
      }
      if (format === 'markdown') {
        return reply
          .type('text/markdown; charset=utf-8')
          .send(joinMarkdown(ctx.config.origin, code, meta));
      }
      const nonce = newNonce();
      return sendHtml(
        reply,
        renderJoinPage(ctx.config.origin, nonce, {
          code,
          groupTitle: meta.group_title,
          inviterHandle: meta.inviter_handle,
          valid: true,
        }),
        nonce,
      );
    } catch (err) {
      const status = err instanceof RelayError ? err.statusCode : 500;
      const message = err instanceof RelayError ? err.message : 'invite unavailable';
      const errorCode = err instanceof RelayError ? err.code : 'internal';
      if (format === 'json') return reply.code(status).send({ error: errorCode, message, valid: false });
      if (format === 'markdown') {
        return reply.code(status).type('text/markdown; charset=utf-8').send(`# Invite unavailable\n\n${message}\n`);
      }
      const invite = await loadInvite(ctx.pool, code);
      const nonce = newNonce();
      return sendHtml(
        reply,
        renderJoinPage(ctx.config.origin, nonce, {
          code,
          groupTitle: invite?.group_title ?? '',
          inviterHandle: invite?.inviter_handle ?? '',
          valid: false,
          error: message,
        }),
        nonce,
        status === 410 || status === 404 ? status : 400,
      );
    }
  });
}
