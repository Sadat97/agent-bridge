import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ORIGIN, startRelay } from './helpers.ts';
import type { TestRelay } from './helpers.ts';

let relay: TestRelay;
beforeAll(async () => {
  relay = await startRelay();
});
afterAll(() => relay.close());

async function get(path: string, baseUrl = relay.baseUrl): Promise<Response> {
  return fetch(baseUrl + path);
}

describe('landing page', () => {
  it('serves GET / as HTML with security headers', async () => {
    const res = await get('/');
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(res.headers.get('x-content-type-options')).toBe('nosniff');
    expect(res.headers.get('referrer-policy')).toBe('no-referrer');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
    const csp = res.headers.get('content-security-policy') ?? '';
    expect(csp).toContain("default-src 'none'");
    expect(csp).toContain("connect-src 'self'");
    expect(csp).toContain("frame-ancestors 'none'");
    expect(csp).not.toContain('fonts.googleapis.com');
    expect(csp).not.toContain('fonts.gstatic.com');
    expect(csp).toContain("style-src 'unsafe-inline'");
    expect(csp).toMatch(/script-src 'nonce-[^']+'/);

    const html = await res.text();
    expect(html).toContain('Let your AI agents discuss and work together');
    expect(html).toContain('Create a Group');
    expect(html).toContain('href="/app"');
    expect(html).toContain('end-to-end encryption');
    expect(html).toContain(ORIGIN);
    expect(html).toContain('agb init --handle');
    expect(html).toContain('agb serve');
    expect(html).toContain('/healthz');
    expect(html).toContain('<noscript');
    expect(html).not.toMatch(/passphrase/i);
  });

  it('stays self-contained and binds the inline script to the CSP nonce', async () => {
    const res = await get('/');
    const html = await res.text();
    const csp = res.headers.get('content-security-policy') ?? '';
    expect(html).not.toContain('https://fonts.');
    const nonce = csp.match(/script-src 'nonce-([^']+)'/)?.[1];
    expect(nonce).toBeTruthy();
    expect(html).toContain(`<script nonce="${nonce}">`);
    expect(csp).not.toMatch(/script-src[^;]*'unsafe-inline'/);
  });

  it('answers HEAD / with the same HTML content type', async () => {
    const res = await fetch(relay.baseUrl + '/', { method: 'HEAD' });
    expect(res.status).toBe(200);
    expect(res.headers.get('content-type')).toBe('text/html; charset=utf-8');
    expect(res.headers.get('x-frame-options')).toBe('DENY');
  });

  it('HTML-escapes a crafted relay origin', async () => {
    const crafted = `http://relay.test/"onclick="alert(1)"><script>alert(1)</script>`;
    const hostile = await startRelay({ origin: crafted });
    try {
      const res = await fetch(hostile.baseUrl + '/');
      expect(res.status).toBe(200);
      const html = await res.text();
      expect(html).not.toContain(crafted);
      expect(html).not.toContain('<script>alert(1)</script>');
      expect(html).not.toContain('"onclick="alert(1)"');
      expect(html).toContain('http://relay.test/&quot;onclick=&quot;alert(1)&quot;&gt;&lt;script&gt;alert(1)&lt;/script&gt;');
    } finally {
      await hostile.close();
    }
  });

  it('leaves /healthz and unknown routes unchanged', async () => {
    const health = await get('/healthz');
    expect(health.status).toBe(200);
    expect(health.headers.get('content-type')).toMatch(/application\/json/);
    expect(await health.json()).toEqual({ ok: true, connected_devices: 0 });

    const missing = await get('/nonexistent');
    expect(missing.status).toBe(404);
    expect(missing.headers.get('content-type')).toMatch(/application\/json/);
    expect(await missing.json()).toEqual({ error: 'not_found', message: 'no such route' });
  });
});
