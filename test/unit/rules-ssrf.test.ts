import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
}).security;

function inspect(rawUrl: string, extraHeaders: Record<string, string> = {}, bodyText: string | null = null) {
  const headers: Record<string, string> = {
    host: '127.0.0.1:8080',
    'user-agent': 'Mozilla/5.0',
    ...extraHeaders,
  };
  return new WafEngine(CFG).inspect({
    method: bodyText ? 'POST' : 'GET',
    rawUrl,
    headers,
    rawHeaders: Object.entries(headers).flat(),
    clientIp: '198.51.100.14',
    bodyText,
    config: CFG,
  });
}

describe('SSRF rule', () => {
  it.each([
    ['/api/fetch?url=http://169.254.169.254/latest/meta-data/'],
    ['/api/fetch?url=http://metadata.google.internal/computeMetadata/v1/'],
    ['/api/fetch?url=http://127.0.0.1:8080/admin'],
    ['/api/fetch?url=http://localhost/internal'],
    ['/api/fetch?url=http://10.0.0.5/secret'],
    ['/api/fetch?url=http://192.168.1.1/'],
    ['/api/fetch?url=http://172.16.0.10/'],
    ['/api/fetch?url=http://[::1]/'],
    ['/api/fetch?url=http://2130706433/'],
    ['/api/fetch?url=http://0x7f000001/'],
    ['/api/fetch?url=http://0177.0.0.1/'],
    ['/api/fetch?url=http://2852039166/latest/meta-data/'],
    ['/api/fetch?url=http://evil.com@169.254.169.254/'],
    ['/api/fetch?url=file:///etc/passwd'],
    ['/api/fetch?url=gopher://127.0.0.1:6379/_INFO'],
    ['/api/fetch?url=dict://127.0.0.1:11211/stat'],
    [`/api/fetch?u=${encodeURIComponent(Buffer.from('http://169.254.169.254/latest/meta-data/').toString('base64'))}`],
  ])('blocks SSRF payload: %s', (url) => {
    const res = inspect(url);
    expect(res.blocked).toBe(true);
    expect(['ssrf', 'path_traversal']).toContain(res.primaryMatch?.category);
  });

  it('blocks SSRF in X-Forwarded-Host header and POST JSON body', () => {
    expect(inspect('/api/info', { 'x-forwarded-host': '169.254.169.254' }).blocked).toBe(true);
    expect(
      inspect('/api/webhook', { 'content-type': 'application/json' }, JSON.stringify({ callback: 'http://10.1.2.3/hook' }))
        .blocked,
    ).toBe(true);
  });

  it('allows public URLs and same-origin localhost Referer', () => {
    expect(inspect('/api/fetch?url=https://api.github.com/repos/susayoh/Aegis').blocked).toBe(false);
    expect(inspect('/api/items', { referer: 'http://127.0.0.1:8080/dashboard' }).blocked).toBe(false);
  });
});
