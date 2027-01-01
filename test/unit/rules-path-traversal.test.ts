import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
}).security;

function inspect(rawUrl: string) {
  const headers = { host: 'app.example.com', 'user-agent': 'Mozilla/5.0' };
  return new WafEngine(CFG).inspect({
    method: 'GET',
    rawUrl,
    headers,
    rawHeaders: Object.entries(headers).flat(),
    clientIp: '198.51.100.12',
    bodyText: null,
    config: CFG,
  });
}

describe('Path traversal rule', () => {
  it.each([
    ['/../../etc/passwd'],
    ['/%2e%2e/%2e%2e/etc/passwd'],
    ['/%252e%252e%252fetc%252fpasswd'],
    ['/files?path=..\\..\\windows\\win.ini'],
    ['/files?path=....//....//etc/passwd'],
    ['/files?name=/etc/shadow'],
    ['/files?name=/proc/self/environ'],
    ['/files?path=C:\\Windows\\System32\\drivers\\etc\\hosts'],
    [`/files?p=${encodeURIComponent(Buffer.from('../../etc/passwd').toString('base64'))}`],
    [`/files?p=${encodeURIComponent('．．／．．／etc／passwd')}`],
  ])('blocks traversal payload: %s', (url) => {
    const res = inspect(url);
    expect(res.blocked).toBe(true);
    expect(res.primaryMatch?.category).toBe('path_traversal');
  });

  it.each([
    ['/api/files/report-2027.pdf'],
    ['/api/notes?text=Wait...what+happened'],
    ['/images/avatars/alice.png'],
  ])('allows benign paths: %s', (url) => {
    expect(inspect(url).blocked).toBe(false);
  });
});
