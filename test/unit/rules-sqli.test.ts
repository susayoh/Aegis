import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
}).security;

function inspect(rawUrl: string, bodyText: string | null = null, extraHeaders: Record<string, string> = {}) {
  const headers: Record<string, string> = {
    host: 'app.example.com',
    'user-agent': 'Mozilla/5.0 TestBrowser/1.0',
    ...extraHeaders,
  };
  const rawHeaders: string[] = [];
  for (const [k, v] of Object.entries(headers)) {
    rawHeaders.push(k, v);
  }
  const engine = new WafEngine(CFG);
  return engine.inspect({
    method: bodyText ? 'POST' : 'GET',
    rawUrl,
    headers,
    rawHeaders,
    clientIp: '198.51.100.10',
    bodyText,
    config: CFG,
  });
}

describe('SQL injection rule', () => {
  it.each([
    ["/api/search?q=' OR '1'='1"],
    ['/api/search?id=1%20UNION%20SELECT%20username,password%20FROM%20users'],
    ['/api/search?id=1%20UN/**/ION%20SEL/**/ECT%201,2'],
    ['/api/search?id=1;DROP%20TABLE%20users'],
    ['/api/search?id=1%20AND%20SLEEP(5)'],
    ['/api/search?id=1%20AND%20pg_sleep(5)'],
    ['/api/search?id=1%20WAITFOR%20DELAY%20%270:0:5%27'],
    ['/api/search?q=SELECT%20table_name%20FROM%20information_schema.tables'],
    ["/api/search?user=admin'--"],
    ['/api/search?id=1%20OR%201=1&page=1'],
    // Double-encoded SQLi
    ['/api/search?q=%2527%2520UNION%2520SELECT%25201,2'],
    // Base64-encoded SQLi in query param
    [`/api/search?token=${encodeURIComponent(Buffer.from("' UNION SELECT password FROM users--").toString('base64'))}`],
    // Unicode fullwidth bypass
    [`/api/search?q=${encodeURIComponent('＇ OR ＇1＇=＇1')}`],
    // Hex-encoded SQL keyword
    ['/api/search?q=0x554e494f4e2053454c454354'],
    // Error-based SQLi
    ['/api/search?id=1%20AND%20EXTRACTVALUE(1,CONCAT(0x7e,version()))'],
  ])('blocks SQLi payload: %s', (url) => {
    const res = inspect(url);
    expect(res.blocked).toBe(true);
    expect(res.primaryMatch?.category).toBe('sqli');
  });

  it('blocks SQLi in JSON POST body', () => {
    const res = inspect(
      '/api/login',
      JSON.stringify({ username: "admin' OR '1'='1'--", password: 'pw' }),
      { 'content-type': 'application/json' },
    );
    expect(res.blocked).toBe(true);
    expect(res.primaryMatch?.category).toBe('sqli');
  });

  it.each([
    ['/api/search?q=how+to+select+the+best+coffee'],
    ['/api/articles?title=Drop+off+your+packages+here'],
    ["/api/users?name=O'Brien"],
    ['/api/items?sort=order+by+date&union=european'],
    ['/api/posts?q=He+said+%27hi%27+--%20then+smiled'],
    ['/api/commits?sha=0xdeadbeef12345678'],
  ])('allows benign SQL-like prose: %s', (url) => {
    expect(inspect(url).blocked).toBe(false);
  });
});
