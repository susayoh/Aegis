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
  const rawHeaders = Object.entries(headers).flat();
  return new WafEngine(CFG).inspect({
    method: bodyText ? 'POST' : 'GET',
    rawUrl,
    headers,
    rawHeaders,
    clientIp: '198.51.100.11',
    bodyText,
    config: CFG,
  });
}

describe('XSS rule', () => {
  it.each([
    ['/search?q=%3Cscript%3Ealert(1)%3C/script%3E'],
    ['/search?q=%253Cscript%253Ealert(1)%253C/script%253E'],
    ['/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E'],
    ['/search?q=%3Csvg%20onload=alert(1)%3E'],
    ['/search?q=%3Ciframe%20src=https://evil.test%3E%3C/iframe%3E'],
    ['/search?next=javascript:alert(1)'],
    ['/search?next=data:text/html,%3Cscript%3Ealert(1)%3C/script%3E'],
    ['/search?q=%26%23x3c%3Bscript%26%23x3e%3Balert(1)%26%23x3c%3B/script%26%23x3e%3B'],
    [`/search?q=${encodeURIComponent('＜script＞alert(1)＜/script＞')}`],
    [`/search?p=${encodeURIComponent(Buffer.from('<script>alert(1)</script>').toString('base64'))}`],
    ['/search?q=document.cookie'],
    ['/search?q=%22%20onfocus=alert(1)'],
  ])('blocks XSS payload: %s', (url) => {
    const res = inspect(url);
    expect(res.blocked).toBe(true);
    expect(res.primaryMatch?.category).toBe('xss');
  });

  it('blocks XSS in JSON body and User-Agent', () => {
    expect(
      inspect('/api/comment', JSON.stringify({ text: '<svg/onload=alert(1)>' }), {
        'content-type': 'application/json',
      }).blocked,
    ).toBe(true);
    expect(inspect('/api/hello', null, { 'user-agent': '<script>alert(1)</script>' }).blocked).toBe(true);
  });

  it.each([
    ['/books?title=JavaScript:+The+Good+Parts'],
    ['/docs?q=click+on+the+submit+button'],
    ['/math?expr=a+%3C+b+and+c+%3E+d'],
    ['/css?note=onfocus+behavior+is+accessible'],
  ])('allows benign text: %s', (url) => {
    expect(inspect(url).blocked).toBe(false);
  });
});
