import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
}).security;

function inspectRaw(rawUrl: string, rawHeaders: string[], headers: Record<string, string | string[] | undefined>) {
  return new WafEngine(CFG).inspect({
    method: 'GET',
    rawUrl,
    headers,
    rawHeaders,
    clientIp: '198.51.100.15',
    bodyText: null,
    config: CFG,
  });
}

describe('Header injection & smuggling rule', () => {
  it('blocks CRLF in URL and headers (single and double encoded)', () => {
    expect(
      inspectRaw('/redirect?to=/home%0d%0aSet-Cookie:%20admin=1', ['host', 'app.example.com'], {
        host: 'app.example.com',
      }).primaryMatch?.ruleId,
    ).toBe('header_injection.crlf_url');

    expect(
      inspectRaw('/ok', ['host', 'app.example.com', 'x-custom', 'val%250d%250aInjected: 1'], {
        host: 'app.example.com',
        'x-custom': 'val%250d%250aInjected: 1',
      }).blocked,
    ).toBe(true);
  });

  it('blocks control characters, duplicate Host, invalid Host, and TE+CL smuggling', () => {
    expect(
      inspectRaw('/ok', ['host', 'app.example.com', 'x-bad', 'hello\x07world'], {
        host: 'app.example.com',
        'x-bad': 'hello\x07world',
      }).primaryMatch?.ruleId,
    ).toBe('header_injection.control_char');

    expect(
      inspectRaw('/ok', ['host', 'a.com', 'host', 'b.com'], { host: 'a.com' }).primaryMatch?.ruleId,
    ).toBe('header_injection.duplicate_host');

    expect(
      inspectRaw('/ok', ['host', 'evil.com@good.com'], { host: 'evil.com@good.com' }).primaryMatch
        ?.ruleId,
    ).toBe('header_injection.invalid_host');

    expect(
      inspectRaw(
        '/ok',
        ['host', 'app.example.com', 'transfer-encoding', 'chunked', 'content-length', '10'],
        { host: 'app.example.com', 'transfer-encoding': 'chunked', 'content-length': '10' },
      ).primaryMatch?.ruleId,
    ).toBe('header_injection.smuggling_cl_te');

    expect(
      inspectRaw(
        '/ok',
        ['host', 'app.example.com', 'content-length', '5', 'content-length', '12'],
        { host: 'app.example.com', 'content-length': '5' },
      ).primaryMatch?.ruleId,
    ).toBe('header_injection.smuggling_dup_cl');
  });
});
