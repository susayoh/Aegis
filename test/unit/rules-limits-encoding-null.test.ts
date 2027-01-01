import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
  security: {
    limits: {
      maxUrlLength: 200,
      maxHeaderCount: 10,
      maxHeaderSizeBytes: 128,
      maxTotalHeadersBytes: 512,
      maxQueryParams: 5,
      maxBodyBytes: 1024,
      strictJsonBody: true,
    },
  },
}).security;

function inspect(rawUrl: string, rawHeaders: string[] = ['host', 'app.example.com'], bodyText: string | null = null, contentType = 'application/json') {
  const headers: Record<string, string> = {};
  for (let i = 0; i < rawHeaders.length; i += 2) {
    headers[rawHeaders[i]!.toLowerCase()] = rawHeaders[i + 1]!;
  }
  if (bodyText !== null && !headers['content-type']) {
    headers['content-type'] = contentType;
    rawHeaders = [...rawHeaders, 'content-type', contentType];
  }
  return new WafEngine(CFG).inspect({
    method: bodyText ? 'POST' : 'GET',
    rawUrl,
    headers,
    rawHeaders,
    clientIp: '198.51.100.16',
    bodyText,
    config: CFG,
  });
}

describe('Request limits, malformed encoding & null bytes', () => {
  it('blocks oversized URL, headers, query param count, and body Content-Length', () => {
    expect(inspect(`/${'a'.repeat(210)}`).primaryMatch?.ruleId).toBe('limits.url_length');
    expect(inspect('/?a=1&b=2&c=3&d=4&e=5&f=6').primaryMatch?.ruleId).toBe('limits.query_param_count');
    expect(
      inspect('/ok', ['host', 'app.example.com', 'x-big', 'v'.repeat(150)]).primaryMatch?.ruleId,
    ).toBe('limits.header_size');
    expect(
      inspect('/ok', ['host', 'app.example.com', 'content-length', '2048']).primaryMatch?.statusCode,
    ).toBe(413);
  });

  it('blocks malformed percent-encoding, invalid UTF-8, over-encoding, and invalid JSON', () => {
    expect(inspect('/search?q=%ZZ').primaryMatch?.ruleId).toBe('encoding.malformed_percent');
    expect(inspect('/%c0%afetc/passwd').primaryMatch?.ruleId).toBe('encoding.invalid_utf8');
    expect(inspect('/search?q=%2525252525253c').primaryMatch?.ruleId).toBe('encoding.over_encoded');
    expect(inspect('/api/data', ['host', 'app.example.com'], '{bad json').primaryMatch?.ruleId).toBe(
      'encoding.invalid_json',
    );
  });

  it('blocks null bytes in path, query, double-encoded, base64, headers, and body', () => {
    expect(inspect('/file.png%00.txt').primaryMatch?.ruleId).toBe('nullbyte.detected');
    expect(inspect('/file?name=a%2500b').primaryMatch?.ruleId).toBe('nullbyte.detected');
    expect(
      inspect(`/file?b=${encodeURIComponent(Buffer.from('file.php\x00.png').toString('base64'))}`)
        .primaryMatch?.ruleId,
    ).toBe('nullbyte.detected');
    expect(
      inspect('/api/data', ['host', 'app.example.com'], '{"name":"alice\\u0000"}').primaryMatch?.ruleId,
    ).toBe('nullbyte.detected');
    expect(
      inspect('/ok', ['host', 'app.example.com', 'x-note', 'foo%00bar']).primaryMatch?.ruleId,
    ).toBe('nullbyte.detected');
  });
});
