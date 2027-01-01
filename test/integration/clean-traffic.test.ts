import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { AegisServer } from '../../src/proxy/server.js';
import { httpRequest } from '../helpers/http-client.js';
import { startDummyUpstream, type UpstreamInstance } from './dummy-upstream.js';

describe('Clean traffic regression suite (zero false positives)', () => {
  let upstream: UpstreamInstance;
  let proxy: AegisServer;
  let proxyUrl: string;

  beforeAll(async () => {
    upstream = await startDummyUpstream('clean-app');
    const cfg = loadConfigFromObject({
      server: { host: '127.0.0.1', port: 0 },
      upstreams: { app: { url: upstream.url } },
      routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
      security: {
        mode: 'enforce',
        rateLimit: {
          enabled: true,
          tiers: { default: { capacity: 500, refillPerSecond: 500 } },
        },
      },
      logging: {
        accessLog: { enabled: false, stdout: false },
        securityLog: { enabled: false, stdout: false },
      },
      hotReload: { enabled: false },
    });
    proxy = new AegisServer({ config: cfg });
    proxyUrl = (await proxy.start()).url;
  });

  afterAll(async () => {
    await proxy.stop();
    await upstream.close();
  });

  const cleanGetPaths = [
    '/',
    '/about',
    '/docs/getting-started',
    '/api/v1/users',
    '/api/v1/users/12345?include=profile,settings',
    '/api/search?q=how+to+select+the+best+coffee+beans',
    '/api/search?q=union+of+european+football+associations',
    "/api/users?name=O'Brien&city=St.+John's",
    '/api/articles?title=Drop+off+library+books+before+5pm',
    '/api/items?sort=order+by+price&dir=asc&page=2&limit=25',
    '/api/books?q=JavaScript:+The+Good+Parts',
    '/api/math?expr=100%25+pure+%26+simple',
    '/api/commits?sha=0xdeadbeef12345678&hash=5f4dcc3b5aa765d61d8327deb882cf99',
    '/api/notes?text=Wait...let+me+check+that+again',
    '/api/redirect?url=https://example.com/welcome',
    '/api/pagination?cursor=eyJwYWdlIjoyLCJsaW1pdCI6MjV9',
    '/assets/js/app.bundle.min.js',
    '/assets/css/theme.css?v=2.4.1',
    '/favicon.ico',
  ];

  it.each(cleanGetPaths)('allows clean GET %s without false positive', async (urlPath) => {
    const res = await httpRequest({
      url: `${proxyUrl}${urlPath}`,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0',
        Accept: 'text/html,application/json,*/*',
        'Accept-Language': 'en-US,en;q=0.9',
        Referer: `${proxyUrl}/`,
      },
    });
    expect(res.statusCode, `False positive on ${urlPath}: ${res.body}`).toBe(200);
  });

  it('allows clean JSON POST bodies including prose, apostrophes, discounts, URLs, and multiline notes', async () => {
    const payloads = [
      {
        author: "Conan O'Brien",
        comment: 'Great post! I would select option A or option B, then drop off my laptop.',
      },
      {
        discount: '50% off summer sale!',
        note: 'Use code SUMMER50 & save $20 today.',
      },
      {
        title: 'Engineering Guide',
        body: 'Step 1: Open settings.\nid: 102\ntype: configuration\nClick on the save button.',
      },
      {
        repo: 'https://github.com/susayoh/Aegis',
        filePath: 'C:\\Users\\alice\\Documents\\report.pdf',
      },
      {
        email: 'user+tag@example.com',
        bio: 'Building distributed systems in Node.js (TypeScript) and Go.',
      },
      {
        book: 'JavaScript: The Good Parts',
        review: 'She said "hello" -- then explained how focus styles work.',
      },
    ];

    for (const payload of payloads) {
      const res = await httpRequest({
        url: `${proxyUrl}/api/posts`,
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'User-Agent': 'curl/8.7.1',
          Authorization: 'Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
        },
        body: JSON.stringify(payload),
      });
      expect(res.statusCode, `False positive on body ${JSON.stringify(payload)}: ${res.body}`).toBe(200);
    }
  });

  it('allows clean URL-encoded form POST submissions', async () => {
    const body = 'firstName=Sarah&lastName=O%27Connor&bio=Select+your+favorite+movie+%26+share+notes';
    const res = await httpRequest({
      url: `${proxyUrl}/api/profile`,
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'User-Agent': 'Mozilla/5.0',
      },
      body,
    });
    expect(res.statusCode).toBe(200);
  });
});
