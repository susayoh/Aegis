import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { AegisServer } from '../../src/proxy/server.js';
import { httpRequest, sendRawHttpRequest, wsEchoRoundTrip } from '../helpers/http-client.js';
import { startDummyUpstream, type UpstreamInstance } from './dummy-upstream.js';

describe('Aegis WAF enforcement, bans, rate limits & logs', () => {
  let upstream: UpstreamInstance;
  let proxy: AegisServer;
  let proxyPort: number;
  let proxyUrl: string;
  let tmpDir: string;
  let accessLogPath: string;
  let securityLogPath: string;

  beforeAll(async () => {
    upstream = await startDummyUpstream('target');
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-waf-'));
    accessLogPath = path.join(tmpDir, 'access.jsonl');
    securityLogPath = path.join(tmpDir, 'security.jsonl');

    const cfg = loadConfigFromObject({
      server: {
        host: '127.0.0.1',
        port: 0,
        trustProxy: true,
        trustedProxies: ['127.0.0.1/32'],
      },
      upstreams: {
        app: { url: upstream.url },
      },
      routes: [
        { name: 'auth', pathPrefix: '/auth', upstream: 'app', isAuthRoute: true },
        { name: 'app', pathPrefix: '/', upstream: 'app' },
      ],
      security: {
        mode: 'enforce',
        ipFilter: {
          denylist: ['203.0.113.99'],
        },
        bans: {
          enabled: true,
          violationThreshold: 3,
          violationWindowMs: 60000,
          durationsSec: [60, 300],
          honeypotInstantBan: true,
        },
        rateLimit: {
          enabled: true,
          tiers: {
            default: { capacity: 100, refillPerSecond: 100 },
            auth: { capacity: 2, refillPerSecond: 0.1 },
          },
        },
        limits: {
          maxHeaderSizeBytes: 1024,
          maxBodyBytes: 4096,
        },
      },
      logging: {
        accessLog: { enabled: true, stdout: false, file: accessLogPath },
        securityLog: { enabled: true, stdout: false, file: securityLogPath },
      },
      admin: {
        enabled: true,
        auth: { enabled: false },
      },
      hotReload: { enabled: false },
    });

    proxy = new AegisServer({ config: cfg });
    const bound = await proxy.start();
    proxyPort = bound.port;
    proxyUrl = bound.url;
  });

  afterAll(async () => {
    await proxy.stop();
    await upstream.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  const asIp = (ip: string) => ({ 'X-Forwarded-For': ip, 'User-Agent': 'Mozilla/5.0 Test' });

  it('blocks every core WAF attack category end-to-end', async () => {
    const cases = [
      { ip: '198.51.100.1', path: '/search?q=1%20UNION%20SELECT%20password%20FROM%20users', expected: 403 },
      { ip: '198.51.100.2', path: '/search?q=%3Cscript%3Ealert(1)%3C/script%3E', expected: 403 },
      { ip: '198.51.100.3', path: '/%252e%252e%252fetc%252fpasswd', expected: 403 },
      { ip: '198.51.100.4', path: '/ping?host=example.com;whoami', expected: 403 },
      { ip: '198.51.100.5', path: '/fetch?url=http://169.254.169.254/latest/meta-data/', expected: 403 },
      { ip: '198.51.100.6', path: '/.env', expected: 403 },
      { ip: '198.51.100.7', path: '/.git/config', expected: 403 },
      { ip: '198.51.100.8', path: '/file.png%00.jpg', expected: 400 },
      { ip: '198.51.100.9', path: '/search?q=%ZZ', expected: 400 },
      { ip: '198.51.100.10', path: '/redir?to=/a%0d%0aSet-Cookie:%20x=1', expected: 400 },
      { ip: '198.51.100.11', path: `/b64?p=${encodeURIComponent(Buffer.from('<svg onload=alert(1)>').toString('base64'))}`, expected: 403 },
    ];

    for (const c of cases) {
      const res = await httpRequest({ url: `${proxyUrl}${c.path}`, headers: asIp(c.ip) });
      expect(res.statusCode, `Expected ${c.expected} for ${c.path}`).toBe(c.expected);
    }

    // Scanner UA
    const uaRes = await httpRequest({
      url: `${proxyUrl}/`,
      headers: { 'X-Forwarded-For': '198.51.100.12', 'User-Agent': 'sqlmap/1.8' },
    });
    expect(uaRes.statusCode).toBe(403);

    // Oversized body (413)
    const bigBody = await httpRequest({
      url: `${proxyUrl}/api/data`,
      method: 'POST',
      headers: { ...asIp('198.51.100.13'), 'Content-Type': 'application/json' },
      body: JSON.stringify({ data: 'x'.repeat(5000) }),
    });
    expect(bigBody.statusCode).toBe(413);

    // Raw oversized header (431) & TE+CL smuggling (400)
    const bigHdr = await sendRawHttpRequest(
      proxyPort,
      `GET / HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nX-Forwarded-For: 198.51.100.14\r\nX-Huge: ${'A'.repeat(1200)}\r\nConnection: close\r\n\r\n`,
    );
    expect(bigHdr.statusCode).toBe(431);

    const smuggle = await sendRawHttpRequest(
      proxyPort,
      `POST / HTTP/1.1\r\nHost: 127.0.0.1:${proxyPort}\r\nX-Forwarded-For: 198.51.100.15\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0\r\n\r\n`,
    );
    expect(smuggle.statusCode).toBe(400);

    // WebSocket upgrade carrying attack payload blocked before switching protocols.
    const wsBlocked = await wsEchoRoundTrip(proxyPort, '/ws?q=<script>alert(1)</script>', 'hi', {
      'X-Forwarded-For': '198.51.100.16',
    });
    expect(wsBlocked.statusCode).toBe(403);
  });

  it('enforces IP denylist, stricter auth rate limit, auto-ban, honeypot instant ban, and unban API', async () => {
    // Denylist
    const denied = await httpRequest({ url: `${proxyUrl}/`, headers: asIp('203.0.113.99') });
    expect(denied.statusCode).toBe(403);

    // Auth rate limit (capacity 2)
    expect((await httpRequest({ url: `${proxyUrl}/auth/login`, headers: asIp('198.51.100.30') })).statusCode).toBe(200);
    expect((await httpRequest({ url: `${proxyUrl}/auth/login`, headers: asIp('198.51.100.30') })).statusCode).toBe(200);
    const rl = await httpRequest({ url: `${proxyUrl}/auth/login`, headers: asIp('198.51.100.30') });
    expect(rl.statusCode).toBe(429);
    expect(rl.headers['retry-after']).toBeTruthy();

    // Auto-ban after 3 violations (even clean requests from banned IP are now blocked!)
    const repeatIp = '198.51.100.40';
    expect((await httpRequest({ url: `${proxyUrl}/?q=' OR '1'='1`, headers: asIp(repeatIp) })).statusCode).toBe(403);
    expect((await httpRequest({ url: `${proxyUrl}/?q=' OR '1'='1`, headers: asIp(repeatIp) })).statusCode).toBe(403);
    expect((await httpRequest({ url: `${proxyUrl}/?q=' OR '1'='1`, headers: asIp(repeatIp) })).statusCode).toBe(403);
    const bannedClean = await httpRequest({ url: `${proxyUrl}/`, headers: asIp(repeatIp) });
    expect(bannedClean.statusCode).toBe(403);
    expect(bannedClean.headers['retry-after']).toBeTruthy();

    // Honeypot instant ban
    const trapIp = '198.51.100.50';
    expect((await httpRequest({ url: `${proxyUrl}/__aegis_trap`, headers: asIp(trapIp) })).statusCode).toBe(403);
    expect((await httpRequest({ url: `${proxyUrl}/`, headers: asIp(trapIp) })).statusCode).toBe(403);

    // List bans and unban via Admin API
    const bansRes = await httpRequest({ url: `${proxyUrl}/_aegis/api/bans` });
    const bans = JSON.parse(bansRes.body).bans as Array<{ ip: string }>;
    expect(bans.some((b) => b.ip === repeatIp)).toBe(true);
    expect(bans.some((b) => b.ip === trapIp)).toBe(true);

    const unbanRes = await httpRequest({
      url: `${proxyUrl}/_aegis/api/bans/${trapIp}`,
      method: 'DELETE',
    });
    expect(unbanRes.statusCode).toBe(200);
    expect((await httpRequest({ url: `${proxyUrl}/`, headers: asIp(trapIp) })).statusCode).toBe(200);
  });

  it('writes structured JSON access and security logs and records metrics accurately', async () => {
    // Allow write streams to flush before inspecting files.
    await new Promise((r) => setTimeout(r, 100));
    const accessLines = fs.readFileSync(accessLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));
    const secLines = fs.readFileSync(securityLogPath, 'utf8').trim().split('\n').map((l) => JSON.parse(l));

    expect(accessLines.length).toBeGreaterThan(15);
    expect(secLines.length).toBeGreaterThan(15);
    expect(secLines.some((e) => e.category === 'sqli')).toBe(true);
    expect(secLines.some((e) => e.eventType === 'honeypot')).toBe(true);

    const metrics = JSON.parse((await httpRequest({ url: `${proxyUrl}/_aegis/metrics` })).body);
    expect(metrics.blocksTotal).toBeGreaterThan(10);
    expect(metrics.honeypotHitsTotal).toBeGreaterThanOrEqual(1);
    expect(metrics.rateLimitHitsTotal).toBeGreaterThanOrEqual(1);
    expect(metrics.topOffendingIps.length).toBeGreaterThan(0);
    expect(metrics.latency.count).toBeGreaterThan(10);
  });
});
