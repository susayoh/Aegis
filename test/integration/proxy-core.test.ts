import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { ConfigManager } from '../../src/config/manager.js';
import { loadConfigFromFile, loadConfigFromObject } from '../../src/config/loader.js';
import { AegisServer } from '../../src/proxy/server.js';
import { httpRequest, wsEchoRoundTrip } from '../helpers/http-client.js';
import { startDummyUpstream, type UpstreamInstance } from './dummy-upstream.js';

describe('Aegis core reverse proxy integration', () => {
  let webUpstream: UpstreamInstance;
  let apiUpstream: UpstreamInstance;
  let proxy: AegisServer;
  let proxyPort: number;
  let proxyUrl: string;
  let tmpDir: string;
  let configPath: string;
  let accessLogPath: string;
  let securityLogPath: string;

  beforeAll(async () => {
    webUpstream = await startDummyUpstream('web');
    apiUpstream = await startDummyUpstream('api');
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-core-'));
    configPath = path.join(tmpDir, 'aegis.json');
    accessLogPath = path.join(tmpDir, 'access.jsonl');
    securityLogPath = path.join(tmpDir, 'security.jsonl');

    const rawConfig = {
      server: {
        host: '127.0.0.1',
        port: 0,
        shutdownTimeoutMs: 3000,
      },
      upstreams: {
        web: { url: webUpstream.url, healthPath: '/health', keepAlive: true, maxSockets: 16 },
        api: { url: apiUpstream.url, healthPath: '/health', keepAlive: true, maxSockets: 16, timeoutMs: 250 },
      },
      routes: [
        {
          name: 'api-strip',
          pathPrefix: '/api',
          upstream: 'api',
          stripPrefix: true,
          extraHeaders: { 'X-Aegis-Route': 'api-strip' },
        },
        {
          name: 'upload',
          pathPrefix: '/upload',
          upstream: 'api',
          inspectBody: false,
          maxBodyBytes: 2 * 1024 * 1024,
        },
        {
          name: 'protected',
          pathPrefix: '/secret',
          upstream: 'api',
          requireAdminAuth: true,
        },
        {
          name: 'web',
          pathPrefix: '/',
          upstream: 'web',
        },
      ],
      security: {
        mode: 'enforce',
        cors: {
          enabled: true,
          allowedOrigins: ['https://frontend.example.com'],
          allowCredentials: true,
        },
        rateLimit: {
          enabled: true,
          tiers: {
            default: { capacity: 500, refillPerSecond: 500 },
          },
        },
      },
      admin: {
        enabled: true,
        auth: {
          enabled: true,
          mode: 'any',
          apiKeys: ['integration-admin-key'],
          basicUsers: [{ username: 'ops', password: 'ops-password' }],
          exemptHealth: true,
          exemptReady: true,
        },
      },
      logging: {
        accessLog: { enabled: true, stdout: false, file: accessLogPath },
        securityLog: { enabled: true, stdout: false, file: securityLogPath },
      },
      hotReload: { enabled: true, debounceMs: 50, watchSignals: false },
    };

    fs.writeFileSync(configPath, JSON.stringify(rawConfig, null, 2));
    const manager = ConfigManager.fromFile(configPath, {});
    proxy = new AegisServer({ configManager: manager });
    const bound = await proxy.start();
    proxyPort = bound.port;
    proxyUrl = bound.url;
  });

  afterAll(async () => {
    await proxy.stop();
    await webUpstream.close();
    await apiUpstream.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('routes by longest prefix, strips prefix, injects forwarding headers, and strips fingerprints', async () => {
    const webRes = await httpRequest({ url: `${proxyUrl}/hello?tab=home` });
    expect(webRes.statusCode).toBe(200);
    const webJson = JSON.parse(webRes.body);
    expect(webJson.upstream).toBe('web');
    expect(webJson.url).toBe('/hello?tab=home');
    expect(webJson.requestId).toBeTruthy();

    // Fingerprint headers stripped, security headers added.
    expect(webRes.headers['server']).toBeUndefined();
    expect(webRes.headers['x-powered-by']).toBeUndefined();
    expect(webRes.headers['x-aspnet-version']).toBeUndefined();
    expect(webRes.headers['strict-transport-security']).toContain('max-age=');
    expect(webRes.headers['x-content-type-options']).toBe('nosniff');
    expect(webRes.headers['x-frame-options']).toBe('DENY');
    expect(webRes.headers['content-security-policy']).toContain("default-src 'self'");

    // /api strips prefix and routes to api upstream.
    const apiRes = await httpRequest({ url: `${proxyUrl}/api/users?active=true` });
    expect(apiRes.statusCode).toBe(200);
    const apiJson = JSON.parse(apiRes.body);
    expect(apiJson.upstream).toBe('api');
    expect(apiJson.url).toBe('/users?active=true');
    expect(apiJson.extraHeader).toBe('api-strip');
  });

  it('passes through upstream CSP header untouched', async () => {
    const res = await httpRequest({ url: `${proxyUrl}/csp-custom` });
    expect(res.statusCode).toBe(200);
    expect(res.headers['content-security-policy']).toBe("default-src 'self' https://cdn.example.com");
  });

  it('streams downloads and large uploads without full buffering', async () => {
    const dl = await httpRequest({ url: `${proxyUrl}/stream-download` });
    expect(dl.statusCode).toBe(200);
    expect(dl.body).toContain('chunk-0-web');
    expect(dl.body).toContain('chunk-4-web');

    // 256 KB upload > default 64 KB inspect buffer, routed to inspectBody: false
    const largePayload = Buffer.alloc(256 * 1024, 'A');
    const ul = await httpRequest({
      url: `${proxyUrl}/upload/blob`,
      method: 'POST',
      headers: { 'Content-Type': 'application/octet-stream' },
      body: largePayload,
    });
    expect(ul.statusCode).toBe(200);
    expect(JSON.parse(ul.body).receivedBytes).toBe(largePayload.length);
  });

  it('inspects prefix and streams remainder when body exceeds maxInspectBodyBytes', async () => {
    const payload = `{"note":"${'x'.repeat(90 * 1024)}"}`;
    const res = await httpRequest({
      url: `${proxyUrl}/api/stream-upload`,
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: payload,
    });
    expect(res.statusCode).toBe(200);
    expect(JSON.parse(res.body).receivedBytes).toBe(Buffer.byteLength(payload));
  });

  it('proxies WebSocket upgrades end-to-end', async () => {
    const ws = await wsEchoRoundTrip(proxyPort, '/ws/chat', 'hello-aegis');
    expect(ws.statusCode).toBe(101);
    expect(ws.echoed).toBe('echo:hello-aegis');
  });

  it('handles CORS preflight and rejects disallowed origins on preflight', async () => {
    const ok = await httpRequest({
      url: `${proxyUrl}/api/items`,
      method: 'OPTIONS',
      headers: {
        Origin: 'https://frontend.example.com',
        'Access-Control-Request-Method': 'POST',
      },
    });
    expect(ok.statusCode).toBe(204);
    expect(ok.headers['access-control-allow-origin']).toBe('https://frontend.example.com');
    expect(ok.headers['access-control-allow-credentials']).toBe('true');

    const bad = await httpRequest({
      url: `${proxyUrl}/api/items`,
      method: 'OPTIONS',
      headers: {
        Origin: 'https://evil.example.net',
        'Access-Control-Request-Method': 'POST',
      },
    });
    expect(bad.statusCode).toBe(403);
  });

  it('returns 504 Gateway Timeout on slow upstream responses', async () => {
    const res = await httpRequest({ url: `${proxyUrl}/api/slow?ms=700`, timeoutMs: 3000 });
    expect(res.statusCode).toBe(504);
  });

  it('gates admin endpoints and protected routes with API key / Basic Auth while exempting health/ready', async () => {
    const health = await httpRequest({ url: `${proxyUrl}/_aegis/health` });
    expect(health.statusCode).toBe(200);
    expect(JSON.parse(health.body).status).toBe('ok');

    const ready = await httpRequest({ url: `${proxyUrl}/_aegis/ready` });
    expect(ready.statusCode).toBe(200);
    expect(JSON.parse(ready.body).status).toBe('ready');

    const unauthMetrics = await httpRequest({ url: `${proxyUrl}/_aegis/metrics` });
    expect(unauthMetrics.statusCode).toBe(401);

    const authMetrics = await httpRequest({
      url: `${proxyUrl}/_aegis/metrics?format=prometheus`,
      headers: { 'X-API-Key': 'integration-admin-key' },
    });
    expect(authMetrics.statusCode).toBe(200);
    expect(authMetrics.body).toContain('aegis_requests_total');

    const dash = await httpRequest({
      url: `${proxyUrl}/_aegis/dashboard`,
      headers: {
        Authorization: `Basic ${Buffer.from('ops:ops-password').toString('base64')}`,
      },
    });
    expect(dash.statusCode).toBe(200);
    expect(dash.body).toContain('Aegis WAF');

    const secretUnauth = await httpRequest({ url: `${proxyUrl}/secret/panel` });
    expect(secretUnauth.statusCode).toBe(401);
    const secretAuth = await httpRequest({
      url: `${proxyUrl}/secret/panel`,
      headers: { 'X-API-Key': 'integration-admin-key' },
    });
    expect(secretAuth.statusCode).toBe(200);

    const summaryUnauth = await httpRequest({ url: `${proxyUrl}/_aegis/api/config-summary` });
    expect(summaryUnauth.statusCode).toBe(401);

    const summaryAuth = await httpRequest({
      url: `${proxyUrl}/_aegis/api/config-summary`,
      headers: { 'X-API-Key': 'integration-admin-key' },
    });
    expect(summaryAuth.statusCode).toBe(200);
    expect(summaryAuth.body).not.toContain('integration-admin-key');
    expect(summaryAuth.body).not.toContain('ops-password');
    const summaryJson = JSON.parse(summaryAuth.body);
    expect(summaryJson.routes.length).toBeGreaterThanOrEqual(4);
    expect(summaryJson.upstreams.length).toBe(2);
    expect(summaryJson.rules.sqli).toBe(true);
  });

  it('hot-reloads config changes via Admin API without restart', async () => {
    const current = JSON.parse(fs.readFileSync(configPath, 'utf8'));
    current.security.mode = 'monitor';
    fs.writeFileSync(configPath, JSON.stringify(current, null, 2));

    const reload = await httpRequest({
      url: `${proxyUrl}/_aegis/api/reload`,
      method: 'POST',
      headers: { 'X-API-Key': 'integration-admin-key' },
    });
    expect(reload.statusCode).toBe(200);
    expect(JSON.parse(reload.body).reloaded).toBe(true);
    expect(proxy.configManager.config.security.mode).toBe('monitor');

    // In monitor mode, SQLi is logged but allowed through.
    const monitored = await httpRequest({ url: `${proxyUrl}/api/search?q=' OR '1'='1` });
    expect(monitored.statusCode).toBe(200);

    // Restore enforce mode and reload.
    current.security.mode = 'enforce';
    fs.writeFileSync(configPath, JSON.stringify(current, null, 2));
    expect(proxy.configManager.reload()).toBe(true);
    expect(loadConfigFromFile(configPath, {}).security.mode).toBe('enforce');
  });

  it('returns 502 Bad Gateway when upstream is unreachable', async () => {
    const deadCfg = loadConfigFromObject({
      server: { host: '127.0.0.1', port: 0 },
      upstreams: { dead: { url: 'http://127.0.0.1:1', connectTimeoutMs: 500, timeoutMs: 500 } },
      routes: [{ name: 'all', pathPrefix: '/', upstream: 'dead' }],
      logging: { accessLog: { stdout: false }, securityLog: { stdout: false } },
    });
    const deadProxy = new AegisServer({ config: deadCfg });
    const bound = await deadProxy.start();
    try {
      const res = await httpRequest({ url: `${bound.url}/ping` });
      expect(res.statusCode).toBe(502);
    } finally {
      await deadProxy.stop();
    }
  });
});
