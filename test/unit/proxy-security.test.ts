import { describe, expect, it } from 'vitest';
import { Router } from '../../src/proxy/router.js';
import type { RouteConfig } from '../../src/config/schema.js';
import { loadConfigFromObject } from '../../src/config/loader.js';
import {
  applySecurityResponseHeaders,
  evaluateCors,
  verifyAdminAuth,
} from '../../src/security/index.js';

const BASE_CFG = loadConfigFromObject({
  upstreams: {
    web: { url: 'http://127.0.0.1:3000' },
    api: { url: 'http://127.0.0.1:3001' },
  },
  routes: [{ name: 'web', pathPrefix: '/', upstream: 'web' }],
  security: {
    cors: {
      enabled: true,
      allowedOrigins: ['https://app.example.com', '*.trusted.example'],
      allowCredentials: true,
    },
  },
});

describe('Router', () => {
  const routes: RouteConfig[] = [
    {
      name: 'web',
      pathPrefix: '/',
      upstream: 'web',
      stripPrefix: false,
      preserveHost: true,
      websocket: true,
      inspectBody: true,
      onInspectOverflow: 'inspect_prefix',
      isAuthRoute: false,
      requireAdminAuth: false,
      disabledRules: [],
      extraHeaders: {},
    },
    {
      name: 'api',
      pathPrefix: '/api',
      upstream: 'api',
      stripPrefix: true,
      preserveHost: true,
      methods: ['GET', 'POST'],
      websocket: true,
      inspectBody: true,
      onInspectOverflow: 'inspect_prefix',
      isAuthRoute: false,
      requireAdminAuth: false,
      disabledRules: [],
      extraHeaders: {},
    },
    {
      name: 'api-v2',
      pathPrefix: '/api/v2',
      upstream: 'api',
      stripPrefix: false,
      preserveHost: true,
      websocket: true,
      inspectBody: true,
      onInspectOverflow: 'inspect_prefix',
      isAuthRoute: false,
      requireAdminAuth: false,
      disabledRules: [],
      extraHeaders: {},
    },
  ];
  const router = new Router(routes);

  it('picks longest prefix, respects segment boundaries, strips prefix, and checks methods', () => {
    const v2 = router.match('/api/v2/users', 'a=1', 'GET');
    expect(v2?.route.name).toBe('api-v2');
    expect(v2?.upstreamPath).toBe('/api/v2/users?a=1');

    const v1 = router.match('/api/users', 'page=2', 'POST');
    expect(v1?.route.name).toBe('api');
    expect(v1?.upstreamPath).toBe('/users?page=2');
    expect(v1?.methodAllowed).toBe(true);

    const del = router.match('/api/users', '', 'DELETE');
    expect(del?.methodAllowed).toBe(false);

    // /api-docs must NOT match /api prefix!
    const docs = router.match('/api-docs', '', 'GET');
    expect(docs?.route.name).toBe('web');
  });
});

describe('Security headers, CORS, and Admin auth', () => {
  it('strips fingerprint headers, passes through upstream CSP, and adds defaults otherwise', () => {
    const withCsp = applySecurityResponseHeaders(
      {
        server: 'nginx/1.25',
        'x-powered-by': 'Express',
        'content-security-policy': "default-src 'https://cdn.example.com'",
      },
      BASE_CFG.security.headers,
      { isHttps: true },
    );
    expect(withCsp.server).toBeUndefined();
    expect(withCsp['x-powered-by']).toBeUndefined();
    expect(withCsp['content-security-policy']).toBe("default-src 'https://cdn.example.com'");
    expect(withCsp['strict-transport-security']).toContain('max-age=31536000');
    expect(withCsp['x-content-type-options']).toBe('nosniff');
    expect(withCsp['x-frame-options']).toBe('DENY');

    const withoutCsp = applySecurityResponseHeaders({}, BASE_CFG.security.headers, { isHttps: false });
    expect(withoutCsp['strict-transport-security']).toBeUndefined();
    expect(withoutCsp['content-security-policy']).toContain("default-src 'self'");
  });

  it('handles CORS origins, wildcard subdomains, credentials, and preflight OPTIONS', () => {
    const preflight = evaluateCors(
      'OPTIONS',
      {
        origin: 'https://sub.trusted.example',
        'access-control-request-method': 'POST',
      },
      BASE_CFG.security.cors,
    );
    expect(preflight.isPreflight).toBe(true);
    expect(preflight.allowed).toBe(true);
    expect(preflight.headers['Access-Control-Allow-Origin']).toBe('https://sub.trusted.example');
    expect(preflight.headers['Access-Control-Allow-Credentials']).toBe('true');

    const denied = evaluateCors(
      'OPTIONS',
      {
        origin: 'https://evil.example.org',
        'access-control-request-method': 'POST',
      },
      BASE_CFG.security.cors,
    );
    expect(denied.allowed).toBe(false);

    // Never reflect literal '*' when allowCredentials is true.
    const starCreds = evaluateCors(
      'GET',
      { origin: 'https://client.example' },
      { ...BASE_CFG.security.cors, allowedOrigins: ['*'], allowCredentials: true },
    );
    expect(starCreds.headers['Access-Control-Allow-Origin']).toBe('https://client.example');
  });

  it('verifies API keys and Basic Auth in constant time', () => {
    const authCfg = {
      enabled: true,
      mode: 'any' as const,
      apiKeys: ['key-alpha-123'],
      basicUsers: [{ username: 'admin', password: 'secret-password' }],
      exemptHealth: true,
      exemptReady: true,
      realm: 'Aegis',
    };

    expect(verifyAdminAuth({ 'x-api-key': 'key-alpha-123' }, authCfg).authenticated).toBe(true);
    expect(verifyAdminAuth({ authorization: 'Bearer key-alpha-123' }, authCfg).authenticated).toBe(true);
    expect(
      verifyAdminAuth(
        { authorization: `Basic ${Buffer.from('admin:secret-password').toString('base64')}` },
        authCfg,
      ).authenticated,
    ).toBe(true);
    expect(verifyAdminAuth({ 'x-api-key': 'wrong-key' }, authCfg).authenticated).toBe(false);
    expect(
      verifyAdminAuth({ authorization: `Basic ${Buffer.from('admin:wrong').toString('base64')}` }, authCfg)
        .authenticated,
    ).toBe(false);
  });
});
