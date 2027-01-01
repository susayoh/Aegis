import { describe, expect, it } from 'vitest';
import { RateLimiter } from '../../src/security/rate-limiter.js';
import type { RouteConfig } from '../../src/config/schema.js';

describe('RateLimiter token bucket', () => {
  it('enforces per-IP per-route bucket capacity and refills over time', () => {
    let now = 1000;
    const limiter = new RateLimiter(
      {
        enabled: true,
        maxBuckets: 1000,
        tiers: {
          default: { capacity: 3, refillPerSecond: 1 },
          auth: { capacity: 2, refillPerSecond: 0.2 },
          strict: { capacity: 2, refillPerSecond: 0.5 },
          relaxed: { capacity: 10, refillPerSecond: 5 },
        },
        authPathPatterns: ['^/login(?:/|$)', '^/api/auth(?:/|$)'],
      },
      () => now,
    );

    const route: RouteConfig = {
      name: 'api',
      pathPrefix: '/api',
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
    };

    expect(limiter.consume('198.51.100.1', '/api/items', route).allowed).toBe(true);
    expect(limiter.consume('198.51.100.1', '/api/items', route).allowed).toBe(true);
    expect(limiter.consume('198.51.100.1', '/api/items', route).allowed).toBe(true);
    const blocked = limiter.consume('198.51.100.1', '/api/items', route);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThanOrEqual(1);

    // Different IP is unaffected.
    expect(limiter.consume('198.51.100.2', '/api/items', route).allowed).toBe(true);

    // After 1 second, 1 token refills.
    now += 1000;
    expect(limiter.consume('198.51.100.1', '/api/items', route).allowed).toBe(true);
    expect(limiter.consume('198.51.100.1', '/api/items', route).allowed).toBe(false);
  });

  it('automatically applies stricter auth tier to login/auth endpoints', () => {
    let now = 1000;
    const limiter = new RateLimiter(
      {
        enabled: true,
        maxBuckets: 1000,
        tiers: {
          default: { capacity: 10, refillPerSecond: 10 },
          auth: { capacity: 2, refillPerSecond: 0.1 },
          strict: { capacity: 2, refillPerSecond: 0.5 },
          relaxed: { capacity: 50, refillPerSecond: 20 },
        },
        authPathPatterns: ['^/login(?:/|$)', '^/api/auth(?:/|$)'],
      },
      () => now,
    );

    const route: RouteConfig = {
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
    };

    const first = limiter.consume('198.51.100.3', '/login', route);
    expect(first.tier).toBe('auth');
    expect(first.ruleId).toBe('ratelimit.auth');
    expect(first.allowed).toBe(true);
    expect(limiter.consume('198.51.100.3', '/login', route).allowed).toBe(true);
    const third = limiter.consume('198.51.100.3', '/login', route);
    expect(third.allowed).toBe(false);

    // Normal route for same IP still has its own separate bucket!
    expect(limiter.consume('198.51.100.3', '/products', route).allowed).toBe(true);
  });
});
