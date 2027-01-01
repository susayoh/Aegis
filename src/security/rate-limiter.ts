import type { AegisConfig, RateLimitTierName, RouteConfig, TokenBucketConfig } from '../config/schema.js';
import { normalizeIp } from './ip.js';

interface BucketState {
  tokens: number;
  lastRefillMs: number;
  capacity: number;
  refillPerSecond: number;
}

export interface RateLimitDecision {
  allowed: boolean;
  enabled: boolean;
  tier: string;
  ruleId: string;
  limit: number;
  remaining: number;
  resetSec: number;
  retryAfterSec: number;
}

export class RateLimiter {
  private config: AegisConfig['security']['rateLimit'];
  private authRegexes: RegExp[] = [];
  private readonly buckets = new Map<string, BucketState>();
  private readonly nowFn: () => number;
  private opsSincePrune = 0;

  constructor(config: AegisConfig['security']['rateLimit'], nowFn: () => number = () => Date.now()) {
    this.config = config;
    this.nowFn = nowFn;
    this.compileAuthPatterns();
  }

  public reconfigure(config: AegisConfig['security']['rateLimit']): void {
    this.config = config;
    this.compileAuthPatterns();
    // Reset stale buckets if tier rates changed cleanly on reload.
    this.buckets.clear();
  }

  public isAuthPath(pathname: string): boolean {
    return this.authRegexes.some((rx) => rx.test(pathname));
  }

  public resolveBucketConfig(
    pathname: string,
    route: RouteConfig | null,
  ): { tierName: string; bucket: TokenBucketConfig | null } {
    if (route?.customRateLimit) {
      return {
        tierName: `custom:${route.name}`,
        bucket: route.customRateLimit,
      };
    }

    if (route?.rateLimitTier === 'none') {
      return { tierName: 'none', bucket: null };
    }

    if (route?.rateLimitTier) {
      return {
        tierName: route.rateLimitTier,
        bucket: this.config.tiers[route.rateLimitTier],
      };
    }

    if (route?.isAuthRoute || this.isAuthPath(pathname)) {
      return {
        tierName: 'auth',
        bucket: this.config.tiers.auth,
      };
    }

    return {
      tierName: 'default',
      bucket: this.config.tiers.default,
    };
  }

  public consume(
    rawIp: string,
    pathname: string,
    route: RouteConfig | null,
    cost = 1,
  ): RateLimitDecision {
    if (!this.config.enabled) {
      return {
        allowed: true,
        enabled: false,
        tier: 'disabled',
        ruleId: 'ratelimit.disabled',
        limit: 0,
        remaining: 0,
        resetSec: 0,
        retryAfterSec: 0,
      };
    }

    const { tierName, bucket } = this.resolveBucketConfig(pathname, route);
    if (!bucket) {
      return {
        allowed: true,
        enabled: false,
        tier: 'none',
        ruleId: 'ratelimit.none',
        limit: 0,
        remaining: 0,
        resetSec: 0,
        retryAfterSec: 0,
      };
    }

    const ip = normalizeIp(rawIp);
    const routeKey = route ? route.name : 'unmatched';
    const scope = tierName === 'auth' ? `auth:${routeKey}` : `${tierName}:${routeKey}`;
    const key = `${ip}|${scope}`;
    const now = this.nowFn();

    let state = this.buckets.get(key);
    if (!state) {
      this.maybePrune(now);
      if (this.buckets.size >= this.config.maxBuckets) {
        const oldestKey = this.buckets.keys().next().value;
        if (oldestKey !== undefined) this.buckets.delete(oldestKey);
      }
      state = {
        tokens: bucket.capacity,
        lastRefillMs: now,
        capacity: bucket.capacity,
        refillPerSecond: bucket.refillPerSecond,
      };
      this.buckets.set(key, state);
    } else {
      // Refresh LRU insertion order.
      this.buckets.delete(key);
      this.buckets.set(key, state);
      const elapsedSec = Math.max(0, (now - state.lastRefillMs) / 1000);
      state.tokens = Math.min(state.capacity, state.tokens + elapsedSec * state.refillPerSecond);
      state.lastRefillMs = now;
    }

    const ruleId =
      tierName === 'auth' ? 'ratelimit.auth' : `ratelimit.${tierName as RateLimitTierName | string}`;

    if (state.tokens >= cost) {
      state.tokens -= cost;
      const deficit = state.capacity - state.tokens;
      const resetSec = Math.ceil(deficit / state.refillPerSecond);
      return {
        allowed: true,
        enabled: true,
        tier: tierName,
        ruleId,
        limit: Math.floor(state.capacity),
        remaining: Math.floor(state.tokens),
        resetSec,
        retryAfterSec: 0,
      };
    }

    const needed = cost - state.tokens;
    const retryAfterSec = Math.max(1, Math.ceil(needed / state.refillPerSecond));
    const resetSec = Math.max(retryAfterSec, Math.ceil((state.capacity - state.tokens) / state.refillPerSecond));
    return {
      allowed: false,
      enabled: true,
      tier: tierName,
      ruleId,
      limit: Math.floor(state.capacity),
      remaining: 0,
      resetSec,
      retryAfterSec,
    };
  }

  public getBucketCount(): number {
    return this.buckets.size;
  }

  public clear(): void {
    this.buckets.clear();
  }

  private compileAuthPatterns(): void {
    this.authRegexes = this.config.authPathPatterns.map((p) => new RegExp(p, 'i'));
  }

  private maybePrune(now: number): void {
    this.opsSincePrune += 1;
    if (this.opsSincePrune < 1000 && this.buckets.size < this.config.maxBuckets * 0.9) {
      return;
    }
    this.opsSincePrune = 0;
    for (const [key, state] of this.buckets) {
      const elapsedSec = (now - state.lastRefillMs) / 1000;
      if (state.tokens + elapsedSec * state.refillPerSecond >= state.capacity) {
        this.buckets.delete(key);
      }
    }
  }
}
