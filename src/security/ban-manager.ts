import type { AegisConfig } from '../config/schema.js';
import { normalizeIp } from './ip.js';

export interface BanRecord {
  ip: string;
  reason: string;
  ruleId: string;
  bannedAtMs: number;
  expiresAtMs: number;
  durationSec: number;
  banCount: number;
  violations: number;
  manual: boolean;
}

export interface BanView {
  ip: string;
  reason: string;
  ruleId: string;
  bannedAt: string;
  expiresAt: string;
  remainingSec: number;
  durationSec: number;
  banCount: number;
  violations: number;
  manual: boolean;
}

interface ViolationState {
  timestamps: number[];
  banCount: number;
  lastSeenMs: number;
}

export interface ViolationResult {
  banned: boolean;
  violations: number;
  ban?: BanRecord;
}

export class BanManager {
  private config: AegisConfig['security']['bans'];
  private readonly bans = new Map<string, BanRecord>();
  private readonly violations = new Map<string, ViolationState>();
  private readonly nowFn: () => number;

  constructor(config: AegisConfig['security']['bans'], nowFn: () => number = () => Date.now()) {
    this.config = config;
    this.nowFn = nowFn;
  }

  public reconfigure(config: AegisConfig['security']['bans']): void {
    this.config = config;
    this.prune();
  }

  public getActiveBan(rawIp: string): BanRecord | null {
    const ip = normalizeIp(rawIp);
    const ban = this.bans.get(ip);
    if (!ban) return null;

    if (this.nowFn() >= ban.expiresAtMs) {
      this.bans.delete(ip);
      return null;
    }
    return ban;
  }

  public recordViolation(rawIp: string, reason: string, ruleId: string): ViolationResult {
    if (!this.config.enabled) {
      return { banned: false, violations: 0 };
    }

    const ip = normalizeIp(rawIp);
    const now = this.nowFn();
    const state = this.getOrCreateViolationState(ip, now);

    // Retain only violations within the rolling window.
    const cutoff = now - this.config.violationWindowMs;
    state.timestamps = state.timestamps.filter((t) => t > cutoff);
    state.timestamps.push(now);
    state.lastSeenMs = now;

    if (state.timestamps.length >= this.config.violationThreshold) {
      const ban = this.applyEscalatingBan(ip, reason, ruleId, state, false);
      state.timestamps = [];
      return { banned: true, violations: ban.violations, ban };
    }

    return { banned: false, violations: state.timestamps.length };
  }

  public instantBan(rawIp: string, reason: string, ruleId: string): BanRecord | null {
    if (!this.config.enabled) return null;
    const ip = normalizeIp(rawIp);
    const now = this.nowFn();
    const state = this.getOrCreateViolationState(ip, now);
    state.lastSeenMs = now;
    const ban = this.applyEscalatingBan(ip, reason, ruleId, state, false);
    state.timestamps = [];
    return ban;
  }

  public manualBan(rawIp: string, durationSec: number, reason = 'Manual admin ban'): BanRecord {
    const ip = normalizeIp(rawIp);
    const now = this.nowFn();
    const state = this.getOrCreateViolationState(ip, now);
    state.banCount += 1;
    state.lastSeenMs = now;

    const record: BanRecord = {
      ip,
      reason,
      ruleId: 'admin.manual_ban',
      bannedAtMs: now,
      expiresAtMs: now + Math.max(1, durationSec) * 1000,
      durationSec: Math.max(1, durationSec),
      banCount: state.banCount,
      violations: state.timestamps.length,
      manual: true,
    };
    this.enforceMaxEntries(this.bans);
    this.bans.set(ip, record);
    return record;
  }

  public unban(rawIp: string, resetEscalation = true): boolean {
    const ip = normalizeIp(rawIp);
    const existed = this.bans.delete(ip);
    const state = this.violations.get(ip);
    if (state) {
      state.timestamps = [];
      if (resetEscalation) {
        this.violations.delete(ip);
      }
    }
    return existed;
  }

  public listActiveBans(): BanView[] {
    const now = this.nowFn();
    const results: BanView[] = [];
    for (const [ip, record] of this.bans) {
      if (now >= record.expiresAtMs) {
        this.bans.delete(ip);
        continue;
      }
      results.push({
        ip,
        reason: record.reason,
        ruleId: record.ruleId,
        bannedAt: new Date(record.bannedAtMs).toISOString(),
        expiresAt: new Date(record.expiresAtMs).toISOString(),
        remainingSec: Math.max(0, Math.ceil((record.expiresAtMs - now) / 1000)),
        durationSec: record.durationSec,
        banCount: record.banCount,
        violations: record.violations,
        manual: record.manual,
      });
    }
    return results.sort((a, b) => b.remainingSec - a.remainingSec);
  }

  public countActiveBans(): number {
    this.pruneExpiredBans();
    return this.bans.size;
  }

  public prune(): void {
    this.pruneExpiredBans();
    const cutoff = this.nowFn() - this.config.violationWindowMs * 4;
    for (const [ip, state] of this.violations) {
      if (state.lastSeenMs < cutoff && !this.bans.has(ip)) {
        this.violations.delete(ip);
      }
    }
  }

  private pruneExpiredBans(): void {
    const now = this.nowFn();
    for (const [ip, record] of this.bans) {
      if (now >= record.expiresAtMs) {
        this.bans.delete(ip);
      }
    }
  }

  private getOrCreateViolationState(ip: string, now: number): ViolationState {
    let state = this.violations.get(ip);
    if (!state) {
      this.enforceMaxEntries(this.violations);
      state = { timestamps: [], banCount: 0, lastSeenMs: now };
      this.violations.set(ip, state);
    }
    return state;
  }

  private applyEscalatingBan(
    ip: string,
    reason: string,
    ruleId: string,
    state: ViolationState,
    manual: boolean,
  ): BanRecord {
    const now = this.nowFn();
    const durations = this.config.durationsSec;
    const tierIdx = Math.min(state.banCount, durations.length - 1);
    const durationSec = durations[tierIdx]!;
    state.banCount += 1;

    const record: BanRecord = {
      ip,
      reason,
      ruleId,
      bannedAtMs: now,
      expiresAtMs: now + durationSec * 1000,
      durationSec,
      banCount: state.banCount,
      violations: state.timestamps.length,
      manual,
    };
    this.enforceMaxEntries(this.bans);
    this.bans.set(ip, record);
    return record;
  }

  private enforceMaxEntries<T>(map: Map<string, T>): void {
    if (map.size < this.config.maxEntries) return;
    this.prune();
    if (map.size < this.config.maxEntries) return;
    const oldestKey = map.keys().next().value;
    if (oldestKey !== undefined) {
      map.delete(oldestKey);
    }
  }
}
