export interface LatencySnapshot {
  count: number;
  sumMs: number;
  avgMs: number;
  minMs: number;
  maxMs: number;
  p50Ms: number;
  p95Ms: number;
  p99Ms: number;
  buckets: { le: string; count: number }[];
}

export interface OffenderStat {
  ip: string;
  blocks: number;
  lastRule: string;
  lastSeenAt: string;
}

export interface MetricsSnapshot {
  uptimeSec: number;
  startedAt: string;
  requestsTotal: number;
  requestsByStatusClass: Record<string, number>;
  blocksTotal: number;
  blocksByRule: Record<string, number>;
  blocksByCategory: Record<string, number>;
  monitorHitsTotal: number;
  rateLimitHitsTotal: number;
  banBlocksTotal: number;
  honeypotHitsTotal: number;
  upstreamErrorsTotal: number;
  bytesInTotal: number;
  bytesOutTotal: number;
  activeConnections: number;
  activeWebSockets: number;
  activeBans: number;
  configReloadsTotal: number;
  configReloadErrorsTotal: number;
  latency: LatencySnapshot;
  topOffendingIps: OffenderStat[];
}

interface InternalOffender {
  count: number;
  lastRule: string;
  lastSeenMs: number;
}

const MAX_TRACKED_OFFENDERS = 10000;
const MAX_LATENCY_SAMPLES = 2048;

export class MetricsCollector {
  private readonly startedAtMs = Date.now();
  private readonly startedAtIso = new Date(this.startedAtMs).toISOString();
  private bucketsMs: number[];
  private bucketCounts: number[];
  private topOffendersLimit: number;

  private requestsTotal = 0;
  private statusClasses: Record<string, number> = {
    '1xx': 0,
    '2xx': 0,
    '3xx': 0,
    '4xx': 0,
    '5xx': 0,
  };
  private blocksTotal = 0;
  private readonly blocksByRule = new Map<string, number>();
  private readonly blocksByCategory = new Map<string, number>();
  private monitorHitsTotal = 0;
  private rateLimitHitsTotal = 0;
  private banBlocksTotal = 0;
  private honeypotHitsTotal = 0;
  private upstreamErrorsTotal = 0;
  private bytesInTotal = 0;
  private bytesOutTotal = 0;
  private activeConnections = 0;
  private activeWebSockets = 0;
  private configReloadsTotal = 0;
  private configReloadErrorsTotal = 0;

  private latencyCount = 0;
  private latencySumMs = 0;
  private latencyMinMs = Infinity;
  private latencyMaxMs = 0;
  private readonly latencySamples: number[] = [];
  private latencyCursor = 0;

  private readonly offenders = new Map<string, InternalOffender>();

  constructor(bucketsMs: number[] = [1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000], topOffendersLimit = 20) {
    this.bucketsMs = [...bucketsMs].sort((a, b) => a - b);
    this.bucketCounts = new Array<number>(this.bucketsMs.length + 1).fill(0);
    this.topOffendersLimit = topOffendersLimit;
  }

  public reconfigure(bucketsMs: number[], topOffendersLimit: number): void {
    const sorted = [...bucketsMs].sort((a, b) => a - b);
    if (sorted.length !== this.bucketsMs.length || sorted.some((v, i) => v !== this.bucketsMs[i])) {
      this.bucketsMs = sorted;
      this.bucketCounts = new Array<number>(sorted.length + 1).fill(0);
    }
    this.topOffendersLimit = topOffendersLimit;
  }

  public incActiveConnections(): void {
    this.activeConnections += 1;
  }

  public decActiveConnections(): void {
    this.activeConnections = Math.max(0, this.activeConnections - 1);
  }

  public incActiveWebSockets(): void {
    this.activeWebSockets += 1;
  }

  public decActiveWebSockets(): void {
    this.activeWebSockets = Math.max(0, this.activeWebSockets - 1);
  }

  public recordRequest(status: number, durationMs: number, bytesIn: number, bytesOut: number): void {
    this.requestsTotal += 1;
    const statusClass = `${Math.floor(status / 100)}xx`;
    if (statusClass in this.statusClasses) {
      this.statusClasses[statusClass] = (this.statusClasses[statusClass] ?? 0) + 1;
    }
    this.bytesInTotal += Math.max(0, bytesIn);
    this.bytesOutTotal += Math.max(0, bytesOut);
    this.recordLatency(Math.max(0, durationMs));
  }

  public recordLatency(durationMs: number): void {
    this.latencyCount += 1;
    this.latencySumMs += durationMs;
    if (durationMs < this.latencyMinMs) this.latencyMinMs = durationMs;
    if (durationMs > this.latencyMaxMs) this.latencyMaxMs = durationMs;

    let placed = false;
    for (let i = 0; i < this.bucketsMs.length; i++) {
      if (durationMs <= this.bucketsMs[i]!) {
        this.bucketCounts[i] = (this.bucketCounts[i] ?? 0) + 1;
        placed = true;
        break;
      }
    }
    if (!placed) {
      const infIdx = this.bucketCounts.length - 1;
      this.bucketCounts[infIdx] = (this.bucketCounts[infIdx] ?? 0) + 1;
    }

    if (this.latencySamples.length < MAX_LATENCY_SAMPLES) {
      this.latencySamples.push(durationMs);
    } else {
      this.latencySamples[this.latencyCursor] = durationMs;
      this.latencyCursor = (this.latencyCursor + 1) % MAX_LATENCY_SAMPLES;
    }
  }

  public recordBlock(ruleId: string, category: string, clientIp: string): void {
    this.blocksTotal += 1;
    this.blocksByRule.set(ruleId, (this.blocksByRule.get(ruleId) ?? 0) + 1);
    this.blocksByCategory.set(category, (this.blocksByCategory.get(category) ?? 0) + 1);
    this.recordOffender(clientIp, ruleId);
  }

  public recordMonitorHit(ruleId: string, category: string): void {
    this.monitorHitsTotal += 1;
    this.blocksByRule.set(`monitor:${ruleId}`, (this.blocksByRule.get(`monitor:${ruleId}`) ?? 0) + 1);
    this.blocksByCategory.set(`monitor:${category}`, (this.blocksByCategory.get(`monitor:${category}`) ?? 0) + 1);
  }

  public recordRateLimit(clientIp: string, ruleId: string): void {
    this.rateLimitHitsTotal += 1;
    this.recordBlock(ruleId, 'rate_limit', clientIp);
  }

  public recordBanBlock(clientIp: string): void {
    this.banBlocksTotal += 1;
    this.recordBlock('ip.banned', 'ban', clientIp);
  }

  public recordHoneypot(clientIp: string, ruleId = 'bot.honeypot'): void {
    this.honeypotHitsTotal += 1;
    this.recordBlock(ruleId, 'honeypot', clientIp);
  }

  public recordUpstreamError(): void {
    this.upstreamErrorsTotal += 1;
  }

  public recordConfigReload(success: boolean): void {
    if (success) {
      this.configReloadsTotal += 1;
    } else {
      this.configReloadErrorsTotal += 1;
    }
  }

  private recordOffender(ip: string, ruleId: string): void {
    const existing = this.offenders.get(ip);
    if (existing) {
      existing.count += 1;
      existing.lastRule = ruleId;
      existing.lastSeenMs = Date.now();
      return;
    }
    if (this.offenders.size >= MAX_TRACKED_OFFENDERS) {
      // Evict lowest-count / oldest entry to keep memory strictly bounded.
      let victimKey: string | null = null;
      let victimScore = Infinity;
      for (const [k, v] of this.offenders) {
        const score = v.count;
        if (score < victimScore) {
          victimScore = score;
          victimKey = k;
          if (score === 1) break;
        }
      }
      if (victimKey !== null) {
        this.offenders.delete(victimKey);
      }
    }
    this.offenders.set(ip, { count: 1, lastRule: ruleId, lastSeenMs: Date.now() });
  }

  private percentile(sorted: number[], p: number): number {
    if (sorted.length === 0) return 0;
    const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
    return Number((sorted[idx] ?? 0).toFixed(2));
  }

  public snapshot(activeBans = 0): MetricsSnapshot {
    const sorted = [...this.latencySamples].sort((a, b) => a - b);
    let cumulative = 0;
    const buckets: { le: string; count: number }[] = [];
    for (let i = 0; i < this.bucketsMs.length; i++) {
      cumulative += this.bucketCounts[i] ?? 0;
      buckets.push({ le: String(this.bucketsMs[i]), count: cumulative });
    }
    cumulative += this.bucketCounts[this.bucketCounts.length - 1] ?? 0;
    buckets.push({ le: '+Inf', count: cumulative });

    const topOffendingIps: OffenderStat[] = [...this.offenders.entries()]
      .sort((a, b) => b[1].count - a[1].count || b[1].lastSeenMs - a[1].lastSeenMs)
      .slice(0, this.topOffendersLimit)
      .map(([ip, stat]) => ({
        ip,
        blocks: stat.count,
        lastRule: stat.lastRule,
        lastSeenAt: new Date(stat.lastSeenMs).toISOString(),
      }));

    return {
      uptimeSec: Number(((Date.now() - this.startedAtMs) / 1000).toFixed(2)),
      startedAt: this.startedAtIso,
      requestsTotal: this.requestsTotal,
      requestsByStatusClass: { ...this.statusClasses },
      blocksTotal: this.blocksTotal,
      blocksByRule: Object.fromEntries([...this.blocksByRule.entries()].sort((a, b) => b[1] - a[1])),
      blocksByCategory: Object.fromEntries([...this.blocksByCategory.entries()].sort((a, b) => b[1] - a[1])),
      monitorHitsTotal: this.monitorHitsTotal,
      rateLimitHitsTotal: this.rateLimitHitsTotal,
      banBlocksTotal: this.banBlocksTotal,
      honeypotHitsTotal: this.honeypotHitsTotal,
      upstreamErrorsTotal: this.upstreamErrorsTotal,
      bytesInTotal: this.bytesInTotal,
      bytesOutTotal: this.bytesOutTotal,
      activeConnections: this.activeConnections,
      activeWebSockets: this.activeWebSockets,
      activeBans,
      configReloadsTotal: this.configReloadsTotal,
      configReloadErrorsTotal: this.configReloadErrorsTotal,
      latency: {
        count: this.latencyCount,
        sumMs: Number(this.latencySumMs.toFixed(2)),
        avgMs: this.latencyCount > 0 ? Number((this.latencySumMs / this.latencyCount).toFixed(2)) : 0,
        minMs: Number.isFinite(this.latencyMinMs) ? Number(this.latencyMinMs.toFixed(2)) : 0,
        maxMs: Number(this.latencyMaxMs.toFixed(2)),
        p50Ms: this.percentile(sorted, 50),
        p95Ms: this.percentile(sorted, 95),
        p99Ms: this.percentile(sorted, 99),
        buckets,
      },
      topOffendingIps,
    };
  }

  public toPrometheus(activeBans = 0): string {
    const snap = this.snapshot(activeBans);
    const esc = (v: string) => v.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/\n/g, '\\n');
    const lines: string[] = [
      '# HELP aegis_requests_total Total HTTP requests processed by Aegis.',
      '# TYPE aegis_requests_total counter',
      `aegis_requests_total ${snap.requestsTotal}`,
      '# HELP aegis_requests_by_status_class Total HTTP requests grouped by status class.',
      '# TYPE aegis_requests_by_status_class counter',
    ];
    for (const [cls, count] of Object.entries(snap.requestsByStatusClass)) {
      lines.push(`aegis_requests_by_status_class{class="${esc(cls)}"} ${count}`);
    }
    lines.push(
      '# HELP aegis_blocks_total Total requests blocked by Aegis security layers.',
      '# TYPE aegis_blocks_total counter',
      `aegis_blocks_total ${snap.blocksTotal}`,
      '# HELP aegis_blocks_by_rule Total blocked requests by rule id.',
      '# TYPE aegis_blocks_by_rule counter',
    );
    for (const [rule, count] of Object.entries(snap.blocksByRule)) {
      lines.push(`aegis_blocks_by_rule{rule="${esc(rule)}"} ${count}`);
    }
    lines.push(
      '# HELP aegis_rate_limit_hits_total Total requests rejected by rate limiter.',
      '# TYPE aegis_rate_limit_hits_total counter',
      `aegis_rate_limit_hits_total ${snap.rateLimitHitsTotal}`,
      '# HELP aegis_ban_blocks_total Total requests rejected due to active IP ban.',
      '# TYPE aegis_ban_blocks_total counter',
      `aegis_ban_blocks_total ${snap.banBlocksTotal}`,
      '# HELP aegis_honeypot_hits_total Total honeypot route hits.',
      '# TYPE aegis_honeypot_hits_total counter',
      `aegis_honeypot_hits_total ${snap.honeypotHitsTotal}`,
      '# HELP aegis_upstream_errors_total Total upstream proxy errors.',
      '# TYPE aegis_upstream_errors_total counter',
      `aegis_upstream_errors_total ${snap.upstreamErrorsTotal}`,
      '# HELP aegis_active_connections Current active HTTP connections.',
      '# TYPE aegis_active_connections gauge',
      `aegis_active_connections ${snap.activeConnections}`,
      '# HELP aegis_active_websockets Current active WebSocket tunnels.',
      '# TYPE aegis_active_websockets gauge',
      `aegis_active_websockets ${snap.activeWebSockets}`,
      '# HELP aegis_active_bans Current active IP bans.',
      '# TYPE aegis_active_bans gauge',
      `aegis_active_bans ${snap.activeBans}`,
      '# HELP aegis_bytes_in_total Total request bytes received.',
      '# TYPE aegis_bytes_in_total counter',
      `aegis_bytes_in_total ${snap.bytesInTotal}`,
      '# HELP aegis_bytes_out_total Total response bytes sent.',
      '# TYPE aegis_bytes_out_total counter',
      `aegis_bytes_out_total ${snap.bytesOutTotal}`,
      '# HELP aegis_config_reloads_total Total successful hot config reloads.',
      '# TYPE aegis_config_reloads_total counter',
      `aegis_config_reloads_total ${snap.configReloadsTotal}`,
      '# HELP aegis_config_reload_errors_total Total failed hot config reloads.',
      '# TYPE aegis_config_reload_errors_total counter',
      `aegis_config_reload_errors_total ${snap.configReloadErrorsTotal}`,
      '# HELP aegis_request_duration_ms Request latency histogram in milliseconds.',
      '# TYPE aegis_request_duration_ms histogram',
    );
    for (const bucket of snap.latency.buckets) {
      lines.push(`aegis_request_duration_ms_bucket{le="${esc(bucket.le)}"} ${bucket.count}`);
    }
    lines.push(
      `aegis_request_duration_ms_sum ${snap.latency.sumMs}`,
      `aegis_request_duration_ms_count ${snap.latency.count}`,
      '',
    );
    return lines.join('\n');
  }
}
