import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import type { UpstreamConfig } from '../config/schema.js';

export interface PoolEntry {
  key: string;
  config: UpstreamConfig;
  url: URL;
  isHttps: boolean;
  agent: http.Agent | https.Agent;
}

export interface UpstreamHealthResult {
  name: string;
  url: string;
  healthy: boolean;
  latencyMs: number;
  statusCode?: number;
  error?: string;
}

export class UpstreamPool {
  private entries = new Map<string, PoolEntry>();

  constructor(upstreams: Record<string, UpstreamConfig>) {
    this.reconfigure(upstreams);
  }

  public reconfigure(upstreams: Record<string, UpstreamConfig>): void {
    const nextEntries = new Map<string, PoolEntry>();
    const obsoleteAgents: Array<http.Agent | https.Agent> = [];

    for (const [key, config] of Object.entries(upstreams)) {
      const existing = this.entries.get(key);
      if (
        existing &&
        existing.config.url === config.url &&
        existing.config.keepAlive === config.keepAlive &&
        existing.config.maxSockets === config.maxSockets &&
        existing.config.maxFreeSockets === config.maxFreeSockets &&
        existing.config.timeoutMs === config.timeoutMs &&
        existing.config.rejectUnauthorized === config.rejectUnauthorized
      ) {
        existing.config = config;
        nextEntries.set(key, existing);
        continue;
      }

      if (existing) {
        obsoleteAgents.push(existing.agent);
      }

      const url = new URL(config.url);
      const isHttps = url.protocol === 'https:';
      const agent = isHttps
        ? new https.Agent({
            keepAlive: config.keepAlive,
            maxSockets: config.maxSockets,
            maxFreeSockets: config.maxFreeSockets,
            timeout: config.timeoutMs,
            rejectUnauthorized: config.rejectUnauthorized,
          })
        : new http.Agent({
            keepAlive: config.keepAlive,
            maxSockets: config.maxSockets,
            maxFreeSockets: config.maxFreeSockets,
            timeout: config.timeoutMs,
          });

      nextEntries.set(key, { key, config, url, isHttps, agent });
    }

    for (const [key, entry] of this.entries) {
      if (!nextEntries.has(key)) {
        obsoleteAgents.push(entry.agent);
      }
    }

    this.entries = nextEntries;

    // Defer destruction briefly so in-flight requests on removed agents finish cleanly.
    if (obsoleteAgents.length > 0) {
      const timer = setTimeout(() => {
        for (const agent of obsoleteAgents) {
          agent.destroy();
        }
      }, 5000);
      timer.unref?.();
    }
  }

  public get(name: string): PoolEntry | undefined {
    return this.entries.get(name);
  }

  public listNames(): string[] {
    return [...this.entries.keys()];
  }

  public async checkAllHealth(timeoutMs = 2000): Promise<UpstreamHealthResult[]> {
    const checks = [...this.entries.values()].map((entry) => this.checkOne(entry, timeoutMs));
    return Promise.all(checks);
  }

  public destroy(): void {
    for (const entry of this.entries.values()) {
      entry.agent.destroy();
    }
    this.entries.clear();
  }

  private checkOne(entry: PoolEntry, timeoutMs: number): Promise<UpstreamHealthResult> {
    const start = performance.now();
    if (entry.config.healthPath) {
      return new Promise((resolve) => {
        const mod = entry.isHttps ? https : http;
        const port = entry.url.port
          ? Number(entry.url.port)
          : entry.isHttps
            ? 443
            : 80;
        const req = mod.request(
          {
            hostname: entry.url.hostname,
            port,
            path: entry.config.healthPath,
            method: 'GET',
            timeout: timeoutMs,
            rejectUnauthorized: entry.config.rejectUnauthorized,
            headers: { 'User-Agent': 'Aegis-HealthCheck/1.0' },
          },
          (res) => {
            res.resume();
            const code = res.statusCode ?? 500;
            resolve({
              name: entry.key,
              url: entry.config.url,
              healthy: code >= 200 && code < 400,
              statusCode: code,
              latencyMs: Number((performance.now() - start).toFixed(2)),
            });
          },
        );
        req.on('timeout', () => {
          req.destroy(new Error('health check timeout'));
        });
        req.on('error', (err) => {
          resolve({
            name: entry.key,
            url: entry.config.url,
            healthy: false,
            error: err.message,
            latencyMs: Number((performance.now() - start).toFixed(2)),
          });
        });
        req.end();
      });
    }

    // Fallback: lightweight TCP reachability check.
    return new Promise((resolve) => {
      const port = entry.url.port
        ? Number(entry.url.port)
        : entry.isHttps
          ? 443
          : 80;
      const socket = net.createConnection({ host: entry.url.hostname, port });
      let done = false;
      const finish = (healthy: boolean, error?: string) => {
        if (done) return;
        done = true;
        socket.destroy();
        resolve({
          name: entry.key,
          url: entry.config.url,
          healthy,
          error,
          latencyMs: Number((performance.now() - start).toFixed(2)),
        });
      };

      socket.setTimeout(timeoutMs);
      socket.on('connect', () => finish(true));
      socket.on('timeout', () => finish(false, 'tcp connect timeout'));
      socket.on('error', (err) => finish(false, err.message));
    });
  }
}
