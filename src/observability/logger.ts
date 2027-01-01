import fs from 'node:fs';
import path from 'node:path';
import type { Writable } from 'node:stream';
import type { AegisConfig } from '../config/schema.js';

export type LogAction = 'allow' | 'block' | 'rate_limit' | 'ban' | 'honeypot' | 'error' | 'preflight' | 'admin' | 'monitor_hit';

export interface AccessLogEntry {
  timestamp: string;
  type: 'access';
  requestId: string;
  clientIp: string;
  method: string;
  path: string;
  query: string;
  status: number;
  bytesIn: number;
  bytesOut: number;
  durationMs: number;
  route: string | null;
  upstream: string | null;
  userAgent: string;
  action: LogAction;
  ruleId?: string;
  websocket?: boolean;
}

export interface SecurityEventEntry {
  timestamp: string;
  type: 'security';
  requestId: string;
  eventType: 'waf_block' | 'waf_monitor' | 'rate_limit' | 'ip_denylist' | 'ip_banned' | 'honeypot' | 'manual_ban' | 'manual_unban' | 'admin_auth_fail' | 'config_reload' | 'config_reload_error' | 'lifecycle';
  ruleId: string;
  category: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  action: 'block' | 'log' | 'ban' | 'unban' | 'rate_limit' | 'info' | 'error';
  clientIp: string;
  method: string;
  path: string;
  matchedTarget?: string;
  payloadExcerpt?: string;
  userAgent: string;
  message: string;
  banDurationSec?: number;
  violations?: number;
}

class RingBuffer<T> {
  private readonly items: T[] = [];
  private maxSize: number;

  constructor(maxSize: number) {
    this.maxSize = maxSize;
  }

  public push(item: T): void {
    this.items.push(item);
    if (this.items.length > this.maxSize) {
      this.items.splice(0, this.items.length - this.maxSize);
    }
  }

  public setMaxSize(maxSize: number): void {
    this.maxSize = maxSize;
    if (this.items.length > this.maxSize) {
      this.items.splice(0, this.items.length - this.maxSize);
    }
  }

  public getRecent(limit = 100): T[] {
    const start = Math.max(0, this.items.length - limit);
    return this.items.slice(start).reverse();
  }

  public clear(): void {
    this.items.length = 0;
  }
}

export function sanitizeLogString(input: string, maxLength = 256): string {
  // Replace CR/LF and non-printable control characters to prevent log injection.
  let cleaned = '';
  const limit = Math.min(input.length, maxLength);
  for (let i = 0; i < limit; i++) {
    const code = input.charCodeAt(i);
    if (code === 13) {
      cleaned += '\\r';
    } else if (code === 10) {
      cleaned += '\\n';
    } else if (code === 0) {
      cleaned += '\\x00';
    } else if (code < 32 || code === 127) {
      cleaned += `\\x${code.toString(16).padStart(2, '0')}`;
    } else {
      cleaned += input[i];
    }
  }
  if (input.length > maxLength) {
    cleaned += '…';
  }
  return cleaned;
}

export function redactHeaders(
  headers: Record<string, string | string[] | undefined>,
  redactNames: string[],
): Record<string, string> {
  const denySet = new Set(redactNames.map((n) => n.toLowerCase()));
  const result: Record<string, string> = {};
  for (const [key, value] of Object.entries(headers)) {
    if (value === undefined) continue;
    const lower = key.toLowerCase();
    if (denySet.has(lower)) {
      result[key] = '[REDACTED]';
    } else {
      const joined = Array.isArray(value) ? value.join(', ') : value;
      result[key] = sanitizeLogString(joined, 256);
    }
  }
  return result;
}

interface FileSink {
  filePath: string;
  stream: fs.WriteStream;
}

export interface LoggerOptions {
  accessStream?: Writable;
  securityStream?: Writable;
}

export class AegisLogger {
  private config: AegisConfig['logging'];
  private maxExcerptLength: number;
  private accessFileSink: FileSink | null = null;
  private securityFileSink: FileSink | null = null;
  private readonly accessStdout: Writable;
  private readonly securityStdout: Writable;
  private readonly recentAccess: RingBuffer<AccessLogEntry>;
  private readonly recentSecurity: RingBuffer<SecurityEventEntry>;

  constructor(config: AegisConfig, options: LoggerOptions = {}) {
    this.config = config.logging;
    this.maxExcerptLength = config.security.inspect.maxExcerptLength;
    this.accessStdout = options.accessStream ?? process.stdout;
    this.securityStdout = options.securityStream ?? process.stderr;
    this.recentAccess = new RingBuffer(config.admin.metrics.maxRecentTraffic);
    this.recentSecurity = new RingBuffer(config.admin.metrics.maxRecentEvents);
    this.syncFileSinks();
  }

  public reconfigure(config: AegisConfig): void {
    this.config = config.logging;
    this.maxExcerptLength = config.security.inspect.maxExcerptLength;
    this.recentAccess.setMaxSize(config.admin.metrics.maxRecentTraffic);
    this.recentSecurity.setMaxSize(config.admin.metrics.maxRecentEvents);
    this.syncFileSinks();
  }

  public logAccess(entry: Omit<AccessLogEntry, 'timestamp' | 'type'>): void {
    const record: AccessLogEntry = {
      timestamp: new Date().toISOString(),
      type: 'access',
      ...entry,
      path: sanitizeLogString(entry.path, 512),
      query: sanitizeLogString(entry.query, 512),
      userAgent: sanitizeLogString(entry.userAgent, 256),
    };

    this.recentAccess.push(record);

    if (!this.config.accessLog.enabled) return;
    const line = `${JSON.stringify(record)}\n`;

    if (this.config.accessLog.stdout) {
      this.accessStdout.write(line);
    }
    if (this.accessFileSink) {
      this.accessFileSink.stream.write(line);
    }
  }

  public logSecurity(entry: Omit<SecurityEventEntry, 'timestamp' | 'type'>): void {
    const record: SecurityEventEntry = {
      timestamp: new Date().toISOString(),
      type: 'security',
      ...entry,
      path: sanitizeLogString(entry.path, 512),
      userAgent: sanitizeLogString(entry.userAgent, 256),
      message: sanitizeLogString(entry.message, 512),
      payloadExcerpt:
        entry.payloadExcerpt !== undefined
          ? sanitizeLogString(entry.payloadExcerpt, this.maxExcerptLength)
          : undefined,
    };

    this.recentSecurity.push(record);

    if (!this.config.securityLog.enabled) return;
    const line = `${JSON.stringify(record)}\n`;

    if (this.config.securityLog.stdout) {
      this.securityStdout.write(line);
    }
    if (this.securityFileSink) {
      this.securityFileSink.stream.write(line);
    }
  }

  public logSystem(level: 'debug' | 'info' | 'warn' | 'error', message: string, extra?: Record<string, unknown>): void {
    const order = { debug: 0, info: 1, warn: 2, error: 3 };
    if (order[level] < order[this.config.level]) return;
    const payload = {
      timestamp: new Date().toISOString(),
      type: 'system',
      level,
      message: sanitizeLogString(message, 512),
      ...extra,
    };
    const stream = level === 'error' || level === 'warn' ? this.securityStdout : this.accessStdout;
    if (this.config.accessLog.stdout || level === 'error') {
      stream.write(`${JSON.stringify(payload)}\n`);
    }
  }

  public getRecentAccess(limit = 100): AccessLogEntry[] {
    return this.recentAccess.getRecent(limit);
  }

  public getRecentSecurity(limit = 100): SecurityEventEntry[] {
    return this.recentSecurity.getRecent(limit);
  }

  public async close(): Promise<void> {
    const closers: Promise<void>[] = [];
    if (this.accessFileSink) {
      closers.push(this.closeSink(this.accessFileSink));
      this.accessFileSink = null;
    }
    if (this.securityFileSink) {
      closers.push(this.closeSink(this.securityFileSink));
      this.securityFileSink = null;
    }
    await Promise.all(closers);
  }

  private syncFileSinks(): void {
    this.accessFileSink = this.reconcileSink(
      this.accessFileSink,
      this.config.accessLog.enabled ? this.config.accessLog.file : null,
    );
    this.securityFileSink = this.reconcileSink(
      this.securityFileSink,
      this.config.securityLog.enabled ? this.config.securityLog.file : null,
    );
  }

  private reconcileSink(current: FileSink | null, desiredPath: string | null): FileSink | null {
    const resolved = desiredPath ? path.resolve(desiredPath) : null;
    if (current && current.filePath === resolved) {
      return current;
    }
    if (current) {
      current.stream.end();
    }
    if (!resolved) {
      return null;
    }
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const stream = fs.createWriteStream(resolved, { flags: 'a', encoding: 'utf8' });
    stream.on('error', () => {
      // Avoid crashing the proxy process on transient disk write errors.
    });
    return { filePath: resolved, stream };
  }

  private closeSink(sink: FileSink): Promise<void> {
    return new Promise((resolve) => {
      if (sink.stream.closed || sink.stream.destroyed) {
        resolve();
        return;
      }
      sink.stream.end(() => resolve());
    });
  }
}
