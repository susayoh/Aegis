import { Writable } from 'node:stream';
import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import {
  AegisLogger,
  MetricsCollector,
  redactHeaders,
  sanitizeLogString,
} from '../../src/observability/index.js';

function memorySink() {
  const lines: string[] = [];
  const stream = new Writable({
    write(chunk, _enc, cb) {
      lines.push(chunk.toString('utf8'));
      cb();
    },
  });
  return { lines, stream };
}

describe('logger & metrics', () => {
  it('sanitizes control characters and redacts sensitive headers', () => {
    expect(sanitizeLogString('ok\r\nFAKE_LOG\x00line')).toBe('ok\\r\\nFAKE_LOG\\x00line');
    const redacted = redactHeaders(
      {
        authorization: 'Bearer secret',
        cookie: 'sid=abc',
        'x-api-key': 'k123',
        accept: 'application/json',
      },
      ['authorization', 'cookie', 'x-api-key'],
    );
    expect(redacted.authorization).toBe('[REDACTED]');
    expect(redacted.cookie).toBe('[REDACTED]');
    expect(redacted['x-api-key']).toBe('[REDACTED]');
    expect(redacted.accept).toBe('application/json');
  });

  it('writes separate JSON access and security logs and retains recent buffers', async () => {
    const accessSink = memorySink();
    const secSink = memorySink();
    const cfg = loadConfigFromObject({
      upstreams: { app: { url: 'http://127.0.0.1:3000' } },
      routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
      logging: {
        accessLog: { enabled: true, stdout: true, file: null },
        securityLog: { enabled: true, stdout: true, file: null },
      },
    });
    const logger = new AegisLogger(cfg, {
      accessStream: accessSink.stream,
      securityStream: secSink.stream,
    });

    logger.logAccess({
      requestId: 'req-1',
      clientIp: '127.0.0.1',
      method: 'GET',
      path: '/hello',
      query: '',
      status: 200,
      bytesIn: 0,
      bytesOut: 42,
      durationMs: 3.2,
      route: 'app',
      upstream: 'app',
      userAgent: 'test',
      action: 'allow',
    });

    logger.logSecurity({
      requestId: 'req-2',
      eventType: 'waf_block',
      ruleId: 'sqli.union_select',
      category: 'sqli',
      severity: 'critical',
      action: 'block',
      clientIp: '203.0.113.1',
      method: 'GET',
      path: '/search',
      matchedTarget: 'query',
      payloadExcerpt: 'UNION SELECT password',
      userAgent: 'test',
      message: 'SQLi detected',
    });

    expect(accessSink.lines).toHaveLength(1);
    expect(secSink.lines).toHaveLength(1);
    expect(JSON.parse(accessSink.lines[0]!).type).toBe('access');
    expect(JSON.parse(secSink.lines[0]!).ruleId).toBe('sqli.union_select');
    expect(logger.getRecentAccess(10)).toHaveLength(1);
    expect(logger.getRecentSecurity(10)).toHaveLength(1);
    await logger.close();
  });

  it('tracks histogram buckets, percentiles, top offenders, and Prometheus output', () => {
    const metrics = new MetricsCollector([5, 25, 100], 5);
    metrics.recordRequest(200, 3, 100, 500);
    metrics.recordRequest(200, 15, 50, 200);
    metrics.recordRequest(403, 50, 10, 80);
    metrics.recordRequest(502, 150, 0, 0);
    metrics.recordBlock('sqli.tautology', 'sqli', '203.0.113.10');
    metrics.recordBlock('sqli.tautology', 'sqli', '203.0.113.10');
    metrics.recordBlock('xss.script_tag', 'xss', '203.0.113.20');
    metrics.recordUpstreamError();
    metrics.recordRateLimit('203.0.113.10', 'ratelimit.auth');

    const snap = metrics.snapshot(1);
    expect(snap.requestsTotal).toBe(4);
    expect(snap.requestsByStatusClass['2xx']).toBe(2);
    expect(snap.requestsByStatusClass['4xx']).toBe(1);
    expect(snap.requestsByStatusClass['5xx']).toBe(1);
    expect(snap.blocksTotal).toBe(4);
    expect(snap.topOffendingIps[0]?.ip).toBe('203.0.113.10');
    expect(snap.topOffendingIps[0]?.blocks).toBe(3);
    expect(snap.latency.buckets.find((b) => b.le === '5')?.count).toBe(1);
    expect(snap.latency.buckets.find((b) => b.le === '25')?.count).toBe(2);
    expect(snap.latency.buckets.find((b) => b.le === '100')?.count).toBe(3);
    expect(snap.latency.buckets.find((b) => b.le === '+Inf')?.count).toBe(4);

    const prom = metrics.toPrometheus(1);
    expect(prom).toContain('aegis_requests_total 4');
    expect(prom).toContain('aegis_blocks_by_rule{rule="sqli.tautology"} 2');
    expect(prom).toContain('aegis_request_duration_ms_bucket{le="+Inf"} 4');
  });
});
