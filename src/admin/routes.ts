import type http from 'node:http';
import type { ConfigManager } from '../config/manager.js';
import type { AegisLogger } from '../observability/logger.js';
import type { MetricsCollector } from '../observability/metrics.js';
import type { UpstreamPool } from '../proxy/upstream-pool.js';
import { verifyAdminAuth } from '../security/auth.js';
import type { BanManager } from '../security/ban-manager.js';
import { setSecurityHeadersOnResponse } from '../security/headers.js';
import { isValidCidrOrIp, normalizeIp } from '../security/ip.js';
import { renderDashboardHtml, type OverviewPayload } from './dashboard.js';

export interface AdminHandlerDeps {
  configManager: ConfigManager;
  logger: AegisLogger;
  metrics: MetricsCollector;
  banManager: BanManager;
  upstreamPool: UpstreamPool;
  packageVersion: string;
}

function sendJson(
  res: http.ServerResponse,
  statusCode: number,
  body: unknown,
  deps: AdminHandlerDeps,
  isHttps: boolean,
  extraHeaders: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body, null, 2);
  setSecurityHeadersOnResponse(res, deps.configManager.config.security.headers, {
    isHttps,
    skipCspDefault: false,
  });
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  for (const [k, v] of Object.entries(extraHeaders)) {
    res.setHeader(k, v);
  }
  res.writeHead(statusCode);
  res.end(payload);
}

function readJsonBody(req: http.IncomingMessage, maxBytes = 16384): Promise<unknown> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8').trim();
      if (!raw) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(raw));
      } catch {
        reject(new Error('Invalid JSON body'));
      }
    });
    req.on('error', reject);
  });
}

export async function handleAdminRequest(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  pathname: string,
  searchParams: URLSearchParams,
  clientIp: string,
  requestId: string,
  isHttps: boolean,
  deps: AdminHandlerDeps,
): Promise<boolean> {
  const cfg = deps.configManager.config;
  if (!cfg.admin.enabled) return false;

  const prefix = cfg.admin.prefix;
  if (pathname !== prefix && !pathname.startsWith(`${prefix}/`)) {
    return false;
  }

  const subPath = pathname.slice(prefix.length) || '/';
  const method = (req.method ?? 'GET').toUpperCase();
  res.setHeader('X-Request-Id', requestId);

  // Publicly exempt liveness/readiness probes when configured.
  if (subPath === '/health' && method === 'GET') {
    if (!cfg.admin.auth.exemptHealth && cfg.admin.auth.enabled) {
      const auth = verifyAdminAuth(req.headers, cfg.admin.auth);
      if (!auth.authenticated) {
        recordAuthFail(req, clientIp, requestId, pathname, deps);
        sendJson(
          res,
          401,
          { error: 'Unauthorized', requestId },
          deps,
          isHttps,
          auth.challengeHeader ? { 'WWW-Authenticate': auth.challengeHeader } : {},
        );
        return true;
      }
    }
    const status = deps.configManager.getStatus();
    sendJson(
      res,
      200,
      {
        status: 'ok',
        service: cfg.server.proxyName,
        version: deps.packageVersion,
        mode: cfg.security.mode,
        uptimeSec: deps.metrics.snapshot(deps.banManager.countActiveBans()).uptimeSec,
        configVersion: status.version,
      },
      deps,
      isHttps,
    );
    return true;
  }

  if (subPath === '/ready' && method === 'GET') {
    if (!cfg.admin.auth.exemptReady && cfg.admin.auth.enabled) {
      const auth = verifyAdminAuth(req.headers, cfg.admin.auth);
      if (!auth.authenticated) {
        recordAuthFail(req, clientIp, requestId, pathname, deps);
        sendJson(
          res,
          401,
          { error: 'Unauthorized', requestId },
          deps,
          isHttps,
          auth.challengeHeader ? { 'WWW-Authenticate': auth.challengeHeader } : {},
        );
        return true;
      }
    }
    const upstreams = await deps.upstreamPool.checkAllHealth(2000);
    const allHealthy = upstreams.every((u) => u.healthy);
    sendJson(
      res,
      allHealthy ? 200 : 503,
      {
        status: allHealthy ? 'ready' : 'degraded',
        upstreams,
      },
      deps,
      isHttps,
    );
    return true;
  }

  // All remaining admin routes enforce admin auth if enabled.
  if (cfg.admin.auth.enabled) {
    const auth = verifyAdminAuth(req.headers, cfg.admin.auth);
    if (!auth.authenticated) {
      recordAuthFail(req, clientIp, requestId, pathname, deps);
      sendJson(
        res,
        401,
        { error: 'Unauthorized', requestId },
        deps,
        isHttps,
        auth.challengeHeader ? { 'WWW-Authenticate': auth.challengeHeader } : {},
      );
      return true;
    }
  }

  if ((subPath === '/' || subPath === '/dashboard') && method === 'GET') {
    if (!cfg.admin.dashboard.enabled) {
      sendJson(res, 404, { error: 'Dashboard disabled' }, deps, isHttps);
      return true;
    }
    const html = renderDashboardHtml({
      adminPrefix: prefix,
      refreshIntervalMs: cfg.admin.dashboard.refreshIntervalMs,
      proxyName: cfg.server.proxyName,
    });
    setSecurityHeadersOnResponse(res, cfg.security.headers, {
      isHttps,
      skipCspDefault: true,
    });
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
    );
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    res.writeHead(200);
    res.end(html);
    return true;
  }

  if (subPath === '/metrics' && method === 'GET') {
    if (!cfg.admin.metrics.enabled) {
      sendJson(res, 404, { error: 'Metrics disabled' }, deps, isHttps);
      return true;
    }
    const activeBans = deps.banManager.countActiveBans();
    const format = searchParams.get('format');
    const accept = req.headers.accept ?? '';
    const wantsProm = format === 'prometheus' || accept.includes('text/plain');
    if (wantsProm) {
      const body = deps.metrics.toPrometheus(activeBans);
      setSecurityHeadersOnResponse(res, cfg.security.headers, { isHttps });
      res.setHeader('Content-Type', 'text/plain; version=0.0.4; charset=utf-8');
      res.setHeader('Cache-Control', 'no-store');
      res.writeHead(200);
      res.end(body);
      return true;
    }
    sendJson(res, 200, deps.metrics.snapshot(activeBans), deps, isHttps);
    return true;
  }

  if (subPath === '/api/overview' && method === 'GET') {
    const bans = deps.banManager.listActiveBans();
    const overview: OverviewPayload = {
      status: 'ok',
      mode: cfg.security.mode,
      config: deps.configManager.getStatus(),
      metrics: deps.metrics.snapshot(bans.length),
      bans,
      recentEvents: deps.logger.getRecentSecurity(100),
      recentTraffic: deps.logger.getRecentAccess(100),
    };
    sendJson(res, 200, overview, deps, isHttps);
    return true;
  }

  if (subPath === '/api/bans' && method === 'GET') {
    sendJson(res, 200, { bans: deps.banManager.listActiveBans() }, deps, isHttps);
    return true;
  }

  if (subPath === '/api/bans' && method === 'POST') {
    let body: Record<string, unknown>;
    try {
      body = (await readJsonBody(req)) as Record<string, unknown>;
    } catch (err) {
      sendJson(res, 400, { error: (err as Error).message }, deps, isHttps);
      return true;
    }
    const rawIp = typeof body.ip === 'string' ? body.ip.trim() : '';
    if (!rawIp || !isValidCidrOrIp(rawIp) || rawIp.includes('/')) {
      sendJson(res, 400, { error: 'Valid single IP address is required' }, deps, isHttps);
      return true;
    }
    const durationSec =
      typeof body.durationSec === 'number' && Number.isFinite(body.durationSec) && body.durationSec > 0
        ? Math.floor(body.durationSec)
        : 300;
    const reason =
      typeof body.reason === 'string' && body.reason.trim().length > 0
        ? body.reason.trim().slice(0, 200)
        : 'Manual admin ban';

    const record = deps.banManager.manualBan(rawIp, durationSec, reason);
    deps.logger.logSecurity({
      requestId,
      eventType: 'manual_ban',
      ruleId: 'admin.manual_ban',
      category: 'ban',
      severity: 'high',
      action: 'ban',
      clientIp: record.ip,
      method,
      path: pathname,
      userAgent: req.headers['user-agent'] ?? '',
      message: `${reason} (by ${clientIp})`,
      banDurationSec: record.durationSec,
    });
    sendJson(
      res,
      201,
      {
        banned: true,
        ban: {
          ip: record.ip,
          reason: record.reason,
          durationSec: record.durationSec,
          expiresAt: new Date(record.expiresAtMs).toISOString(),
        },
      },
      deps,
      isHttps,
    );
    return true;
  }

  if (subPath.startsWith('/api/bans/') && method === 'DELETE') {
    const encodedIp = subPath.slice('/api/bans/'.length);
    let targetIp: string;
    try {
      targetIp = normalizeIp(decodeURIComponent(encodedIp));
    } catch {
      sendJson(res, 400, { error: 'Invalid IP parameter' }, deps, isHttps);
      return true;
    }
    const removed = deps.banManager.unban(targetIp);
    deps.logger.logSecurity({
      requestId,
      eventType: 'manual_unban',
      ruleId: 'admin.manual_unban',
      category: 'ban',
      severity: 'low',
      action: 'unban',
      clientIp: targetIp,
      method,
      path: pathname,
      userAgent: req.headers['user-agent'] ?? '',
      message: removed ? `IP unbanned by ${clientIp}` : `Unban requested for non-banned IP by ${clientIp}`,
    });
    sendJson(res, removed ? 200 : 404, { unbanned: removed, ip: targetIp }, deps, isHttps);
    return true;
  }

  if (subPath === '/api/events' && method === 'GET') {
    const limit = Math.max(1, Math.min(500, Number(searchParams.get('limit')) || 100));
    const category = searchParams.get('category');
    let events = deps.logger.getRecentSecurity(limit);
    if (category) {
      events = events.filter((e) => e.category === category);
    }
    sendJson(res, 200, { events }, deps, isHttps);
    return true;
  }

  if (subPath === '/api/traffic' && method === 'GET') {
    const limit = Math.max(1, Math.min(500, Number(searchParams.get('limit')) || 100));
    sendJson(res, 200, { traffic: deps.logger.getRecentAccess(limit) }, deps, isHttps);
    return true;
  }

  if (subPath === '/api/config-summary' && method === 'GET') {
    // Strictly non-secret operational summary for the Routes & Rules view.
    sendJson(
      res,
      200,
      {
        status: deps.configManager.getStatus(),
        mode: cfg.security.mode,
        server: {
          host: cfg.server.host,
          port: cfg.server.port,
          tlsEnabled: cfg.server.tls.enabled,
          trustProxy: cfg.server.trustProxy,
          proxyName: cfg.server.proxyName,
        },
        upstreams: Object.entries(cfg.upstreams).map(([name, u]) => ({
          name,
          url: u.url,
          keepAlive: u.keepAlive,
          maxSockets: u.maxSockets,
          timeoutMs: u.timeoutMs,
          healthPath: u.healthPath ?? null,
        })),
        routes: cfg.routes.map((r) => ({
          name: r.name,
          pathPrefix: r.pathPrefix,
          upstream: r.upstream,
          stripPrefix: r.stripPrefix,
          websocket: r.websocket,
          inspectBody: r.inspectBody,
          isAuthRoute: r.isAuthRoute,
          rateLimitTier: r.rateLimitTier ?? (r.isAuthRoute ? 'auth' : 'default'),
          requireAdminAuth: r.requireAdminAuth,
          disabledRules: r.disabledRules,
        })),
        rules: cfg.security.rules,
        customRules: cfg.security.customRules.map((c) => ({
          id: c.id,
          description: c.description,
          category: c.category,
          severity: c.severity,
          target: c.target,
          action: c.action,
        })),
        rateLimit: {
          enabled: cfg.security.rateLimit.enabled,
          tiers: cfg.security.rateLimit.tiers,
        },
        bans: {
          enabled: cfg.security.bans.enabled,
          violationThreshold: cfg.security.bans.violationThreshold,
          violationWindowMs: cfg.security.bans.violationWindowMs,
          durationsSec: cfg.security.bans.durationsSec,
          honeypotInstantBan: cfg.security.bans.honeypotInstantBan,
        },
        cors: {
          enabled: cfg.security.cors.enabled,
          allowedOrigins: cfg.security.cors.allowedOrigins,
          allowCredentials: cfg.security.cors.allowCredentials,
        },
        adminAuthEnabled: cfg.admin.auth.enabled,
      },
      deps,
      isHttps,
    );
    return true;
  }

  if (subPath === '/api/reload' && method === 'POST') {
    const statusBefore = deps.configManager.getStatus();
    if (!statusBefore.filePath) {
      sendJson(res, 400, { reloaded: false, error: 'Server was not started from a config file' }, deps, isHttps);
      return true;
    }
    const ok = deps.configManager.reload();
    const status = deps.configManager.getStatus();
    sendJson(res, ok ? 200 : 422, { reloaded: ok, config: status }, deps, isHttps);
    return true;
  }

  sendJson(res, 404, { error: 'Admin endpoint not found' }, deps, isHttps);
  return true;
}

function recordAuthFail(
  req: http.IncomingMessage,
  clientIp: string,
  requestId: string,
  pathname: string,
  deps: AdminHandlerDeps,
): void {
  deps.logger.logSecurity({
    requestId,
    eventType: 'admin_auth_fail',
    ruleId: 'admin.auth_failed',
    category: 'auth',
    severity: 'medium',
    action: 'block',
    clientIp,
    method: req.method ?? 'GET',
    path: pathname,
    userAgent: req.headers['user-agent'] ?? '',
    message: 'Unauthorized access attempt to admin endpoint',
  });
}
