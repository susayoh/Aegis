import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import type net from 'node:net';
import type { Duplex } from 'node:stream';
import { handleAdminRequest } from '../admin/routes.js';
import type { AegisConfig, RouteConfig } from '../config/schema.js';
import { ConfigManager } from '../config/manager.js';
import { AegisLogger, type LogAction } from '../observability/logger.js';
import { MetricsCollector } from '../observability/metrics.js';
import { verifyAdminAuth } from '../security/auth.js';
import { BanManager } from '../security/ban-manager.js';
import { applyCorsHeaders, evaluateCors, mergeCorsConfig } from '../security/cors.js';
import { applySecurityResponseHeaders, setSecurityHeadersOnResponse } from '../security/headers.js';
import { compileCidrList, extractClientIp, matchesCidrList, type ParsedCidr } from '../security/ip.js';
import { RateLimiter } from '../security/rate-limiter.js';
import { buildInspectionContext, splitRawUrl, WafEngine } from '../security/rules/index.js';
import { prepareRequestBody } from './body-stream.js';
import { Router } from './router.js';
import { UpstreamPool } from './upstream-pool.js';
import { proxyWebSocketUpgrade, upstreamPathWithBase, writeRawHttpError } from './websocket.js';

export const PACKAGE_VERSION = '1.0.0';

// Hop-by-hop headers defined by RFC 9110 that must not be blindly forwarded.
const HOP_BY_HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'proxy-authenticate',
  'proxy-authorization',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
]);

export interface AegisServerOptions {
  configManager?: ConfigManager;
  config?: AegisConfig;
  logger?: AegisLogger;
  metrics?: MetricsCollector;
  banManager?: BanManager;
  rateLimiter?: RateLimiter;
  wafEngine?: WafEngine;
  nowFn?: () => number;
}

export class AegisServer {
  public readonly configManager: ConfigManager;
  public readonly logger: AegisLogger;
  public readonly metrics: MetricsCollector;
  public readonly banManager: BanManager;
  public readonly rateLimiter: RateLimiter;
  public readonly wafEngine: WafEngine;
  public readonly router: Router;
  public readonly upstreamPool: UpstreamPool;

  private server: http.Server | https.Server | null = null;
  private isHttps = false;
  private trustedProxyCidrs: ParsedCidr[] = [];
  private allowlistCidrs: ParsedCidr[] = [];
  private denylistCidrs: ParsedCidr[] = [];
  private readonly activeSockets = new Set<Duplex>();
  private readonly activeWsSockets = new Set<Duplex>();
  private shuttingDown = false;
  private pruneTimer: NodeJS.Timeout | null = null;

  constructor(options: AegisServerOptions) {
    if (options.configManager) {
      this.configManager = options.configManager;
    } else if (options.config) {
      this.configManager = new ConfigManager(options.config);
    } else {
      throw new Error('Either configManager or config must be provided');
    }

    const cfg = this.configManager.config;
    const nowFn = options.nowFn ?? (() => Date.now());
    this.logger = options.logger ?? new AegisLogger(cfg);
    this.metrics =
      options.metrics ??
      new MetricsCollector(cfg.admin.metrics.latencyBucketsMs, cfg.admin.metrics.topOffendersLimit);
    this.banManager = options.banManager ?? new BanManager(cfg.security.bans, nowFn);
    this.rateLimiter = options.rateLimiter ?? new RateLimiter(cfg.security.rateLimit, nowFn);
    this.wafEngine = options.wafEngine ?? new WafEngine(cfg.security);
    this.router = new Router(cfg.routes);
    this.upstreamPool = new UpstreamPool(cfg.upstreams);

    this.compileIpLists(cfg);

    this.configManager.on('reload', (nextCfg, _prevCfg, version) => {
      this.applyReload(nextCfg, version);
    });
    this.configManager.on('reloadError', (err) => {
      this.metrics.recordConfigReload(false);
      this.logger.logSecurity({
        requestId: 'system',
        eventType: 'config_reload_error',
        ruleId: 'config.reload_error',
        category: 'config',
        severity: 'high',
        action: 'error',
        clientIp: 'local',
        method: 'SYS',
        path: 'config',
        userAgent: 'aegis',
        message: err.message,
      });
    });
  }

  public get address(): { host: string; port: number; url: string } | null {
    if (!this.server) return null;
    const addr = this.server.address();
    if (!addr || typeof addr === 'string') return null;
    const host = addr.address === '::' || addr.address === '0.0.0.0' ? '127.0.0.1' : addr.address;
    const proto = this.isHttps ? 'https' : 'http';
    return { host, port: addr.port, url: `${proto}://${host}:${addr.port}` };
  }

  public async start(): Promise<{ host: string; port: number; url: string }> {
    const cfg = this.configManager.config;
    this.shuttingDown = false;

    const handler = (req: http.IncomingMessage, res: http.ServerResponse) => {
      void this.handleHttpRequest(req, res);
    };

    if (cfg.server.tls.enabled) {
      this.isHttps = true;
      const key = fs.readFileSync(cfg.server.tls.keyFile!);
      const cert = fs.readFileSync(cfg.server.tls.certFile!);
      this.server = https.createServer({ key, cert }, handler);
    } else {
      this.isHttps = false;
      this.server = http.createServer(handler);
    }

    this.server.requestTimeout = cfg.server.requestTimeoutMs;
    this.server.headersTimeout = cfg.server.headersTimeoutMs;
    this.server.keepAliveTimeout = cfg.server.keepAliveTimeoutMs;
    this.server.maxConnections = cfg.server.maxConnections;

    this.server.on('connection', (socket: net.Socket) => {
      this.activeSockets.add(socket);
      socket.once('close', () => {
        this.activeSockets.delete(socket);
      });
    });

    this.server.on('upgrade', (req, socket, head) => {
      this.handleUpgrade(req, socket, head);
    });

    this.server.on('clientError', (err, socket) => {
      if ((err as NodeJS.ErrnoException).code === 'ECONNRESET' || !socket.writable) {
        return;
      }
      writeRawHttpError(
        socket,
        400,
        'Bad Request',
        JSON.stringify({ error: 'Malformed HTTP request', statusCode: 400 }),
      );
    });

    // Periodically prune expired bans/violations so idle memory stays flat.
    this.pruneTimer = setInterval(() => {
      this.banManager.prune();
    }, 60000);
    this.pruneTimer.unref?.();

    this.configManager.startWatching();

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(cfg.server.port, cfg.server.host, () => {
        this.server!.removeListener('error', reject);
        resolve();
      });
    });

    const bound = this.address!;
    this.logger.logSystem('info', `${cfg.server.proxyName} listening at ${bound.url}`, {
      mode: cfg.security.mode,
      routes: cfg.routes.length,
      upstreams: Object.keys(cfg.upstreams).length,
      hotReload: cfg.hotReload.enabled,
    });
    return bound;
  }

  public async stop(): Promise<void> {
    if (this.shuttingDown) return;
    this.shuttingDown = true;

    this.configManager.stopWatching();
    if (this.pruneTimer) {
      clearInterval(this.pruneTimer);
      this.pruneTimer = null;
    }

    const timeoutMs = this.configManager.config.server.shutdownTimeoutMs;

    if (this.server) {
      const serverToClose = this.server;
      this.server = null;

      // Close idle keep-alive sockets immediately while letting active requests finish.
      if (typeof serverToClose.closeIdleConnections === 'function') {
        serverToClose.closeIdleConnections();
      }

      await new Promise<void>((resolve) => {
        let finished = false;
        const forceTimer = setTimeout(() => {
          if (finished) return;
          finished = true;
          for (const ws of this.activeWsSockets) {
            ws.destroy();
          }
          for (const socket of this.activeSockets) {
            socket.destroy();
          }
          if (typeof serverToClose.closeAllConnections === 'function') {
            serverToClose.closeAllConnections();
          }
          resolve();
        }, timeoutMs);
        forceTimer.unref?.();

        serverToClose.close(() => {
          if (finished) return;
          finished = true;
          clearTimeout(forceTimer);
          resolve();
        });
      });
    }

    for (const ws of this.activeWsSockets) {
      ws.destroy();
    }
    this.activeWsSockets.clear();
    this.activeSockets.clear();

    this.upstreamPool.destroy();
    await this.logger.close();
  }

  private compileIpLists(cfg: AegisConfig): void {
    this.trustedProxyCidrs = compileCidrList(cfg.server.trustedProxies);
    this.allowlistCidrs = compileCidrList(cfg.security.ipFilter.allowlist);
    this.denylistCidrs = compileCidrList(cfg.security.ipFilter.denylist);
  }

  private applyReload(next: AegisConfig, version: number): void {
    this.compileIpLists(next);
    this.router.reconfigure(next.routes);
    this.upstreamPool.reconfigure(next.upstreams);
    this.banManager.reconfigure(next.security.bans);
    this.rateLimiter.reconfigure(next.security.rateLimit);
    this.wafEngine.reconfigure(next.security);
    this.logger.reconfigure(next);
    this.metrics.reconfigure(next.admin.metrics.latencyBucketsMs, next.admin.metrics.topOffendersLimit);
    this.metrics.recordConfigReload(true);

    if (this.server) {
      this.server.requestTimeout = next.server.requestTimeoutMs;
      this.server.headersTimeout = next.server.headersTimeoutMs;
      this.server.keepAliveTimeout = next.server.keepAliveTimeoutMs;
    }

    this.logger.logSecurity({
      requestId: 'system',
      eventType: 'config_reload',
      ruleId: 'config.reloaded',
      category: 'config',
      severity: 'low',
      action: 'info',
      clientIp: 'local',
      method: 'SYS',
      path: 'config',
      userAgent: 'aegis',
      message: `Configuration reloaded successfully to version ${version} (mode=${next.security.mode})`,
    });
  }

  private async handleHttpRequest(
    req: http.IncomingMessage,
    res: http.ServerResponse,
  ): Promise<void> {
    const startNs = performance.now();
    const requestId = crypto.randomUUID();
    const cfg = this.configManager.config;
    const rawUrl = req.url || '/';
    const { rawPath, rawQuery } = splitRawUrl(rawUrl);
    const method = (req.method || 'GET').toUpperCase();
    const userAgent = Array.isArray(req.headers['user-agent'])
      ? req.headers['user-agent'].join(' ')
      : req.headers['user-agent'] ?? '';
    const clientIp = extractClientIp(
      req.socket.remoteAddress,
      req.headers,
      cfg.server.trustProxy,
      this.trustedProxyCidrs,
    );

    const clHeader = req.headers['content-length'];
    const initialBytesIn =
      typeof clHeader === 'string' && /^\d+$/.test(clHeader) ? Number.parseInt(clHeader, 10) : 0;

    let bytesIn = initialBytesIn;
    let bytesOut = 0;
    let routeName: string | null = null;
    let upstreamName: string | null = null;
    let action: LogAction = 'allow';
    let triggeredRuleId: string | undefined;
    let logged = false;

    this.metrics.incActiveConnections();
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    res.write = ((chunk: unknown, encodingOrCb?: unknown, cb?: unknown) => {
      if (chunk !== null && chunk !== undefined) {
        bytesOut += Buffer.isBuffer(chunk)
          ? chunk.length
          : typeof chunk === 'string'
            ? Buffer.byteLength(chunk)
            : 0;
      }
      return (origWrite as (...args: unknown[]) => boolean)(chunk, encodingOrCb, cb);
    }) as typeof res.write;

    res.end = ((chunk?: unknown, encodingOrCb?: unknown, cb?: unknown) => {
      if (chunk !== null && chunk !== undefined && typeof chunk !== 'function') {
        bytesOut += Buffer.isBuffer(chunk)
          ? chunk.length
          : typeof chunk === 'string'
            ? Buffer.byteLength(chunk)
            : 0;
      }
      return (origEnd as (...args: unknown[]) => http.ServerResponse)(chunk, encodingOrCb, cb);
    }) as typeof res.end;

    const finishLog = () => {
      if (logged) return;
      logged = true;
      this.metrics.decActiveConnections();
      const durationMs = Number((performance.now() - startNs).toFixed(2));
      const status = res.statusCode || 500;
      this.metrics.recordRequest(status, durationMs, bytesIn, bytesOut);
      this.logger.logAccess({
        requestId,
        clientIp,
        method,
        path: rawPath,
        query: rawQuery,
        status,
        bytesIn,
        bytesOut,
        durationMs,
        route: routeName,
        upstream: upstreamName,
        userAgent,
        action,
        ...(triggeredRuleId ? { ruleId: triggeredRuleId } : {}),
      });
    };

    res.once('finish', finishLog);
    res.once('close', finishLog);

    try {
      res.setHeader('X-Request-Id', requestId);

      // 1. Admin routes (health, readiness, metrics, dashboard, ban/unban API).
      let parsedSearch = new URLSearchParams();
      if (rawQuery) {
        parsedSearch = new URLSearchParams(rawQuery);
      }
      const handledAdmin = await handleAdminRequest(
        req,
        res,
        rawPath,
        parsedSearch,
        clientIp,
        requestId,
        this.shouldEmitHsts(req, cfg),
        {
          configManager: this.configManager,
          logger: this.logger,
          metrics: this.metrics,
          banManager: this.banManager,
          upstreamPool: this.upstreamPool,
          packageVersion: PACKAGE_VERSION,
        },
      );
      if (handledAdmin) {
        action = 'admin';
        return;
      }

      // 2. IP allowlist/denylist & active ban checks.
      const isAllowlisted = matchesCidrList(clientIp, this.allowlistCidrs);
      const isDenylisted = !isAllowlisted && matchesCidrList(clientIp, this.denylistCidrs);
      const bypassWaf = isAllowlisted && cfg.security.ipFilter.allowlistBypassesWaf;

      if (isDenylisted) {
        action = 'block';
        triggeredRuleId = 'ip.denylist';
        this.metrics.recordBlock('ip.denylist', 'ip_filter', clientIp);
        this.logger.logSecurity({
          requestId,
          eventType: 'ip_denylist',
          ruleId: 'ip.denylist',
          category: 'ip_filter',
          severity: 'high',
          action: 'block',
          clientIp,
          method,
          path: rawPath,
          userAgent,
          message: 'Client IP matched configured denylist',
        });
        this.sendErrorResponse(res, 403, 'Access denied', requestId, cfg, true);
        return;
      }

      if (!isAllowlisted) {
        const activeBan = this.banManager.getActiveBan(clientIp);
        if (activeBan) {
          const remainingSec = Math.max(1, Math.ceil((activeBan.expiresAtMs - Date.now()) / 1000));
          action = 'ban';
          triggeredRuleId = 'ip.banned';
          this.metrics.recordBanBlock(clientIp);
          this.logger.logSecurity({
            requestId,
            eventType: 'ip_banned',
            ruleId: 'ip.banned',
            category: 'ban',
            severity: 'high',
            action: 'block',
            clientIp,
            method,
            path: rawPath,
            userAgent,
            message: `Blocked banned IP (${activeBan.reason}); ${remainingSec}s remaining`,
            banDurationSec: activeBan.durationSec,
          });
          this.sendErrorResponse(
            res,
            cfg.security.bans.responseStatus,
            'Temporarily banned due to repeated security violations',
            requestId,
            cfg,
            true,
            { 'Retry-After': String(remainingSec) },
          );
          return;
        }
      }

      // 3. Path-based routing.
      const routeMatch = this.router.match(rawPath, rawQuery, method);
      if (!routeMatch) {
        action = 'error';
        this.sendErrorResponse(res, 404, 'No matching route', requestId, cfg, false);
        return;
      }
      const route = routeMatch.route;
      routeName = route.name;
      upstreamName = route.upstream;

      // 4. CORS evaluation and preflight handling.
      const corsCfg = mergeCorsConfig(cfg.security.cors, route.cors);
      const corsEval = evaluateCors(method, req.headers, corsCfg);
      if (corsEval.isPreflight && corsCfg.handlePreflight) {
        action = 'preflight';
        setSecurityHeadersOnResponse(res, cfg.security.headers, { isHttps: this.shouldEmitHsts(req, cfg) });
        for (const [k, v] of Object.entries(corsEval.headers)) {
          res.setHeader(k, v);
        }
        res.writeHead(corsEval.allowed ? 204 : 403);
        res.end();
        return;
      }

      if (!routeMatch.methodAllowed) {
        action = 'error';
        const allowHeader = route.methods ? route.methods.join(', ') : '';
        this.sendErrorResponse(
          res,
          405,
          `Method ${method} not allowed`,
          requestId,
          cfg,
          false,
          allowHeader ? { Allow: allowHeader } : {},
        );
        return;
      }

      // 5. Optional admin authentication gate on specific upstream routes.
      if (route.requireAdminAuth && cfg.admin.auth.enabled) {
        const auth = verifyAdminAuth(req.headers, cfg.admin.auth);
        if (!auth.authenticated) {
          action = 'block';
          triggeredRuleId = 'auth.required';
          this.metrics.recordBlock('auth.required', 'auth', clientIp);
          this.logger.logSecurity({
            requestId,
            eventType: 'admin_auth_fail',
            ruleId: 'auth.required',
            category: 'auth',
            severity: 'medium',
            action: 'block',
            clientIp,
            method,
            path: rawPath,
            userAgent,
            message: `Unauthorized access to protected route "${route.name}"`,
          });
          this.sendErrorResponse(
            res,
            401,
            'Authentication required',
            requestId,
            cfg,
            false,
            auth.challengeHeader ? { 'WWW-Authenticate': auth.challengeHeader } : {},
          );
          return;
        }
      }

      // 6. Rate limiting (per IP & per route/tier, stricter on auth endpoints).
      if (!bypassWaf) {
        const rl = this.rateLimiter.consume(clientIp, rawPath, route);
        if (rl.enabled) {
          res.setHeader('X-RateLimit-Limit', String(rl.limit));
          res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
          res.setHeader('X-RateLimit-Reset', String(rl.resetSec));
        }
        if (!rl.allowed) {
          action = 'rate_limit';
          triggeredRuleId = rl.ruleId;
          this.metrics.recordRateLimit(clientIp, rl.ruleId);
          this.logger.logSecurity({
            requestId,
            eventType: 'rate_limit',
            ruleId: rl.ruleId,
            category: 'rate_limit',
            severity: rl.tier === 'auth' ? 'high' : 'medium',
            action: 'rate_limit',
            clientIp,
            method,
            path: rawPath,
            userAgent,
            message: `Rate limit exceeded on tier "${rl.tier}" (retry after ${rl.retryAfterSec}s)`,
          });
          this.recordViolationAndMaybeBan(
            clientIp,
            `Rate limit exceeded (${rl.ruleId})`,
            rl.ruleId,
            requestId,
            method,
            rawPath,
            userAgent,
            isAllowlisted,
          );
          this.sendErrorResponse(
            res,
            429,
            'Too many requests',
            requestId,
            cfg,
            true,
            { 'Retry-After': String(rl.retryAfterSec) },
          );
          return;
        }
      }

      // 7. Pre-body WAF inspection (URL, path, query, headers, bot/scanner, honeypot, limits).
      if (!bypassWaf) {
        const preCtx = buildInspectionContext({
          method,
          rawUrl,
          headers: req.headers,
          rawHeaders: req.rawHeaders,
          clientIp,
          bodyText: null,
          config: cfg.security,
        });
        const preOutcome = this.wafEngine.inspectContext(preCtx, route);
        if (preOutcome.primaryMatch) {
          const handled = this.handleWafMatch(
            preOutcome.blocked,
            preOutcome.honeypot,
            preOutcome.primaryMatch,
            res,
            requestId,
            clientIp,
            method,
            rawPath,
            userAgent,
            isAllowlisted,
            cfg,
          );
          if (handled) {
            action = preOutcome.honeypot ? 'honeypot' : 'block';
            triggeredRuleId = preOutcome.primaryMatch.ruleId;
            return;
          }
          action = 'monitor_hit';
          triggeredRuleId = preOutcome.primaryMatch.ruleId;
        }
      }

      // 8. Body streaming / bounded prefix inspection.
      const maxBodyBytes = route.maxBodyBytes ?? cfg.security.limits.maxBodyBytes;
      const maxInspectBodyBytes =
        route.maxInspectBodyBytes ?? cfg.security.limits.maxInspectBodyBytes;
      const contentType =
        typeof req.headers['content-type'] === 'string' ? req.headers['content-type'] : '';
      const shouldInspectBody =
        !bypassWaf && route.inspectBody && this.wafEngine.shouldInspectContentType(contentType);

      const prepared = await prepareRequestBody(req, {
        shouldInspect: shouldInspectBody,
        maxBodyBytes,
        maxInspectBodyBytes,
        onInspectOverflow: route.onInspectOverflow,
      });

      if (prepared.kind === 'rejected') {
        action = 'block';
        triggeredRuleId = prepared.ruleId;
        this.metrics.recordBlock(prepared.ruleId, 'request_limits', clientIp);
        this.logger.logSecurity({
          requestId,
          eventType: 'waf_block',
          ruleId: prepared.ruleId,
          category: 'request_limits',
          severity: 'medium',
          action: 'block',
          clientIp,
          method,
          path: rawPath,
          matchedTarget: 'body',
          userAgent,
          message: prepared.message,
        });
        this.sendErrorResponse(res, prepared.statusCode, prepared.message, requestId, cfg, true);
        return;
      }

      bytesIn = prepared.bytesRead;

      if (shouldInspectBody && prepared.bodyText !== null) {
        const bodyOutcome = this.wafEngine.inspect(
          {
            method,
            rawUrl,
            headers: req.headers,
            rawHeaders: req.rawHeaders,
            clientIp,
            bodyText: prepared.bodyText,
            bodyTruncatedForInspect: prepared.truncatedForInspect,
            config: cfg.security,
          },
          route,
        );
        if (bodyOutcome.primaryMatch) {
          const handled = this.handleWafMatch(
            bodyOutcome.blocked,
            bodyOutcome.honeypot,
            bodyOutcome.primaryMatch,
            res,
            requestId,
            clientIp,
            method,
            rawPath,
            userAgent,
            isAllowlisted,
            cfg,
          );
          if (handled) {
            if (prepared.stream) prepared.stream.destroy();
            req.resume();
            action = bodyOutcome.honeypot ? 'honeypot' : 'block';
            triggeredRuleId = bodyOutcome.primaryMatch.ruleId;
            return;
          }
          action = 'monitor_hit';
          triggeredRuleId = bodyOutcome.primaryMatch.ruleId;
        }
      }

      // 9. Forward request to matched upstream pool.
      const entry = this.upstreamPool.get(route.upstream);
      if (!entry) {
        action = 'error';
        this.metrics.recordUpstreamError();
        this.sendErrorResponse(res, 502, 'Upstream not available', requestId, cfg, false);
        return;
      }

      await this.forwardToUpstream(
        req,
        res,
        route,
        entry,
        routeMatch.upstreamPath,
        prepared.stream,
        prepared.hasBody,
        prepared.streamingPassthrough,
        clientIp,
        requestId,
        corsEval.allowed ? corsEval.headers : null,
        cfg,
        () => {
          action = 'error';
        },
      );
    } catch (err) {
      action = 'error';
      this.logger.logSystem('error', 'Unhandled request error', {
        requestId,
        error: (err as Error).message,
      });
      if (!res.headersSent) {
        this.sendErrorResponse(res, 500, 'Internal proxy error', requestId, cfg, true);
      } else {
        res.destroy();
      }
    }
  }

  private forwardToUpstream(
    req: http.IncomingMessage,
    res: http.ServerResponse,
    route: RouteConfig,
    entry: NonNullable<ReturnType<UpstreamPool['get']>>,
    upstreamPath: string,
    bodyStream: NodeJS.ReadableStream | null,
    hasBody: boolean,
    streamingPassthrough: boolean,
    clientIp: string,
    requestId: string,
    corsHeaders: Record<string, string> | null,
    cfg: AegisConfig,
    onError: () => void,
  ): Promise<void> {
    return new Promise((resolve) => {
      const upstreamHeaders: http.OutgoingHttpHeaders = {};
      const connectionTokens = new Set(
        (req.headers.connection ?? '')
          .split(',')
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean),
      );

      for (const [key, value] of Object.entries(req.headers)) {
        if (value === undefined) continue;
        const lower = key.toLowerCase();
        if (HOP_BY_HOP_HEADERS.has(lower) || connectionTokens.has(lower)) continue;
        upstreamHeaders[lower] = value;
      }

      if (!route.preserveHost) {
        upstreamHeaders.host = entry.url.host;
      }

      const prevXff = req.headers['x-forwarded-for'];
      const xffBase = Array.isArray(prevXff) ? prevXff.join(', ') : prevXff;
      upstreamHeaders['x-forwarded-for'] = xffBase ? `${xffBase}, ${clientIp}` : clientIp;
      upstreamHeaders['x-forwarded-proto'] = this.isHttps ? 'https' : 'http';
      if (req.headers.host) {
        upstreamHeaders['x-forwarded-host'] = req.headers.host;
      }
      upstreamHeaders['x-request-id'] = requestId;

      for (const [k, v] of Object.entries(route.extraHeaders)) {
        upstreamHeaders[k.toLowerCase()] = v;
      }

      if (streamingPassthrough && req.headers['content-length'] === undefined && hasBody) {
        upstreamHeaders['transfer-encoding'] = 'chunked';
      }

      const port = entry.url.port
        ? Number(entry.url.port)
        : entry.isHttps
          ? 443
          : 80;
      const mod = entry.isHttps ? https : http;
      const timeoutMs = route.timeoutMs ?? entry.config.timeoutMs;
      let done = false;

      const finish = () => {
        if (done) return;
        done = true;
        resolve();
      };

      const upstreamReq = mod.request(
        {
          hostname: entry.url.hostname,
          port,
          path: upstreamPathWithBase(entry.url.pathname, upstreamPath),
          method: req.method,
          headers: upstreamHeaders,
          agent: entry.agent,
          timeout: timeoutMs,
          rejectUnauthorized: entry.config.rejectUnauthorized,
        },
        (upstreamRes) => {
          const responseHopTokens = new Set(
            (upstreamRes.headers.connection ?? '')
              .split(',')
              .map((t) => t.trim().toLowerCase())
              .filter(Boolean),
          );
          const rawOut: http.OutgoingHttpHeaders = {};
          for (const [k, v] of Object.entries(upstreamRes.headers)) {
            if (v === undefined) continue;
            const lower = k.toLowerCase();
            if (HOP_BY_HOP_HEADERS.has(lower) || responseHopTokens.has(lower)) continue;
            rawOut[lower] = v;
          }

          const finalHeaders = applySecurityResponseHeaders(rawOut, cfg.security.headers, {
            isHttps: this.shouldEmitHsts(req, cfg),
          });
          finalHeaders['x-request-id'] = requestId;
          if (corsHeaders) {
            applyCorsHeaders(finalHeaders, corsHeaders);
          }

          // Preserve rate-limit headers already attached to res.
          for (const rlHeader of ['x-ratelimit-limit', 'x-ratelimit-remaining', 'x-ratelimit-reset']) {
            const val = res.getHeader(rlHeader);
            if (val !== undefined) finalHeaders[rlHeader] = val;
          }

          res.writeHead(upstreamRes.statusCode ?? 502, upstreamRes.statusMessage, finalHeaders);
          upstreamRes.pipe(res);

          upstreamRes.on('error', (err) => {
            onError();
            this.metrics.recordUpstreamError();
            this.logger.logSystem('warn', 'Upstream response stream error', {
              requestId,
              upstream: entry.key,
              error: err.message,
            });
            res.destroy(err);
            finish();
          });
          res.once('finish', finish);
          res.once('close', finish);
        },
      );

      upstreamReq.on('socket', (socket) => {
        if (!socket.connecting) return;
        const connectTimer = setTimeout(() => {
          upstreamReq.destroy(new Error(`Upstream connect timeout after ${entry.config.connectTimeoutMs}ms`));
        }, entry.config.connectTimeoutMs);
        connectTimer.unref?.();
        socket.once('connect', () => clearTimeout(connectTimer));
        socket.once('close', () => clearTimeout(connectTimer));
      });

      upstreamReq.on('timeout', () => {
        const err = new Error(`Upstream timeout after ${timeoutMs}ms`);
        (err as NodeJS.ErrnoException).code = 'ETIMEDOUT';
        upstreamReq.destroy(err);
      });

      upstreamReq.on('error', (err: NodeJS.ErrnoException) => {
        onError();
        this.metrics.recordUpstreamError();
        const isTimeout = err.code === 'ETIMEDOUT' || err.message.includes('timeout');
        if (!res.headersSent && !res.destroyed) {
          this.sendErrorResponse(
            res,
            isTimeout ? 504 : 502,
            isTimeout ? 'Upstream gateway timeout' : 'Upstream gateway error',
            requestId,
            cfg,
            false,
          );
        } else if (!res.destroyed) {
          res.destroy();
        }
        finish();
      });

      req.on('aborted', () => {
        if (!upstreamReq.destroyed) {
          upstreamReq.destroy();
        }
        finish();
      });

      if (bodyStream && hasBody) {
        bodyStream.on('error', (err) => {
          upstreamReq.destroy(err);
        });
        bodyStream.pipe(upstreamReq);
      } else {
        upstreamReq.end();
      }
    });
  }

  private handleUpgrade(req: http.IncomingMessage, socket: Duplex, head: Buffer): void {
    const requestId = crypto.randomUUID();
    const cfg = this.configManager.config;
    const rawUrl = req.url || '/';
    const { rawPath, rawQuery } = splitRawUrl(rawUrl);
    const userAgent = Array.isArray(req.headers['user-agent'])
      ? req.headers['user-agent'].join(' ')
      : req.headers['user-agent'] ?? '';
    const clientIp = extractClientIp(
      req.socket.remoteAddress ?? (socket as net.Socket).remoteAddress,
      req.headers,
      cfg.server.trustProxy,
      this.trustedProxyCidrs,
    );

    const isAllowlisted = matchesCidrList(clientIp, this.allowlistCidrs);
    const isDenylisted = !isAllowlisted && matchesCidrList(clientIp, this.denylistCidrs);
    const bypassWaf = isAllowlisted && cfg.security.ipFilter.allowlistBypassesWaf;

    if (isDenylisted) {
      this.metrics.recordBlock('ip.denylist', 'ip_filter', clientIp);
      writeRawHttpError(socket, 403, 'Forbidden', JSON.stringify({ error: 'Access denied', requestId }));
      return;
    }

    if (!isAllowlisted) {
      const ban = this.banManager.getActiveBan(clientIp);
      if (ban) {
        this.metrics.recordBanBlock(clientIp);
        writeRawHttpError(
          socket,
          cfg.security.bans.responseStatus,
          'Forbidden',
          JSON.stringify({ error: 'Temporarily banned', requestId }),
        );
        return;
      }
    }

    const match = this.router.match(rawPath, rawQuery, 'GET');
    if (!match || !match.route.websocket) {
      writeRawHttpError(
        socket,
        match ? 403 : 404,
        match ? 'Forbidden' : 'Not Found',
        JSON.stringify({ error: match ? 'WebSocket upgrades disabled for route' : 'No matching route', requestId }),
      );
      return;
    }

    if (!bypassWaf) {
      const rl = this.rateLimiter.consume(clientIp, rawPath, match.route);
      if (!rl.allowed) {
        this.metrics.recordRateLimit(clientIp, rl.ruleId);
        writeRawHttpError(
          socket,
          429,
          'Too Many Requests',
          JSON.stringify({ error: 'Rate limit exceeded', requestId }),
          { 'Retry-After': String(rl.retryAfterSec) },
        );
        return;
      }

      const outcome = this.wafEngine.inspect(
        {
          method: 'GET',
          rawUrl,
          headers: req.headers,
          rawHeaders: req.rawHeaders,
          clientIp,
          bodyText: null,
          config: cfg.security,
        },
        match.route,
      );
      if (outcome.blocked && outcome.primaryMatch) {
        this.metrics.recordBlock(outcome.primaryMatch.ruleId, outcome.primaryMatch.category, clientIp);
        this.logger.logSecurity({
          requestId,
          eventType: outcome.honeypot ? 'honeypot' : 'waf_block',
          ruleId: outcome.primaryMatch.ruleId,
          category: outcome.primaryMatch.category,
          severity: outcome.primaryMatch.severity,
          action: 'block',
          clientIp,
          method: 'WS',
          path: rawPath,
          matchedTarget: outcome.primaryMatch.target,
          payloadExcerpt: outcome.primaryMatch.excerpt,
          userAgent,
          message: outcome.primaryMatch.message,
        });
        writeRawHttpError(
          socket,
          outcome.primaryMatch.statusCode,
          'Forbidden',
          JSON.stringify({ error: 'Request blocked by WAF', ruleId: outcome.primaryMatch.ruleId, requestId }),
        );
        return;
      }
    }

    const entry = this.upstreamPool.get(match.route.upstream);
    if (!entry) {
      this.metrics.recordUpstreamError();
      writeRawHttpError(socket, 502, 'Bad Gateway', JSON.stringify({ error: 'Upstream unavailable', requestId }));
      return;
    }

    proxyWebSocketUpgrade({
      req,
      clientSocket: socket,
      head,
      entry,
      upstreamPath: match.upstreamPath,
      clientIp,
      requestId,
      preserveHost: match.route.preserveHost,
      isHttpsClient: this.isHttps,
      extraHeaders: match.route.extraHeaders,
      timeoutMs: match.route.timeoutMs ?? entry.config.timeoutMs,
      onEstablished: (cSock, uSock) => {
        this.activeWsSockets.add(cSock);
        this.activeWsSockets.add(uSock);
        this.metrics.incActiveWebSockets();
      },
      onClosed: (cSock, uSock, durationMs, error) => {
        this.activeWsSockets.delete(cSock);
        if (uSock) this.activeWsSockets.delete(uSock);
        this.metrics.decActiveWebSockets();
        if (error) {
          this.metrics.recordUpstreamError();
        }
        this.logger.logAccess({
          requestId,
          clientIp,
          method: 'WS',
          path: rawPath,
          query: rawQuery,
          status: error ? 502 : 101,
          bytesIn: 0,
          bytesOut: 0,
          durationMs,
          route: match.route.name,
          upstream: entry.key,
          userAgent,
          action: error ? 'error' : 'allow',
          websocket: true,
        });
      },
    });
  }

  private handleWafMatch(
    blocked: boolean,
    honeypot: boolean,
    match: { ruleId: string; category: string; severity: 'low' | 'medium' | 'high' | 'critical'; target: string; excerpt: string; message: string; statusCode: number },
    res: http.ServerResponse,
    requestId: string,
    clientIp: string,
    method: string,
    rawPath: string,
    userAgent: string,
    isAllowlisted: boolean,
    cfg: AegisConfig,
  ): boolean {
    if (!blocked) {
      this.metrics.recordMonitorHit(match.ruleId, match.category);
      this.logger.logSecurity({
        requestId,
        eventType: 'waf_monitor',
        ruleId: match.ruleId,
        category: match.category,
        severity: match.severity,
        action: 'log',
        clientIp,
        method,
        path: rawPath,
        matchedTarget: match.target,
        payloadExcerpt: match.excerpt,
        userAgent,
        message: `[monitor] ${match.message}`,
      });
      return false;
    }

    if (honeypot) {
      this.metrics.recordHoneypot(clientIp, match.ruleId);
      let banSec: number | undefined;
      if (cfg.security.bans.honeypotInstantBan && !isAllowlisted) {
        const ban = this.banManager.instantBan(clientIp, match.message, match.ruleId);
        banSec = ban?.durationSec;
      }
      this.logger.logSecurity({
        requestId,
        eventType: 'honeypot',
        ruleId: match.ruleId,
        category: 'honeypot',
        severity: 'critical',
        action: banSec ? 'ban' : 'block',
        clientIp,
        method,
        path: rawPath,
        matchedTarget: match.target,
        payloadExcerpt: match.excerpt,
        userAgent,
        message: match.message,
        banDurationSec: banSec,
      });
      this.sendErrorResponse(res, match.statusCode, 'Forbidden', requestId, cfg, true);
      return true;
    }

    this.metrics.recordBlock(match.ruleId, match.category, clientIp);
    this.logger.logSecurity({
      requestId,
      eventType: 'waf_block',
      ruleId: match.ruleId,
      category: match.category,
      severity: match.severity,
      action: 'block',
      clientIp,
      method,
      path: rawPath,
      matchedTarget: match.target,
      payloadExcerpt: match.excerpt,
      userAgent,
      message: match.message,
    });

    this.recordViolationAndMaybeBan(
      clientIp,
      match.message,
      match.ruleId,
      requestId,
      method,
      rawPath,
      userAgent,
      isAllowlisted,
    );

    this.sendErrorResponse(
      res,
      match.statusCode,
      'Request blocked by Aegis WAF',
      requestId,
      cfg,
      true,
      {},
      match.ruleId,
    );
    return true;
  }

  private recordViolationAndMaybeBan(
    clientIp: string,
    reason: string,
    ruleId: string,
    requestId: string,
    method: string,
    rawPath: string,
    userAgent: string,
    isAllowlisted: boolean,
  ): void {
    if (isAllowlisted) return;
    const outcome = this.banManager.recordViolation(clientIp, reason, ruleId);
    if (outcome.banned && outcome.ban) {
      this.logger.logSecurity({
        requestId,
        eventType: 'ip_banned',
        ruleId: 'ip.auto_ban',
        category: 'ban',
        severity: 'critical',
        action: 'ban',
        clientIp,
        method,
        path: rawPath,
        userAgent,
        message: `IP automatically banned for ${outcome.ban.durationSec}s (ban #${outcome.ban.banCount}) after repeated violations`,
        banDurationSec: outcome.ban.durationSec,
        violations: outcome.violations,
      });
    }
  }

  private shouldEmitHsts(req: http.IncomingMessage, cfg: AegisConfig): boolean {
    if (this.isHttps) return true;
    if (cfg.security.headers.hsts.includeOnHttp) return true;
    const xfp = req.headers['x-forwarded-proto'];
    return cfg.server.trustProxy && typeof xfp === 'string' && xfp.split(',')[0]?.trim().toLowerCase() === 'https';
  }

  private sendErrorResponse(
    res: http.ServerResponse,
    statusCode: number,
    message: string,
    requestId: string,
    cfg: AegisConfig,
    closeConnection: boolean,
    extraHeaders: Record<string, string> = {},
    ruleId?: string,
  ): void {
    if (res.headersSent || res.destroyed) return;
    setSecurityHeadersOnResponse(res, cfg.security.headers, {
      isHttps: this.isHttps || cfg.security.headers.hsts.includeOnHttp,
    });
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.setHeader('Cache-Control', 'no-store');
    if (closeConnection) {
      res.setHeader('Connection', 'close');
    }
    for (const [k, v] of Object.entries(extraHeaders)) {
      res.setHeader(k, v);
    }
    const payload = JSON.stringify({
      error: message,
      statusCode,
      requestId,
      ...(ruleId ? { ruleId } : {}),
    });
    res.writeHead(statusCode);
    res.end(payload);
  }
}
