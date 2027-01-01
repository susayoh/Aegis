import { z } from 'zod';
import { isValidCidrOrIp } from '../security/ip.js';

const cidrsSchema = z.array(
  z.string().min(1).refine((val) => isValidCidrOrIp(val), {
    message: 'Invalid IP address or CIDR notation',
  }),
);

const tokenBucketSchema = z.object({
  capacity: z.number().positive(),
  refillPerSecond: z.number().positive(),
});

export const customRuleSchema = z.object({
  id: z.string().regex(/^[a-zA-Z0-9._-]+$/, 'Rule id must match [a-zA-Z0-9._-]+'),
  description: z.string().min(1).default('Custom rule'),
  category: z.string().min(1).default('custom'),
  severity: z.enum(['low', 'medium', 'high', 'critical']).default('medium'),
  target: z
    .enum(['any', 'url', 'path', 'query', 'headers', 'body', 'userAgent'])
    .default('any'),
  pattern: z.string().min(1).refine(
    (p) => {
      try {
        new RegExp(p, 'i');
        return true;
      } catch {
        return false;
      }
    },
    { message: 'Invalid regular expression pattern' },
  ),
  flags: z.string().regex(/^[ims]*$/).default('i'),
  action: z.enum(['block', 'log']).default('block'),
  score: z.number().int().min(1).max(100).default(10),
});

export const corsSchema = z.object({
  enabled: z.boolean().default(true),
  allowedOrigins: z.array(z.string()).default([]),
  allowedMethods: z
    .array(z.string())
    .default(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD']),
  allowedHeaders: z
    .array(z.string())
    .default(['Content-Type', 'Authorization', 'X-Requested-With', 'X-API-Key']),
  exposedHeaders: z.array(z.string()).default(['X-Request-Id']),
  allowCredentials: z.boolean().default(false),
  maxAgeSec: z.number().int().min(0).default(86400),
  handlePreflight: z.boolean().default(true),
});

export const upstreamSchema = z.object({
  url: z.string().url().refine(
    (val) => {
      const protocol = new URL(val).protocol;
      return protocol === 'http:' || protocol === 'https:';
    },
    { message: 'Upstream URL must use http:// or https://' },
  ),
  timeoutMs: z.number().int().positive().default(30000),
  connectTimeoutMs: z.number().int().positive().default(5000),
  keepAlive: z.boolean().default(true),
  maxSockets: z.number().int().positive().default(64),
  maxFreeSockets: z.number().int().min(0).default(16),
  rejectUnauthorized: z.boolean().default(true),
  healthPath: z.string().startsWith('/').optional(),
});

export const routeSchema = z.object({
  name: z.string().min(1),
  pathPrefix: z.string().startsWith('/'),
  upstream: z.string().min(1),
  stripPrefix: z.boolean().default(false),
  preserveHost: z.boolean().default(true),
  methods: z.array(z.string().min(1)).optional(),
  websocket: z.boolean().default(true),
  inspectBody: z.boolean().default(true),
  maxBodyBytes: z.number().int().positive().optional(),
  maxInspectBodyBytes: z.number().int().positive().optional(),
  onInspectOverflow: z.enum(['inspect_prefix', 'block', 'stream']).default('inspect_prefix'),
  rateLimitTier: z.enum(['default', 'auth', 'strict', 'relaxed', 'none']).optional(),
  customRateLimit: tokenBucketSchema.optional(),
  isAuthRoute: z.boolean().default(false),
  requireAdminAuth: z.boolean().default(false),
  cors: corsSchema.partial().optional(),
  timeoutMs: z.number().int().positive().optional(),
  disabledRules: z.array(z.string()).default([]),
  extraHeaders: z.record(z.string(), z.string()).default({}),
});

export const DEFAULT_SCANNER_USER_AGENTS = [
  'sqlmap',
  'nikto',
  'nmap',
  'masscan',
  'zgrab',
  'dirbuster',
  'gobuster',
  'feroxbuster',
  'ffuf',
  'wfuzz',
  'acunetix',
  'nessus',
  'openvas',
  'wpscan',
  'nuclei',
  'havij',
  'arachni',
  'skipfish',
  'w3af',
  'hydra',
  'medusa',
  'whatweb',
  'netsparker',
  'appscan',
  'burpsuite',
  'jbrofuzz',
  'pangolin',
  'sqlninja',
  'commix',
  'xsstrike',
];

export const DEFAULT_PROBE_PATHS = [
  '/.env',
  '/.env.local',
  '/.env.production',
  '/.env.development',
  '/.env.backup',
  '/.git',
  '/.git/config',
  '/.git/head',
  '/.svn',
  '/.hg',
  '/.htaccess',
  '/.htpasswd',
  '/.ds_store',
  '/.aws/credentials',
  '/.ssh/id_rsa',
  '/.ssh/authorized_keys',
  '/wp-admin',
  '/wp-login.php',
  '/wp-config.php',
  '/wp-includes',
  '/xmlrpc.php',
  '/phpmyadmin',
  '/pma',
  '/myadmin',
  '/adminer',
  '/adminer.php',
  '/config.php',
  '/configuration.php',
  '/web.config',
  '/server-status',
  '/server-info',
  '/actuator/env',
  '/actuator/heapdump',
  '/actuator/mappings',
  '/debug/vars',
  '/debug/pprof',
  '/backup.sql',
  '/dump.sql',
  '/db.sql',
  '/database.sql',
  '/cgi-bin/',
  '/vendor/phpunit',
];

export const DEFAULT_HONEYPOT_PATHS = [
  '/__aegis_trap',
  '/wp-admin/install.php',
  '/admin-backup.zip',
  '/.env.secret',
  '/shell.php',
  '/eval-stdin.php',
];

export const DEFAULT_AUTH_PATH_PATTERNS = [
  '^/login(?:/|$)',
  '^/signin(?:/|$)',
  '^/auth(?:/|$)',
  '^/oauth/token(?:/|$)',
  '^/token(?:/|$)',
  '^/register(?:/|$)',
  '^/signup(?:/|$)',
  '^/password/reset(?:/|$)',
  '^/api/auth(?:/|$)',
  '^/api/login(?:/|$)',
  '^/api/signin(?:/|$)',
  '^/api/register(?:/|$)',
  '^/api/token(?:/|$)',
];

export const DEFAULT_STRIP_HEADERS = [
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-aspnetmvc-version',
  'x-generator',
  'x-runtime',
  'x-version',
  'x-turbo-charged-by',
];

export const DEFAULT_INSPECT_CONTENT_TYPES = [
  'application/json',
  'application/x-www-form-urlencoded',
  'text/',
  'application/xml',
  'application/javascript',
  'application/graphql',
  'application/csp-report',
];

export const aegisConfigSchema = z
  .object({
    server: z
      .object({
        host: z.string().min(1).default('0.0.0.0'),
        port: z.number().int().min(0).max(65535).default(8080),
        tls: z
          .object({
            enabled: z.boolean().default(false),
            keyFile: z.string().optional(),
            certFile: z.string().optional(),
          })
          .default({}),
        trustProxy: z.boolean().default(false),
        trustedProxies: cidrsSchema.default(['127.0.0.1/32', '::1/128']),
        requestTimeoutMs: z.number().int().positive().default(30000),
        headersTimeoutMs: z.number().int().positive().default(15000),
        keepAliveTimeoutMs: z.number().int().positive().default(65000),
        shutdownTimeoutMs: z.number().int().positive().default(15000),
        maxConnections: z.number().int().positive().default(10000),
        proxyName: z.string().default('Aegis'),
      })
      .default({}),
    upstreams: z
      .record(z.string().min(1), upstreamSchema)
      .refine((u) => Object.keys(u).length > 0, {
        message: 'At least one upstream must be configured',
      }),
    routes: z
      .array(routeSchema)
      .min(1, 'At least one route must be configured'),
    security: z
      .object({
        mode: z.enum(['enforce', 'monitor']).default('enforce'),
        ipFilter: z
          .object({
            allowlist: cidrsSchema.default([]),
            denylist: cidrsSchema.default([]),
            allowlistBypassesWaf: z.boolean().default(false),
          })
          .default({}),
        bans: z
          .object({
            enabled: z.boolean().default(true),
            violationThreshold: z.number().int().positive().default(5),
            violationWindowMs: z.number().int().positive().default(600000),
            durationsSec: z
              .array(z.number().int().positive())
              .min(1)
              .default([60, 300, 1800, 86400]),
            maxEntries: z.number().int().positive().default(50000),
            honeypotInstantBan: z.boolean().default(true),
            responseStatus: z.number().int().min(400).max(499).default(403),
          })
          .default({}),
        rateLimit: z
          .object({
            enabled: z.boolean().default(true),
            maxBuckets: z.number().int().positive().default(50000),
            tiers: z
              .object({
                default: tokenBucketSchema.default({ capacity: 60, refillPerSecond: 10 }),
                auth: tokenBucketSchema.default({ capacity: 10, refillPerSecond: 0.5 }),
                strict: tokenBucketSchema.default({ capacity: 15, refillPerSecond: 2 }),
                relaxed: tokenBucketSchema.default({ capacity: 200, refillPerSecond: 50 }),
              })
              .default({}),
            authPathPatterns: z.array(z.string().min(1)).default(DEFAULT_AUTH_PATH_PATTERNS),
          })
          .default({}),
        limits: z
          .object({
            maxUrlLength: z.number().int().positive().default(4096),
            maxHeaderCount: z.number().int().positive().default(100),
            maxHeaderSizeBytes: z.number().int().positive().default(8192),
            maxTotalHeadersBytes: z.number().int().positive().default(32768),
            maxQueryParams: z.number().int().positive().default(100),
            maxBodyBytes: z.number().int().positive().default(10 * 1024 * 1024),
            maxInspectBodyBytes: z.number().int().positive().default(64 * 1024),
            maxDecodeDepth: z.number().int().min(1).max(10).default(5),
            maxBase64DecodeBytes: z.number().int().positive().default(4096),
            maxBase64Params: z.number().int().positive().default(20),
            strictJsonBody: z.boolean().default(false),
          })
          .default({}),
        rules: z
          .object({
            sqli: z.boolean().default(true),
            xss: z.boolean().default(true),
            pathTraversal: z.boolean().default(true),
            commandInjection: z.boolean().default(true),
            ssrf: z.boolean().default(true),
            headerInjection: z.boolean().default(true),
            requestLimits: z.boolean().default(true),
            malformedEncoding: z.boolean().default(true),
            nullBytes: z.boolean().default(true),
            botScanner: z.boolean().default(true),
            honeypot: z.boolean().default(true),
          })
          .default({}),
        customRules: z.array(customRuleSchema).default([]),
        botScanner: z
          .object({
            scannerUserAgents: z.array(z.string().min(1)).default(DEFAULT_SCANNER_USER_AGENTS),
            blockEmptyUserAgent: z.boolean().default(false),
            probePaths: z.array(z.string().startsWith('/')).default(DEFAULT_PROBE_PATHS),
            honeypotPaths: z.array(z.string().startsWith('/')).default(DEFAULT_HONEYPOT_PATHS),
            honeypotStatus: z.number().int().min(400).max(499).default(403),
          })
          .default({}),
        ssrf: z
          .object({
            blockPrivateIps: z.boolean().default(true),
            blockMetadataEndpoints: z.boolean().default(true),
            blockDangerousSchemes: z.boolean().default(true),
            inspectHeaders: z
              .array(z.string().min(1))
              .default(['x-forwarded-host', 'x-original-url', 'x-rewrite-url', 'referer']),
            allowlistHosts: z.array(z.string().min(1)).default([]),
          })
          .default({}),
        headers: z
          .object({
            hsts: z
              .object({
                enabled: z.boolean().default(true),
                maxAgeSec: z.number().int().min(0).default(31536000),
                includeSubDomains: z.boolean().default(true),
                preload: z.boolean().default(false),
                includeOnHttp: z.boolean().default(true),
              })
              .default({}),
            contentSecurityPolicy: z
              .object({
                passthrough: z.boolean().default(true),
                defaultPolicy: z
                  .string()
                  .optional()
                  .default("default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'"),
              })
              .default({}),
            xContentTypeOptions: z.string().default('nosniff'),
            xFrameOptions: z.string().default('DENY'),
            referrerPolicy: z.string().default('strict-origin-when-cross-origin'),
            permissionsPolicy: z
              .string()
              .default('geolocation=(), microphone=(), camera=()'),
            crossOriginOpenerPolicy: z.string().default('same-origin'),
            crossOriginResourcePolicy: z.string().default('same-origin'),
            xXssProtection: z.string().default('0'),
            stripHeaders: z.array(z.string().min(1)).default(DEFAULT_STRIP_HEADERS),
            addHeaders: z.record(z.string(), z.string()).default({}),
          })
          .default({}),
        cors: corsSchema.default({}),
        inspect: z
          .object({
            decodeBase64QueryParams: z.boolean().default(true),
            decodeHtmlEntities: z.boolean().default(true),
            unicodeNormalize: z.boolean().default(true),
            maxExcerptLength: z.number().int().min(32).max(2048).default(256),
            inspectContentTypes: z.array(z.string().min(1)).default(DEFAULT_INSPECT_CONTENT_TYPES),
          })
          .default({}),
      })
      .default({}),
    admin: z
      .object({
        enabled: z.boolean().default(true),
        prefix: z
          .string()
          .startsWith('/')
          .refine((p) => p.length > 1 && !p.endsWith('/'), {
            message: 'admin.prefix must start with / and must not end with /',
          })
          .default('/_aegis'),
        auth: z
          .object({
            enabled: z.boolean().default(false),
            mode: z.enum(['any', 'apiKey', 'basic']).default('any'),
            apiKeys: z.array(z.string().min(1)).default([]),
            basicUsers: z
              .array(
                z.object({
                  username: z.string().min(1),
                  password: z.string().min(1),
                }),
              )
              .default([]),
            exemptHealth: z.boolean().default(true),
            exemptReady: z.boolean().default(true),
            realm: z.string().default('Aegis Admin'),
          })
          .default({}),
        dashboard: z
          .object({
            enabled: z.boolean().default(true),
            refreshIntervalMs: z.number().int().min(500).max(60000).default(2000),
          })
          .default({}),
        metrics: z
          .object({
            enabled: z.boolean().default(true),
            maxRecentEvents: z.number().int().min(10).max(10000).default(500),
            maxRecentTraffic: z.number().int().min(10).max(10000).default(500),
            topOffendersLimit: z.number().int().min(1).max(200).default(20),
            latencyBucketsMs: z
              .array(z.number().positive())
              .min(1)
              .default([1, 2, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000]),
          })
          .default({}),
      })
      .default({}),
    logging: z
      .object({
        accessLog: z
          .object({
            enabled: z.boolean().default(true),
            stdout: z.boolean().default(true),
            file: z.string().nullable().default(null),
          })
          .default({}),
        securityLog: z
          .object({
            enabled: z.boolean().default(true),
            stdout: z.boolean().default(false),
            file: z.string().nullable().default(null),
          })
          .default({}),
        level: z.enum(['debug', 'info', 'warn', 'error']).default('info'),
        redactHeaders: z
          .array(z.string().min(1))
          .default(['authorization', 'cookie', 'set-cookie', 'x-api-key', 'proxy-authorization']),
      })
      .default({}),
    hotReload: z
      .object({
        enabled: z.boolean().default(true),
        debounceMs: z.number().int().min(50).max(10000).default(300),
        watchSignals: z.boolean().default(true),
      })
      .default({}),
  })
  .superRefine((cfg, ctx) => {
    for (let i = 0; i < cfg.routes.length; i++) {
      const route = cfg.routes[i]!;
      if (!(route.upstream in cfg.upstreams)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['routes', i, 'upstream'],
          message: `Route "${route.name}" references unknown upstream "${route.upstream}"`,
        });
      }
    }

    if (cfg.server.tls.enabled) {
      if (!cfg.server.tls.keyFile || !cfg.server.tls.certFile) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['server', 'tls'],
          message: 'server.tls.keyFile and server.tls.certFile are required when TLS is enabled',
        });
      }
    }

    for (let i = 0; i < cfg.security.rateLimit.authPathPatterns.length; i++) {
      const pattern = cfg.security.rateLimit.authPathPatterns[i]!;
      try {
        new RegExp(pattern, 'i');
      } catch {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['security', 'rateLimit', 'authPathPatterns', i],
          message: `Invalid regex pattern: ${pattern}`,
        });
      }
    }

    if (cfg.admin.auth.enabled) {
      const hasApiKey = cfg.admin.auth.apiKeys.length > 0;
      const hasBasic = cfg.admin.auth.basicUsers.length > 0;
      if (cfg.admin.auth.mode === 'apiKey' && !hasApiKey) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admin', 'auth', 'apiKeys'],
          message: 'At least one API key is required when admin auth mode is "apiKey"',
        });
      } else if (cfg.admin.auth.mode === 'basic' && !hasBasic) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admin', 'auth', 'basicUsers'],
          message: 'At least one basic auth user is required when admin auth mode is "basic"',
        });
      } else if (cfg.admin.auth.mode === 'any' && !hasApiKey && !hasBasic) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['admin', 'auth'],
          message: 'At least one API key or basic auth user is required when admin auth is enabled',
        });
      }
    }
  });

export type AegisConfig = z.infer<typeof aegisConfigSchema>;
export type AegisConfigInput = z.input<typeof aegisConfigSchema>;
export type RouteConfig = z.infer<typeof routeSchema>;
export type UpstreamConfig = z.infer<typeof upstreamSchema>;
export type CorsConfig = z.infer<typeof corsSchema>;
export type CustomRuleConfig = z.infer<typeof customRuleSchema>;
export type TokenBucketConfig = z.infer<typeof tokenBucketSchema>;
export type RateLimitTierName = 'default' | 'auth' | 'strict' | 'relaxed' | 'none';
