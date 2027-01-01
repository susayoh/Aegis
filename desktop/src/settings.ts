import fs from 'node:fs';
import path from 'node:path';

export type DesktopConfigMode = 'demo' | 'quick' | 'file';

export interface DesktopSettings {
  configMode: DesktopConfigMode;
  configPath: string;
  upstreamUrl: string;
  listenPort: number;
  demoWebPort: number;
  demoApiPort: number;
  securityMode: 'enforce' | 'monitor';
  adminPrefix: string;
  adminApiKey: string;
  autoStart: boolean;
  minimizeToTray: boolean;
}

export const DEFAULT_SETTINGS: DesktopSettings = {
  configMode: 'demo',
  configPath: '',
  upstreamUrl: 'http://127.0.0.1:3000',
  listenPort: 8080,
  demoWebPort: 13000,
  demoApiPort: 13001,
  securityMode: 'enforce',
  adminPrefix: '/_aegis',
  adminApiKey: '',
  autoStart: false,
  minimizeToTray: true,
};

function sanitizePort(value: unknown, fallback: number): number {
  const n = typeof value === 'number' ? value : Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) return fallback;
  return n;
}

export function normalizeSettings(raw: Partial<DesktopSettings>): DesktopSettings {
  const mode: DesktopConfigMode =
    raw.configMode === 'file' || raw.configMode === 'quick' || raw.configMode === 'demo'
      ? raw.configMode
      : DEFAULT_SETTINGS.configMode;
  const secMode: 'enforce' | 'monitor' =
    raw.securityMode === 'monitor' ? 'monitor' : 'enforce';
  let adminPrefix = typeof raw.adminPrefix === 'string' ? raw.adminPrefix.trim() : DEFAULT_SETTINGS.adminPrefix;
  if (!adminPrefix.startsWith('/') || adminPrefix.length < 2) {
    adminPrefix = DEFAULT_SETTINGS.adminPrefix;
  }
  adminPrefix = adminPrefix.replace(/\/+$/, '');

  return {
    configMode: mode,
    configPath: typeof raw.configPath === 'string' ? raw.configPath.trim() : '',
    upstreamUrl:
      typeof raw.upstreamUrl === 'string' && raw.upstreamUrl.trim().length > 0
        ? raw.upstreamUrl.trim()
        : DEFAULT_SETTINGS.upstreamUrl,
    listenPort: sanitizePort(raw.listenPort, DEFAULT_SETTINGS.listenPort),
    demoWebPort: sanitizePort(raw.demoWebPort, DEFAULT_SETTINGS.demoWebPort),
    demoApiPort: sanitizePort(raw.demoApiPort, DEFAULT_SETTINGS.demoApiPort),
    securityMode: secMode,
    adminPrefix,
    adminApiKey: typeof raw.adminApiKey === 'string' ? raw.adminApiKey.trim() : '',
    autoStart: Boolean(raw.autoStart),
    minimizeToTray: raw.minimizeToTray !== false,
  };
}

export function loadSettings(filePath: string): DesktopSettings {
  try {
    if (!fs.existsSync(filePath)) return { ...DEFAULT_SETTINGS };
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<DesktopSettings>;
    return normalizeSettings(raw);
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(filePath: string, settings: DesktopSettings): DesktopSettings {
  const normalized = normalizeSettings(settings);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(normalized, null, 2), 'utf8');
  return normalized;
}

export function writeManagedConfig(
  dataDir: string,
  settings: DesktopSettings,
): { configPath: string; logsDir: string } {
  const logsDir = path.join(dataDir, 'logs');
  fs.mkdirSync(logsDir, { recursive: true });

  const accessLogFile = path.join(logsDir, 'access.jsonl');
  const securityLogFile = path.join(logsDir, 'security.jsonl');
  const configPath = path.join(dataDir, 'aegis.managed.json');

  const isDemo = settings.configMode === 'demo';
  const upstreams = isDemo
    ? {
        web: {
          url: `http://127.0.0.1:${settings.demoWebPort}`,
          healthPath: '/health',
          keepAlive: true,
        },
        api: {
          url: `http://127.0.0.1:${settings.demoApiPort}`,
          healthPath: '/health',
          keepAlive: true,
        },
      }
    : {
        app: {
          url: settings.upstreamUrl,
          keepAlive: true,
        },
      };

  const routes = isDemo
    ? [
        {
          name: 'auth-api',
          pathPrefix: '/api/auth',
          upstream: 'api',
          isAuthRoute: true,
          rateLimitTier: 'auth',
          websocket: false,
        },
        {
          name: 'api',
          pathPrefix: '/api',
          upstream: 'api',
          rateLimitTier: 'default',
          websocket: true,
        },
        {
          name: 'web',
          pathPrefix: '/',
          upstream: 'web',
          rateLimitTier: 'default',
          websocket: true,
        },
      ]
    : [
        {
          name: 'auth-api',
          pathPrefix: '/api/auth',
          upstream: 'app',
          isAuthRoute: true,
          rateLimitTier: 'auth',
          websocket: false,
        },
        {
          name: 'app',
          pathPrefix: '/',
          upstream: 'app',
          rateLimitTier: 'default',
          websocket: true,
        },
      ];

  const cfg = {
    server: {
      host: '127.0.0.1',
      port: settings.listenPort,
      trustProxy: isDemo,
      trustedProxies: ['127.0.0.1/32', '::1/128'],
      proxyName: 'Aegis',
    },
    upstreams,
    routes,
    security: {
      mode: settings.securityMode,
      bans: {
        enabled: true,
        violationThreshold: 5,
        violationWindowMs: 600000,
        durationsSec: [60, 300, 1800, 86400],
        honeypotInstantBan: true,
      },
      rateLimit: {
        enabled: true,
        tiers: {
          default: { capacity: 120, refillPerSecond: 30 },
          auth: { capacity: 10, refillPerSecond: 0.5 },
        },
      },
    },
    admin: {
      enabled: true,
      prefix: settings.adminPrefix,
      auth: {
        enabled: settings.adminApiKey.length > 0,
        mode: 'apiKey',
        apiKeys: settings.adminApiKey.length > 0 ? [settings.adminApiKey] : [],
        exemptHealth: true,
        exemptReady: true,
      },
      dashboard: {
        enabled: true,
        refreshIntervalMs: 2000,
      },
    },
    logging: {
      accessLog: { enabled: true, stdout: true, file: accessLogFile },
      securityLog: { enabled: true, stdout: false, file: securityLogFile },
      level: 'info',
    },
    hotReload: {
      enabled: true,
      debounceMs: 250,
      watchSignals: false,
    },
  };

  fs.writeFileSync(configPath, JSON.stringify(cfg, null, 2), 'utf8');
  return { configPath, logsDir };
}
