import fs from 'node:fs';
import path from 'node:path';
import { parse as parseYaml } from 'yaml';
import { aegisConfigSchema, type AegisConfig } from './schema.js';

export class ConfigError extends Error {
  public readonly issues: string[];

  constructor(message: string, issues: string[] = []) {
    super(issues.length > 0 ? `${message}:\n${issues.map((i) => `  - ${i}`).join('\n')}` : message);
    this.name = 'ConfigError';
    this.issues = issues;
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function ensureSection(root: Record<string, unknown>, key: string): Record<string, unknown> {
  const existing = root[key];
  if (isPlainObject(existing)) {
    return existing;
  }
  const created: Record<string, unknown> = {};
  root[key] = created;
  return created;
}

function parseBooleanEnv(name: string, value: string): boolean {
  const normalized = value.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') return true;
  if (normalized === 'false' || normalized === '0' || normalized === 'no') return false;
  throw new ConfigError(`Invalid boolean value for ${name}: "${value}"`);
}

function parseIntEnv(name: string, value: string): number {
  if (!/^\d+$/.test(value.trim())) {
    throw new ConfigError(`Invalid integer value for ${name}: "${value}"`);
  }
  return Number.parseInt(value.trim(), 10);
}

function splitCsv(value: string): string[] {
  return value
    .split(',')
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function applyEnvOverrides(
  raw: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
): Record<string, unknown> {
  const clone: Record<string, unknown> = structuredClone(raw);

  if (env.AEGIS_HOST !== undefined) {
    ensureSection(clone, 'server').host = env.AEGIS_HOST;
  }
  if (env.AEGIS_PORT !== undefined) {
    ensureSection(clone, 'server').port = parseIntEnv('AEGIS_PORT', env.AEGIS_PORT);
  }
  if (env.AEGIS_TRUST_PROXY !== undefined) {
    ensureSection(clone, 'server').trustProxy = parseBooleanEnv(
      'AEGIS_TRUST_PROXY',
      env.AEGIS_TRUST_PROXY,
    );
  }
  if (env.AEGIS_TRUSTED_PROXIES !== undefined) {
    ensureSection(clone, 'server').trustedProxies = splitCsv(env.AEGIS_TRUSTED_PROXIES);
  }
  if (env.AEGIS_TLS_ENABLED !== undefined || env.AEGIS_TLS_KEY_FILE !== undefined || env.AEGIS_TLS_CERT_FILE !== undefined) {
    const tls = ensureSection(ensureSection(clone, 'server'), 'tls');
    if (env.AEGIS_TLS_ENABLED !== undefined) {
      tls.enabled = parseBooleanEnv('AEGIS_TLS_ENABLED', env.AEGIS_TLS_ENABLED);
    }
    if (env.AEGIS_TLS_KEY_FILE !== undefined) {
      tls.keyFile = env.AEGIS_TLS_KEY_FILE;
    }
    if (env.AEGIS_TLS_CERT_FILE !== undefined) {
      tls.certFile = env.AEGIS_TLS_CERT_FILE;
    }
  }

  if (env.AEGIS_UPSTREAM_URL !== undefined) {
    const upstreams = ensureSection(clone, 'upstreams');
    if (isPlainObject(upstreams.default)) {
      upstreams.default.url = env.AEGIS_UPSTREAM_URL;
    } else if (Object.keys(upstreams).length === 0) {
      upstreams.default = { url: env.AEGIS_UPSTREAM_URL };
      if (!Array.isArray(clone.routes)) {
        clone.routes = [{ name: 'default', pathPrefix: '/', upstream: 'default' }];
      }
    } else {
      const firstKey = Object.keys(upstreams)[0]!;
      const first = ensureSection(upstreams, firstKey);
      first.url = env.AEGIS_UPSTREAM_URL;
    }
  }

  if (env.AEGIS_MODE !== undefined) {
    ensureSection(clone, 'security').mode = env.AEGIS_MODE;
  }
  if (env.AEGIS_IP_ALLOWLIST !== undefined) {
    ensureSection(ensureSection(clone, 'security'), 'ipFilter').allowlist = splitCsv(
      env.AEGIS_IP_ALLOWLIST,
    );
  }
  if (env.AEGIS_IP_DENYLIST !== undefined) {
    ensureSection(ensureSection(clone, 'security'), 'ipFilter').denylist = splitCsv(
      env.AEGIS_IP_DENYLIST,
    );
  }
  if (env.AEGIS_RATE_LIMIT_ENABLED !== undefined) {
    ensureSection(ensureSection(clone, 'security'), 'rateLimit').enabled = parseBooleanEnv(
      'AEGIS_RATE_LIMIT_ENABLED',
      env.AEGIS_RATE_LIMIT_ENABLED,
    );
  }

  if (env.AEGIS_ADMIN_ENABLED !== undefined) {
    ensureSection(clone, 'admin').enabled = parseBooleanEnv(
      'AEGIS_ADMIN_ENABLED',
      env.AEGIS_ADMIN_ENABLED,
    );
  }
  if (env.AEGIS_ADMIN_PREFIX !== undefined) {
    ensureSection(clone, 'admin').prefix = env.AEGIS_ADMIN_PREFIX;
  }
  if (
    env.AEGIS_ADMIN_AUTH_ENABLED !== undefined ||
    env.AEGIS_ADMIN_API_KEY !== undefined ||
    env.AEGIS_ADMIN_API_KEYS !== undefined ||
    env.AEGIS_ADMIN_BASIC_USER !== undefined ||
    env.AEGIS_ADMIN_BASIC_PASS !== undefined ||
    env.AEGIS_ADMIN_AUTH_MODE !== undefined
  ) {
    const auth = ensureSection(ensureSection(clone, 'admin'), 'auth');
    if (env.AEGIS_ADMIN_AUTH_ENABLED !== undefined) {
      auth.enabled = parseBooleanEnv('AEGIS_ADMIN_AUTH_ENABLED', env.AEGIS_ADMIN_AUTH_ENABLED);
    }
    if (env.AEGIS_ADMIN_AUTH_MODE !== undefined) {
      auth.mode = env.AEGIS_ADMIN_AUTH_MODE;
    }
    if (env.AEGIS_ADMIN_API_KEYS !== undefined) {
      auth.apiKeys = splitCsv(env.AEGIS_ADMIN_API_KEYS);
    } else if (env.AEGIS_ADMIN_API_KEY !== undefined && env.AEGIS_ADMIN_API_KEY.length > 0) {
      auth.apiKeys = [env.AEGIS_ADMIN_API_KEY];
      if (env.AEGIS_ADMIN_AUTH_ENABLED === undefined) {
        auth.enabled = true;
      }
    }
    if (env.AEGIS_ADMIN_BASIC_USER !== undefined && env.AEGIS_ADMIN_BASIC_PASS !== undefined) {
      auth.basicUsers = [
        { username: env.AEGIS_ADMIN_BASIC_USER, password: env.AEGIS_ADMIN_BASIC_PASS },
      ];
      if (env.AEGIS_ADMIN_AUTH_ENABLED === undefined) {
        auth.enabled = true;
      }
    }
  }

  if (env.AEGIS_ACCESS_LOG_FILE !== undefined) {
    ensureSection(ensureSection(clone, 'logging'), 'accessLog').file =
      env.AEGIS_ACCESS_LOG_FILE === '' ? null : env.AEGIS_ACCESS_LOG_FILE;
  }
  if (env.AEGIS_ACCESS_LOG_STDOUT !== undefined) {
    ensureSection(ensureSection(clone, 'logging'), 'accessLog').stdout = parseBooleanEnv(
      'AEGIS_ACCESS_LOG_STDOUT',
      env.AEGIS_ACCESS_LOG_STDOUT,
    );
  }
  if (env.AEGIS_SECURITY_LOG_FILE !== undefined) {
    ensureSection(ensureSection(clone, 'logging'), 'securityLog').file =
      env.AEGIS_SECURITY_LOG_FILE === '' ? null : env.AEGIS_SECURITY_LOG_FILE;
  }
  if (env.AEGIS_SECURITY_LOG_STDOUT !== undefined) {
    ensureSection(ensureSection(clone, 'logging'), 'securityLog').stdout = parseBooleanEnv(
      'AEGIS_SECURITY_LOG_STDOUT',
      env.AEGIS_SECURITY_LOG_STDOUT,
    );
  }
  if (env.AEGIS_LOG_LEVEL !== undefined) {
    ensureSection(clone, 'logging').level = env.AEGIS_LOG_LEVEL;
  }
  if (env.AEGIS_HOT_RELOAD !== undefined) {
    ensureSection(clone, 'hotReload').enabled = parseBooleanEnv(
      'AEGIS_HOT_RELOAD',
      env.AEGIS_HOT_RELOAD,
    );
  }

  return clone;
}

export function parseConfigContent(content: string, filePath: string): Record<string, unknown> {
  const ext = path.extname(filePath).toLowerCase();
  let parsed: unknown;

  try {
    if (ext === '.json') {
      parsed = JSON.parse(content);
    } else if (ext === '.yaml' || ext === '.yml') {
      parsed = parseYaml(content);
    } else {
      throw new ConfigError(
        `Unsupported config file extension "${ext}". Use .json, .yaml, or .yml`,
      );
    }
  } catch (err) {
    if (err instanceof ConfigError) throw err;
    throw new ConfigError(
      `Failed to parse config file "${filePath}": ${(err as Error).message}`,
    );
  }

  if (!isPlainObject(parsed)) {
    throw new ConfigError(`Config file "${filePath}" must contain a top-level object`);
  }
  return parsed;
}

export function validateConfig(raw: unknown): AegisConfig {
  const result = aegisConfigSchema.safeParse(raw);
  if (!result.success) {
    const issues = result.error.issues.map(
      (issue) => `${issue.path.join('.') || '<root>'}: ${issue.message}`,
    );
    throw new ConfigError('Invalid Aegis configuration', issues);
  }
  return result.data;
}

export function loadConfigFromFile(
  filePath: string,
  env: NodeJS.ProcessEnv = process.env,
): AegisConfig {
  const resolved = path.resolve(filePath);
  if (!fs.existsSync(resolved)) {
    throw new ConfigError(`Config file not found: ${resolved}`);
  }
  const content = fs.readFileSync(resolved, 'utf8');
  const parsed = parseConfigContent(content, resolved);
  const withEnv = applyEnvOverrides(parsed, env);
  return validateConfig(withEnv);
}

export function loadConfigFromObject(
  raw: Record<string, unknown>,
  env: NodeJS.ProcessEnv = process.env,
): AegisConfig {
  return validateConfig(applyEnvOverrides(raw, env));
}
