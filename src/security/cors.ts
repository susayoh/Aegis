import type http from 'node:http';
import type { CorsConfig } from '../config/schema.js';

export interface CorsEvaluation {
  isPreflight: boolean;
  allowed: boolean;
  headers: Record<string, string>;
}

export function mergeCorsConfig(base: CorsConfig, override?: Partial<CorsConfig>): CorsConfig {
  if (!override) return base;
  return {
    enabled: override.enabled ?? base.enabled,
    allowedOrigins: override.allowedOrigins ?? base.allowedOrigins,
    allowedMethods: override.allowedMethods ?? base.allowedMethods,
    allowedHeaders: override.allowedHeaders ?? base.allowedHeaders,
    exposedHeaders: override.exposedHeaders ?? base.exposedHeaders,
    allowCredentials: override.allowCredentials ?? base.allowCredentials,
    maxAgeSec: override.maxAgeSec ?? base.maxAgeSec,
    handlePreflight: override.handlePreflight ?? base.handlePreflight,
  };
}

function isOriginAllowed(origin: string, allowedOrigins: string[]): boolean {
  for (const pattern of allowedOrigins) {
    if (pattern === '*') return true;
    if (pattern.toLowerCase() === origin.toLowerCase()) return true;
    if (pattern.startsWith('*.')) {
      const suffix = pattern.slice(1).toLowerCase(); // ".example.com"
      try {
        const parsed = new URL(origin);
        if (parsed.hostname.toLowerCase().endsWith(suffix) && parsed.hostname.length > suffix.length) {
          return true;
        }
      } catch {
        // Invalid Origin URL never matches wildcard domain patterns.
      }
    }
  }
  return false;
}

export function evaluateCors(
  method: string,
  reqHeaders: http.IncomingHttpHeaders,
  config: CorsConfig,
): CorsEvaluation {
  const headers: Record<string, string> = {};
  if (!config.enabled || config.allowedOrigins.length === 0) {
    return { isPreflight: false, allowed: false, headers };
  }

  const originHeader = reqHeaders.origin;
  const origin = Array.isArray(originHeader) ? originHeader[0] : originHeader;
  const requestMethod = reqHeaders['access-control-request-method'];
  const isPreflight = method.toUpperCase() === 'OPTIONS' && Boolean(origin) && Boolean(requestMethod);

  if (!origin) {
    return { isPreflight: false, allowed: false, headers };
  }

  const originAllowed = isOriginAllowed(origin, config.allowedOrigins);
  if (!originAllowed) {
    return { isPreflight, allowed: false, headers };
  }

  // Never send wildcard Access-Control-Allow-Origin with credentials enabled.
  const hasWildcard = config.allowedOrigins.includes('*');
  if (hasWildcard && !config.allowCredentials) {
    headers['Access-Control-Allow-Origin'] = '*';
  } else {
    headers['Access-Control-Allow-Origin'] = origin;
    headers['Vary'] = 'Origin';
  }

  if (config.allowCredentials) {
    headers['Access-Control-Allow-Credentials'] = 'true';
  }

  if (config.exposedHeaders.length > 0) {
    headers['Access-Control-Expose-Headers'] = config.exposedHeaders.join(', ');
  }

  if (isPreflight) {
    headers['Access-Control-Allow-Methods'] = config.allowedMethods.join(', ');
    headers['Access-Control-Allow-Headers'] = config.allowedHeaders.join(', ');
    headers['Access-Control-Max-Age'] = String(config.maxAgeSec);
    headers['Vary'] = headers['Vary']
      ? `${headers['Vary']}, Access-Control-Request-Method, Access-Control-Request-Headers`
      : 'Access-Control-Request-Method, Access-Control-Request-Headers';
  }

  return { isPreflight, allowed: true, headers };
}

export function applyCorsHeaders(
  target: http.OutgoingHttpHeaders,
  corsHeaders: Record<string, string>,
): void {
  for (const [key, value] of Object.entries(corsHeaders)) {
    const lower = key.toLowerCase();
    if (lower === 'vary') {
      const existing = target['vary'];
      if (existing) {
        const merged = new Set(
          `${Array.isArray(existing) ? existing.join(',') : existing},${value}`
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        );
        target['vary'] = [...merged].join(', ');
        continue;
      }
    }
    target[lower] = value;
  }
}
