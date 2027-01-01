import type http from 'node:http';
import type { AegisConfig } from '../config/schema.js';

export type SecurityHeadersConfig = AegisConfig['security']['headers'];

export function buildHstsValue(hsts: SecurityHeadersConfig['hsts']): string | null {
  if (!hsts.enabled) return null;
  const parts = [`max-age=${hsts.maxAgeSec}`];
  if (hsts.includeSubDomains) parts.push('includeSubDomains');
  if (hsts.preload) parts.push('preload');
  return parts.join('; ');
}

export function applySecurityResponseHeaders(
  headers: http.OutgoingHttpHeaders,
  config: SecurityHeadersConfig,
  options: { isHttps?: boolean; skipCspDefault?: boolean } = {},
): http.OutgoingHttpHeaders {
  const result: http.OutgoingHttpHeaders = {};
  const stripSet = new Set(config.stripHeaders.map((h) => h.toLowerCase()));

  let hasUpstreamCsp = false;
  for (const [key, value] of Object.entries(headers)) {
    const lower = key.toLowerCase();
    if (stripSet.has(lower)) {
      continue;
    }
    if (lower === 'content-security-policy' && value !== undefined) {
      hasUpstreamCsp = true;
      if (!config.contentSecurityPolicy.passthrough) {
        continue;
      }
    }
    result[key] = value;
  }

  const hstsValue = buildHstsValue(config.hsts);
  if (hstsValue && (options.isHttps ?? true)) {
    result['strict-transport-security'] = hstsValue;
  }

  if (
    !hasUpstreamCsp &&
    !options.skipCspDefault &&
    config.contentSecurityPolicy.defaultPolicy
  ) {
    result['content-security-policy'] = config.contentSecurityPolicy.defaultPolicy;
  }

  if (config.xContentTypeOptions) {
    result['x-content-type-options'] = config.xContentTypeOptions;
  }
  if (config.xFrameOptions) {
    result['x-frame-options'] = config.xFrameOptions;
  }
  if (config.referrerPolicy) {
    result['referrer-policy'] = config.referrerPolicy;
  }
  if (config.permissionsPolicy) {
    result['permissions-policy'] = config.permissionsPolicy;
  }
  if (config.crossOriginOpenerPolicy) {
    result['cross-origin-opener-policy'] = config.crossOriginOpenerPolicy;
  }
  if (config.crossOriginResourcePolicy) {
    result['cross-origin-resource-policy'] = config.crossOriginResourcePolicy;
  }
  if (config.xXssProtection) {
    result['x-xss-protection'] = config.xXssProtection;
  }

  for (const [key, value] of Object.entries(config.addHeaders)) {
    result[key.toLowerCase()] = value;
  }

  return result;
}

export function setSecurityHeadersOnResponse(
  res: http.ServerResponse,
  config: SecurityHeadersConfig,
  options: { isHttps?: boolean; skipCspDefault?: boolean } = {},
): void {
  for (const headerName of config.stripHeaders) {
    res.removeHeader(headerName);
  }

  const hstsValue = buildHstsValue(config.hsts);
  if (hstsValue && (options.isHttps ?? true)) {
    res.setHeader('Strict-Transport-Security', hstsValue);
  }

  const existingCsp = res.getHeader('content-security-policy');
  if (!existingCsp && !options.skipCspDefault && config.contentSecurityPolicy.defaultPolicy) {
    res.setHeader('Content-Security-Policy', config.contentSecurityPolicy.defaultPolicy);
  }

  if (config.xContentTypeOptions) {
    res.setHeader('X-Content-Type-Options', config.xContentTypeOptions);
  }
  if (config.xFrameOptions) {
    res.setHeader('X-Frame-Options', config.xFrameOptions);
  }
  if (config.referrerPolicy) {
    res.setHeader('Referrer-Policy', config.referrerPolicy);
  }
  if (config.permissionsPolicy) {
    res.setHeader('Permissions-Policy', config.permissionsPolicy);
  }
  if (config.crossOriginOpenerPolicy) {
    res.setHeader('Cross-Origin-Opener-Policy', config.crossOriginOpenerPolicy);
  }
  if (config.crossOriginResourcePolicy) {
    res.setHeader('Cross-Origin-Resource-Policy', config.crossOriginResourcePolicy);
  }
  if (config.xXssProtection) {
    res.setHeader('X-XSS-Protection', config.xXssProtection);
  }

  for (const [key, value] of Object.entries(config.addHeaders)) {
    res.setHeader(key, value);
  }
}
