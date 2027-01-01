import net from 'node:net';
import {
  isMetadataIp,
  isPrivateOrReservedIp,
  normalizeIp,
  parseObfuscatedIpv4,
} from '../ip.js';
import { extractExcerpt, type InspectionCandidate, type RuleMatch, type WafRule } from './types.js';

const DANGEROUS_SCHEME_RE =
  /(?:^|[\s"'=,(])(?:file|gopher|dict|ldap|ldaps|tftp|netdoc|jar|php|expect|zlib):\/\/|file:\/\/\//i;

const URL_EXTRACT_RE = /https?:\/\/([^\s"'<>\\/?#]+)/gi;

const METADATA_HOSTNAMES = new Set([
  'metadata.google.internal',
  'metadata.goog',
  'metadata.azure.internal',
  'metadata.aws.internal',
  'instance-data',
]);

function extractHostWithoutAuthOrPort(authority: string): string {
  // Strip userinfo (attacker.com@169.254.169.254 bypass!).
  const atIdx = authority.lastIndexOf('@');
  const hostPort = atIdx === -1 ? authority : authority.slice(atIdx + 1);

  if (hostPort.startsWith('[')) {
    const closeIdx = hostPort.indexOf(']');
    if (closeIdx !== -1) {
      return hostPort.slice(1, closeIdx);
    }
  }
  const colonIdx = hostPort.indexOf(':');
  return colonIdx === -1 ? hostPort : hostPort.slice(0, colonIdx);
}

function isHostAllowlisted(host: string, allowlist: string[]): boolean {
  const lower = host.toLowerCase();
  return allowlist.some((allowed) => allowed.toLowerCase() === lower);
}

function getRequestHostname(hostHeader: string): string {
  return extractHostWithoutAuthOrPort(hostHeader).toLowerCase();
}

function checkHostForSsrf(
  rawHost: string,
  sourceText: string,
  matchIndex: number,
  matchLen: number,
  target: string,
  ssrfConfig: {
    blockPrivateIps: boolean;
    blockMetadataEndpoints: boolean;
    allowlistHosts: string[];
  },
  maxExcerptLen: number,
): RuleMatch | null {
  const cleaned = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  if (!cleaned || isHostAllowlisted(cleaned, ssrfConfig.allowlistHosts)) {
    return null;
  }

  if (ssrfConfig.blockMetadataEndpoints && METADATA_HOSTNAMES.has(cleaned)) {
    return {
      ruleId: 'ssrf.metadata',
      category: 'ssrf',
      severity: 'critical',
      action: 'block',
      target,
      excerpt: extractExcerpt(sourceText, matchIndex, matchLen, maxExcerptLen),
      message: `SSRF attempt targeting cloud metadata hostname "${cleaned}"`,
      statusCode: 403,
    };
  }

  // Check literal IPv4, IPv6, IPv4-mapped IPv6, and obfuscated decimal/hex/octal IPv4.
  const normalized = normalizeIp(cleaned);
  let resolvedIp: string | null = null;
  if (net.isIP(normalized) !== 0) {
    resolvedIp = normalized;
  } else {
    resolvedIp = parseObfuscatedIpv4(cleaned);
  }

  if (resolvedIp !== null) {
    if (ssrfConfig.blockMetadataEndpoints && isMetadataIp(resolvedIp)) {
      return {
        ruleId: 'ssrf.metadata',
        category: 'ssrf',
        severity: 'critical',
        action: 'block',
        target,
        excerpt: extractExcerpt(sourceText, matchIndex, matchLen, maxExcerptLen),
        message: `SSRF attempt targeting cloud metadata IP ${resolvedIp}`,
        statusCode: 403,
      };
    }
    if (ssrfConfig.blockPrivateIps && isPrivateOrReservedIp(resolvedIp)) {
      return {
        ruleId: 'ssrf.private_ip',
        category: 'ssrf',
        severity: 'high',
        action: 'block',
        target,
        excerpt: extractExcerpt(sourceText, matchIndex, matchLen, maxExcerptLen),
        message: `SSRF attempt targeting private/loopback IP ${resolvedIp}`,
        statusCode: 403,
      };
    }
  }

  if (
    ssrfConfig.blockPrivateIps &&
    (cleaned === 'localhost' ||
      cleaned.endsWith('.localhost') ||
      cleaned.endsWith('.local') ||
      cleaned.endsWith('.internal'))
  ) {
    return {
      ruleId: 'ssrf.internal_host',
      category: 'ssrf',
      severity: 'high',
      action: 'block',
      target,
      excerpt: extractExcerpt(sourceText, matchIndex, matchLen, maxExcerptLen),
      message: `SSRF attempt targeting internal hostname "${cleaned}"`,
      statusCode: 403,
    };
  }

  return null;
}

export const ssrfRule: WafRule = {
  id: 'ssrf',
  name: 'Server-Side Request Forgery (SSRF)',
  category: 'ssrf',
  flag: 'ssrf',
  check(ctx, config) {
    const ssrfConfig = config.ssrf;
    const maxLen = config.inspect.maxExcerptLength;
    const requestHostname = getRequestHostname(ctx.hostHeader);
    const inspectedHeaderNames = new Set(ssrfConfig.inspectHeaders.map((h) => h.toLowerCase()));

    const candidates: InspectionCandidate[] = [];
    for (const v of ctx.queryDecoded.variants) {
      if (v) candidates.push({ target: 'query', value: v });
    }
    for (const b64 of ctx.base64QueryParams) {
      for (const v of b64.variants) {
        candidates.push({ target: `query.base64:${b64.name}`, value: v });
      }
    }
    if (ctx.bodyDecoded) {
      for (const v of ctx.bodyDecoded.variants) {
        if (v) candidates.push({ target: 'body', value: v });
      }
    }
    for (const h of ctx.headersDecoded) {
      if (!inspectedHeaderNames.has(h.name)) continue;
      for (const v of h.decoded.variants) {
        // Ignore same-origin Referer so local/dev apps running on localhost are never falsely flagged.
        if (h.name === 'referer' && v.startsWith('http')) {
          try {
            const refHost = new URL(v).hostname.toLowerCase();
            if (refHost === requestHostname) continue;
          } catch {
            // Fall through to inspect malformed referer.
          }
        }
        candidates.push({ target: `header:${h.name}`, value: v });
      }
    }

    // 1. Dangerous non-HTTP schemes (file://, gopher://, dict://, ldap://, etc.)
    if (ssrfConfig.blockDangerousSchemes) {
      for (const c of candidates) {
        const m = DANGEROUS_SCHEME_RE.exec(c.value);
        if (m) {
          return {
            ruleId: 'ssrf.dangerous_scheme',
            category: 'ssrf',
            severity: 'critical',
            action: 'block',
            target: c.target,
            excerpt: extractExcerpt(c.value, m.index, m[0].length, maxLen),
            message: 'SSRF dangerous URI scheme detected',
            statusCode: 403,
          };
        }
      }
    }

    // 2. Inspect URL authorities embedded in query/body/configured headers.
    for (const c of candidates) {
      URL_EXTRACT_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = URL_EXTRACT_RE.exec(c.value)) !== null) {
        const authority = match[1]!;
        const host = extractHostWithoutAuthOrPort(authority);
        const hit = checkHostForSsrf(
          host,
          c.value,
          match.index,
          match[0].length,
          c.target,
          ssrfConfig,
          maxLen,
        );
        if (hit) return hit;
      }

      // 3. Direct host headers like X-Forwarded-Host: 169.254.169.254 or localhost:8080
      if (c.target.startsWith('header:')) {
        const headerName = c.target.slice(7);
        if (headerName === 'x-forwarded-host') {
          const host = extractHostWithoutAuthOrPort(c.value.split(',')[0] ?? '');
          const hit = checkHostForSsrf(
            host,
            c.value,
            0,
            c.value.length,
            c.target,
            ssrfConfig,
            maxLen,
          );
          if (hit) return hit;
        }
      }
    }

    // 4. Bare metadata IP/hostname check in query/body even without explicit http:// prefix.
    if (ssrfConfig.blockMetadataEndpoints) {
      const bareMetadataRe = /\b(?:169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|metadata\.azure\.internal)\b/i;
      for (const c of candidates) {
        const m = bareMetadataRe.exec(c.value);
        if (m) {
          return {
            ruleId: 'ssrf.metadata',
            category: 'ssrf',
            severity: 'critical',
            action: 'block',
            target: c.target,
            excerpt: extractExcerpt(c.value, m.index, m[0].length, maxLen),
            message: 'SSRF cloud metadata endpoint reference detected',
            statusCode: 403,
          };
        }
      }
    }

    return null;
  },
};
