import type { WafRule } from './types.js';

function normalizeProbePath(input: string): string {
  // Collapse redundant slashes and lowercase for reliable probe/honeypot matching.
  const collapsed = input.replace(/\/{2,}/g, '/').toLowerCase();
  if (collapsed.length > 1 && collapsed.endsWith('/')) {
    return collapsed.slice(0, -1);
  }
  return collapsed;
}

function matchesPathList(normalizedPath: string, patterns: string[]): string | null {
  for (const raw of patterns) {
    const p = normalizeProbePath(raw);
    if (normalizedPath === p || normalizedPath.startsWith(`${p}/`) || normalizedPath.startsWith(`${p}.`)) {
      return raw;
    }
  }
  return null;
}

export const honeypotRule: WafRule = {
  id: 'honeypot',
  name: 'Honeypot Trap Routes',
  category: 'honeypot',
  flag: 'honeypot',
  check(ctx, config) {
    const candidatePaths = new Set<string>([
      normalizeProbePath(ctx.rawPath),
      normalizeProbePath(ctx.pathDecoded.final),
    ]);

    for (const candidate of candidatePaths) {
      const matched = matchesPathList(candidate, config.botScanner.honeypotPaths);
      if (matched) {
        return {
          ruleId: 'bot.honeypot',
          category: 'honeypot',
          severity: 'critical',
          action: 'honeypot',
          target: 'path',
          excerpt: ctx.rawPath.slice(0, config.inspect.maxExcerptLength),
          message: `Honeypot trap route triggered (${matched})`,
          statusCode: config.botScanner.honeypotStatus,
        };
      }
    }
    return null;
  },
};

export const botScannerRule: WafRule = {
  id: 'bot_scanner',
  name: 'Bot & Scanner Detection',
  category: 'bot_scanner',
  flag: 'botScanner',
  check(ctx, config) {
    const maxLen = config.inspect.maxExcerptLength;
    const ua = ctx.userAgent.trim();

    if (config.botScanner.blockEmptyUserAgent && ua.length === 0) {
      return {
        ruleId: 'bot.empty_ua',
        category: 'bot_scanner',
        severity: 'low',
        action: 'block',
        target: 'header:user-agent',
        excerpt: '<empty>',
        message: 'Empty User-Agent blocked by policy',
        statusCode: 403,
      };
    }

    if (ua.length > 0) {
      const lowerUa = ua.toLowerCase();
      for (const sig of config.botScanner.scannerUserAgents) {
        if (lowerUa.includes(sig.toLowerCase())) {
          return {
            ruleId: 'bot.scanner_ua',
            category: 'bot_scanner',
            severity: 'high',
            action: 'block',
            target: 'header:user-agent',
            excerpt: ua.slice(0, maxLen),
            message: `Known scanner User-Agent detected (${sig})`,
            statusCode: 403,
          };
        }
      }
    }

    const candidatePaths = new Set<string>([
      normalizeProbePath(ctx.rawPath),
      normalizeProbePath(ctx.pathDecoded.final),
    ]);
    for (const candidate of candidatePaths) {
      const matched = matchesPathList(candidate, config.botScanner.probePaths);
      if (matched) {
        return {
          ruleId: 'bot.probe_path',
          category: 'bot_scanner',
          severity: 'high',
          action: 'block',
          target: 'path',
          excerpt: ctx.rawPath.slice(0, maxLen),
          message: `Suspicious scanner probe path detected (${matched})`,
          statusCode: 403,
        };
      }
    }

    return null;
  },
};
