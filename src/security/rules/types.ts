import type { AegisConfig } from '../../config/schema.js';
import type { DecodedBase64Param, DecodeResult } from '../decoder.js';

export type RuleCategory =
  | 'sqli'
  | 'xss'
  | 'path_traversal'
  | 'command_injection'
  | 'ssrf'
  | 'header_injection'
  | 'request_limits'
  | 'malformed_encoding'
  | 'null_bytes'
  | 'bot_scanner'
  | 'honeypot'
  | 'custom';

export type RuleSeverity = 'low' | 'medium' | 'high' | 'critical';
export type RuleAction = 'block' | 'log' | 'honeypot';

export interface DecodedHeader {
  name: string;
  raw: string;
  decoded: DecodeResult;
}

export interface DecodedJsonValue {
  path: string;
  decoded: DecodeResult;
}

export interface InspectionContext {
  method: string;
  rawUrl: string;
  rawPath: string;
  rawQuery: string;
  hostHeader: string;
  userAgent: string;
  contentType: string;
  contentLength: number | null;
  headers: Record<string, string | string[] | undefined>;
  rawHeaders: string[];
  bodyText: string | null;
  clientIp: string;
  pathDecoded: DecodeResult;
  queryDecoded: DecodeResult;
  bodyDecoded: DecodeResult | null;
  headersDecoded: DecodedHeader[];
  base64QueryParams: DecodedBase64Param[];
  jsonBodyValues?: DecodedJsonValue[];
  totalHeadersBytes: number;
  headerCount: number;
  queryParamCount: number;
  bodyTruncatedForInspect: boolean;
}

export interface RuleMatch {
  ruleId: string;
  category: RuleCategory | string;
  severity: RuleSeverity;
  action: RuleAction;
  target: string;
  excerpt: string;
  message: string;
  statusCode: number;
}

export interface InspectionCandidate {
  target: string;
  value: string;
}

export type SecurityRuleFlag = keyof AegisConfig['security']['rules'];

export interface WafRule {
  id: string;
  name: string;
  category: RuleCategory;
  flag: SecurityRuleFlag;
  check: (ctx: InspectionContext, config: AegisConfig['security']) => RuleMatch | null;
}

export function extractExcerpt(
  text: string,
  matchIndex: number,
  matchLength: number,
  maxLen = 200,
): string {
  const half = Math.floor((maxLen - matchLength) / 2);
  const start = Math.max(0, matchIndex - Math.max(20, half));
  const end = Math.min(text.length, matchIndex + matchLength + Math.max(20, half));
  let snippet = text.slice(start, end);
  if (start > 0) snippet = `…${snippet}`;
  if (end < text.length) snippet = `${snippet}…`;
  return snippet.length > maxLen ? `${snippet.slice(0, maxLen - 1)}…` : snippet;
}

export function getTextCandidates(
  ctx: InspectionContext,
  options: { includeHeaders?: boolean; headerSkip?: Set<string> } = {},
): InspectionCandidate[] {
  const candidates: InspectionCandidate[] = [];

  for (const v of ctx.pathDecoded.variants) {
    candidates.push({ target: 'path', value: v });
  }
  for (const v of ctx.queryDecoded.variants) {
    if (v.length > 0) candidates.push({ target: 'query', value: v });
  }
  for (const b64 of ctx.base64QueryParams) {
    for (const v of b64.variants) {
      candidates.push({ target: `query.base64:${b64.name}`, value: v });
    }
  }
  if (ctx.bodyDecoded) {
    for (const v of ctx.bodyDecoded.variants) {
      if (v.length > 0) candidates.push({ target: 'body', value: v });
    }
  }
  if (ctx.jsonBodyValues) {
    for (const entry of ctx.jsonBodyValues) {
      for (const v of entry.decoded.variants) {
        if (v.length > 0) candidates.push({ target: `body.json:${entry.path}`, value: v });
      }
    }
  }
  if (options.includeHeaders) {
    const skip = options.headerSkip;
    for (const h of ctx.headersDecoded) {
      if (skip && skip.has(h.name)) continue;
      for (const v of h.decoded.variants) {
        candidates.push({ target: `header:${h.name}`, value: v });
      }
    }
  }
  return candidates;
}

export function matchRegexCandidates(
  candidates: InspectionCandidate[],
  pattern: RegExp,
  meta: {
    ruleId: string;
    category: RuleCategory;
    severity: RuleSeverity;
    message: string;
    statusCode?: number;
    action?: RuleAction;
  },
  maxExcerptLen = 200,
): RuleMatch | null {
  for (const candidate of candidates) {
    const match = pattern.exec(candidate.value);
    if (match) {
      return {
        ruleId: meta.ruleId,
        category: meta.category,
        severity: meta.severity,
        action: meta.action ?? 'block',
        target: candidate.target,
        excerpt: extractExcerpt(candidate.value, match.index, match[0].length, maxExcerptLen),
        message: meta.message,
        statusCode: meta.statusCode ?? 403,
      };
    }
  }
  return null;
}
