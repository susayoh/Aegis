import type { AegisConfig, CustomRuleConfig, RouteConfig } from '../../config/schema.js';
import {
  decodeVariants,
  extractBase64QueryParams,
  type DecoderOptions,
} from '../decoder.js';
import { botScannerRule, honeypotRule } from './bot-scanner.js';
import { commandInjectionRule } from './command-injection.js';
import { headerInjectionRule } from './header-injection.js';
import { malformedEncodingRule, nullBytesRule, requestLimitsRule } from './request-limits.js';
import { pathTraversalRule } from './path-traversal.js';
import { sqliRule } from './sqli.js';
import { ssrfRule } from './ssrf.js';
import {
  extractExcerpt,
  getTextCandidates,
  type DecodedHeader,
  type DecodedJsonValue,
  type InspectionContext,
  type RuleMatch,
  type WafRule,
} from './types.js';
import { xssRule } from './xss.js';

export * from './types.js';

// Order matters: cheap structural/limit/honeypot/encoding checks run before regex inspection.
export const BUILTIN_RULES: WafRule[] = [
  requestLimitsRule,
  headerInjectionRule,
  nullBytesRule,
  malformedEncodingRule,
  honeypotRule,
  botScannerRule,
  pathTraversalRule,
  sqliRule,
  xssRule,
  commandInjectionRule,
  ssrfRule,
];

interface CompiledCustomRule {
  config: CustomRuleConfig;
  regex: RegExp;
}

export interface BuildContextInput {
  method: string;
  rawUrl: string;
  headers: Record<string, string | string[] | undefined>;
  rawHeaders: string[];
  clientIp: string;
  bodyText: string | null;
  bodyTruncatedForInspect?: boolean;
  config: AegisConfig['security'];
}

export function splitRawUrl(rawUrl: string): { rawPath: string; rawQuery: string } {
  const qIdx = rawUrl.indexOf('?');
  if (qIdx === -1) {
    return { rawPath: rawUrl || '/', rawQuery: '' };
  }
  return {
    rawPath: rawUrl.slice(0, qIdx) || '/',
    rawQuery: rawUrl.slice(qIdx + 1),
  };
}

const MAX_JSON_EXTRACT_DEPTH = 8;
const MAX_JSON_EXTRACT_VALUES = 128;

function extractJsonBodyValues(
  bodyText: string | null,
  contentType: string,
  decoderOpts: DecoderOptions,
): DecodedJsonValue[] {
  if (!bodyText || !contentType.toLowerCase().includes('json')) return [];
  const trimmed = bodyText.trim();
  if (!trimmed || (trimmed[0] !== '{' && trimmed[0] !== '[')) return [];

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed) as unknown;
  } catch {
    return [];
  }

  const results: DecodedJsonValue[] = [];
  const walk = (node: unknown, fieldPath: string, depth: number): void => {
    if (results.length >= MAX_JSON_EXTRACT_VALUES || depth > MAX_JSON_EXTRACT_DEPTH) return;
    if (typeof node === 'string') {
      if (node.length === 0) return;
      results.push({
        path: fieldPath || '$',
        // Percent-decode only when %XX triplets are present; malformedEncodingRule does not inspect jsonBodyValues,
        // so legitimate prose like "50% off" in JSON stays unaffected.
        decoded: decodeVariants(node, decoderOpts, {
          checkPercent: /%[0-9a-fA-F]{2}/.test(node),
          plusAsSpace: false,
        }),
      });
      return;
    }
    if (Array.isArray(node)) {
      for (let i = 0; i < node.length; i++) {
        if (results.length >= MAX_JSON_EXTRACT_VALUES) break;
        walk(node[i], `${fieldPath}[${i}]`, depth + 1);
      }
      return;
    }
    if (node && typeof node === 'object') {
      for (const [key, val] of Object.entries(node)) {
        if (results.length >= MAX_JSON_EXTRACT_VALUES) break;
        const nextPath = fieldPath ? `${fieldPath}.${key}` : key;
        walk(val, nextPath, depth + 1);
      }
    }
  };

  walk(parsed, '', 0);
  return results;
}

export function buildInspectionContext(input: BuildContextInput): InspectionContext {
  const { rawPath, rawQuery } = splitRawUrl(input.rawUrl);
  const decoderOpts: DecoderOptions = {
    maxDecodeDepth: input.config.limits.maxDecodeDepth,
    decodeHtmlEntities: input.config.inspect.decodeHtmlEntities,
    unicodeNormalize: input.config.inspect.unicodeNormalize,
    decodeBase64QueryParams: input.config.inspect.decodeBase64QueryParams,
    maxBase64DecodeBytes: input.config.limits.maxBase64DecodeBytes,
    maxBase64Params: input.config.limits.maxBase64Params,
  };

  const pathDecoded = decodeVariants(rawPath, decoderOpts, {
    checkPercent: true,
    plusAsSpace: false,
  });
  const queryDecoded = decodeVariants(rawQuery, decoderOpts, {
    checkPercent: true,
    plusAsSpace: true,
  });
  const base64QueryParams = extractBase64QueryParams(rawQuery, decoderOpts);

  const contentTypeRaw = input.headers['content-type'];
  const contentType = Array.isArray(contentTypeRaw)
    ? contentTypeRaw[0] ?? ''
    : contentTypeRaw ?? '';
  const isFormBody = contentType.toLowerCase().includes('application/x-www-form-urlencoded');
  const bodyDecoded =
    input.bodyText !== null
      ? decodeVariants(input.bodyText, decoderOpts, {
          checkPercent: isFormBody,
          plusAsSpace: isFormBody,
        })
      : null;
  const jsonBodyValues = extractJsonBodyValues(input.bodyText, contentType, decoderOpts);

  const headersDecoded: DecodedHeader[] = [];
  let totalHeadersBytes = 0;
  for (let i = 0; i < input.rawHeaders.length; i += 2) {
    const rawName = input.rawHeaders[i] ?? '';
    const rawVal = input.rawHeaders[i + 1] ?? '';
    totalHeadersBytes += Buffer.byteLength(rawName, 'utf8') + Buffer.byteLength(rawVal, 'utf8') + 4;
    const name = rawName.toLowerCase();
    headersDecoded.push({
      name,
      raw: rawVal,
      decoded: decodeVariants(rawVal, decoderOpts, {
        checkPercent: /%[0-9a-fA-F]{2}/.test(rawVal),
        plusAsSpace: false,
      }),
    });
  }

  const uaHeader = input.headers['user-agent'];
  const userAgent = Array.isArray(uaHeader) ? uaHeader.join(' ') : uaHeader ?? '';
  const hostHeaderRaw = input.headers.host;
  const hostHeader = Array.isArray(hostHeaderRaw) ? hostHeaderRaw[0] ?? '' : hostHeaderRaw ?? '';

  const clRaw = input.headers['content-length'];
  const clStr = Array.isArray(clRaw) ? clRaw[0] : clRaw;
  const contentLength = clStr !== undefined && /^\d+$/.test(clStr.trim()) ? Number(clStr.trim()) : null;

  const queryParamCount = rawQuery
    ? rawQuery.split('&').filter((segment) => segment.length > 0).length
    : 0;

  return {
    method: input.method.toUpperCase(),
    rawUrl: input.rawUrl,
    rawPath,
    rawQuery,
    hostHeader,
    userAgent,
    contentType,
    contentLength,
    headers: input.headers,
    rawHeaders: input.rawHeaders,
    bodyText: input.bodyText,
    clientIp: input.clientIp,
    pathDecoded,
    queryDecoded,
    bodyDecoded,
    headersDecoded,
    base64QueryParams,
    jsonBodyValues,
    totalHeadersBytes,
    headerCount: Math.floor(input.rawHeaders.length / 2),
    queryParamCount,
    bodyTruncatedForInspect: input.bodyTruncatedForInspect ?? false,
  };
}

export interface InspectionOutcome {
  blocked: boolean;
  honeypot: boolean;
  primaryMatch: RuleMatch | null;
  matches: RuleMatch[];
}

export class WafEngine {
  private config: AegisConfig['security'];
  private customRules: CompiledCustomRule[] = [];

  constructor(config: AegisConfig['security']) {
    this.config = config;
    this.compileCustomRules();
  }

  public reconfigure(config: AegisConfig['security']): void {
    this.config = config;
    this.compileCustomRules();
  }

  public shouldInspectContentType(contentType: string): boolean {
    if (!contentType) return true; // Unknown/missing content-type may still carry text payload.
    const lower = contentType.toLowerCase();
    return this.config.inspect.inspectContentTypes.some((prefix) =>
      lower.includes(prefix.toLowerCase()),
    );
  }

  public inspect(
    input: BuildContextInput,
    route: RouteConfig | null = null,
    options: { stopOnFirstBlock?: boolean } = {},
  ): InspectionOutcome {
    const ctx = buildInspectionContext({ ...input, config: this.config });
    return this.inspectContext(ctx, route, options);
  }

  public inspectContext(
    ctx: InspectionContext,
    route: RouteConfig | null = null,
    options: { stopOnFirstBlock?: boolean } = {},
  ): InspectionOutcome {
    const disabled = new Set((route?.disabledRules ?? []).map((r) => r.toLowerCase()));
    const matches: RuleMatch[] = [];
    const stopOnFirstBlock = options.stopOnFirstBlock ?? true;

    for (const rule of BUILTIN_RULES) {
      if (!this.config.rules[rule.flag]) continue;
      if (disabled.has(rule.id.toLowerCase()) || disabled.has(rule.category.toLowerCase())) continue;

      const match = rule.check(ctx, this.config);
      if (match) {
        if (disabled.has(match.ruleId.toLowerCase())) continue;
        matches.push(match);
        if (stopOnFirstBlock && (match.action === 'block' || match.action === 'honeypot')) {
          break;
        }
      }
    }

    if (
      this.customRules.length > 0 &&
      !(stopOnFirstBlock && matches.some((m) => m.action === 'block' || m.action === 'honeypot'))
    ) {
      for (const compiled of this.customRules) {
        const cfg = compiled.config;
        if (disabled.has(cfg.id.toLowerCase())) continue;
        const match = this.runCustomRule(compiled, ctx);
        if (match) {
          matches.push(match);
          if (stopOnFirstBlock && match.action === 'block') {
            break;
          }
        }
      }
    }

    const blocking = matches.find((m) => m.action === 'block' || m.action === 'honeypot') ?? null;
    const isHoneypot = blocking?.action === 'honeypot';
    const enforced = this.config.mode === 'enforce';

    return {
      blocked: enforced && blocking !== null,
      honeypot: isHoneypot,
      primaryMatch: blocking ?? matches[0] ?? null,
      matches,
    };
  }

  private runCustomRule(compiled: CompiledCustomRule, ctx: InspectionContext): RuleMatch | null {
    const { config: cfg, regex } = compiled;
    let candidates: Array<{ target: string; value: string }>;

    switch (cfg.target) {
      case 'url':
        candidates = [{ target: 'url', value: ctx.rawUrl }, ...ctx.pathDecoded.variants.map((v) => ({ target: 'path', value: v })), ...ctx.queryDecoded.variants.map((v) => ({ target: 'query', value: v }))];
        break;
      case 'path':
        candidates = ctx.pathDecoded.variants.map((v) => ({ target: 'path', value: v }));
        break;
      case 'query':
        candidates = [
          ...ctx.queryDecoded.variants.map((v) => ({ target: 'query', value: v })),
          ...ctx.base64QueryParams.flatMap((b) => b.variants.map((v) => ({ target: `query.base64:${b.name}`, value: v }))),
        ];
        break;
      case 'headers':
        candidates = ctx.headersDecoded.flatMap((h) => h.decoded.variants.map((v) => ({ target: `header:${h.name}`, value: v })));
        break;
      case 'body':
        candidates = ctx.bodyDecoded ? ctx.bodyDecoded.variants.map((v) => ({ target: 'body', value: v })) : [];
        break;
      case 'userAgent':
        candidates = [{ target: 'header:user-agent', value: ctx.userAgent }];
        break;
      case 'any':
      default:
        candidates = getTextCandidates(ctx, { includeHeaders: true });
        break;
    }

    for (const c of candidates) {
      const m = regex.exec(c.value);
      if (m) {
        return {
          ruleId: cfg.id,
          category: cfg.category,
          severity: cfg.severity,
          action: cfg.action,
          target: c.target,
          excerpt: extractExcerpt(c.value, m.index, m[0].length, this.config.inspect.maxExcerptLength),
          message: cfg.description,
          statusCode: 403,
        };
      }
    }
    return null;
  }

  private compileCustomRules(): void {
    this.customRules = this.config.customRules.map((cfg) => ({
      config: cfg,
      regex: new RegExp(cfg.pattern, cfg.flags),
    }));
  }
}
