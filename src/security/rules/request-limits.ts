import { extractExcerpt, type WafRule } from './types.js';

const RAW_NULL_BYTE_RE = /\x00|%00|%2500|\\x00|\\u0000|\\u\{0+\}/i;

export const requestLimitsRule: WafRule = {
  id: 'request_limits',
  name: 'Request Limits',
  category: 'request_limits',
  flag: 'requestLimits',
  check(ctx, config) {
    const limits = config.limits;

    if (ctx.rawUrl.length > limits.maxUrlLength) {
      return {
        ruleId: 'limits.url_length',
        category: 'request_limits',
        severity: 'medium',
        action: 'block',
        target: 'url',
        excerpt: `length=${ctx.rawUrl.length} limit=${limits.maxUrlLength}`,
        message: `URL length (${ctx.rawUrl.length}) exceeds limit (${limits.maxUrlLength})`,
        statusCode: 414,
      };
    }

    if (ctx.queryParamCount > limits.maxQueryParams) {
      return {
        ruleId: 'limits.query_param_count',
        category: 'request_limits',
        severity: 'medium',
        action: 'block',
        target: 'query',
        excerpt: `params=${ctx.queryParamCount} limit=${limits.maxQueryParams}`,
        message: `Query parameter count (${ctx.queryParamCount}) exceeds limit (${limits.maxQueryParams})`,
        statusCode: 400,
      };
    }

    if (ctx.headerCount > limits.maxHeaderCount) {
      return {
        ruleId: 'limits.header_count',
        category: 'request_limits',
        severity: 'medium',
        action: 'block',
        target: 'headers',
        excerpt: `count=${ctx.headerCount} limit=${limits.maxHeaderCount}`,
        message: `Header count (${ctx.headerCount}) exceeds limit (${limits.maxHeaderCount})`,
        statusCode: 431,
      };
    }

    if (ctx.totalHeadersBytes > limits.maxTotalHeadersBytes) {
      return {
        ruleId: 'limits.total_headers_size',
        category: 'request_limits',
        severity: 'medium',
        action: 'block',
        target: 'headers',
        excerpt: `bytes=${ctx.totalHeadersBytes} limit=${limits.maxTotalHeadersBytes}`,
        message: `Total headers size (${ctx.totalHeadersBytes}) exceeds limit (${limits.maxTotalHeadersBytes})`,
        statusCode: 431,
      };
    }

    for (let i = 0; i < ctx.rawHeaders.length; i += 2) {
      const name = ctx.rawHeaders[i] ?? '';
      const val = ctx.rawHeaders[i + 1] ?? '';
      const size = Buffer.byteLength(name, 'utf8') + Buffer.byteLength(val, 'utf8');
      if (size > limits.maxHeaderSizeBytes) {
        return {
          ruleId: 'limits.header_size',
          category: 'request_limits',
          severity: 'medium',
          action: 'block',
          target: `header:${name.toLowerCase()}`,
          excerpt: `bytes=${size} limit=${limits.maxHeaderSizeBytes}`,
          message: `Header "${name}" size (${size}) exceeds limit (${limits.maxHeaderSizeBytes})`,
          statusCode: 431,
        };
      }
    }

    if (ctx.contentLength !== null && ctx.contentLength > limits.maxBodyBytes) {
      return {
        ruleId: 'limits.body_size',
        category: 'request_limits',
        severity: 'medium',
        action: 'block',
        target: 'body',
        excerpt: `contentLength=${ctx.contentLength} limit=${limits.maxBodyBytes}`,
        message: `Request body size (${ctx.contentLength}) exceeds limit (${limits.maxBodyBytes})`,
        statusCode: 413,
      };
    }

    return null;
  },
};

export const malformedEncodingRule: WafRule = {
  id: 'malformed_encoding',
  name: 'Malformed Encoding',
  category: 'malformed_encoding',
  flag: 'malformedEncoding',
  check(ctx, config) {
    const maxLen = config.inspect.maxExcerptLength;

    if (ctx.pathDecoded.malformedPercentEncoding) {
      return {
        ruleId: 'encoding.malformed_percent',
        category: 'malformed_encoding',
        severity: 'high',
        action: 'block',
        target: 'path',
        excerpt: ctx.rawPath.slice(0, maxLen),
        message: 'Malformed percent-encoding sequence in URL path',
        statusCode: 400,
      };
    }
    if (ctx.queryDecoded.malformedPercentEncoding) {
      return {
        ruleId: 'encoding.malformed_percent',
        category: 'malformed_encoding',
        severity: 'high',
        action: 'block',
        target: 'query',
        excerpt: ctx.rawQuery.slice(0, maxLen),
        message: 'Malformed percent-encoding sequence in query string',
        statusCode: 400,
      };
    }

    if (ctx.pathDecoded.invalidUtf8Sequence || ctx.queryDecoded.invalidUtf8Sequence) {
      const target = ctx.pathDecoded.invalidUtf8Sequence ? 'path' : 'query';
      const source = target === 'path' ? ctx.rawPath : ctx.rawQuery;
      return {
        ruleId: 'encoding.invalid_utf8',
        category: 'malformed_encoding',
        severity: 'high',
        action: 'block',
        target,
        excerpt: source.slice(0, maxLen),
        message: `Invalid or overlong UTF-8 byte sequence in ${target}`,
        statusCode: 400,
      };
    }

    if (ctx.pathDecoded.overEncoded || ctx.queryDecoded.overEncoded) {
      const target = ctx.pathDecoded.overEncoded ? 'path' : 'query';
      const source = target === 'path' ? ctx.rawPath : ctx.rawQuery;
      return {
        ruleId: 'encoding.over_encoded',
        category: 'malformed_encoding',
        severity: 'high',
        action: 'block',
        target,
        excerpt: source.slice(0, maxLen),
        message: `Excessive nested URL encoding detected in ${target}`,
        statusCode: 400,
      };
    }

    if (
      config.limits.strictJsonBody &&
      ctx.bodyText !== null &&
      ctx.bodyText.trim().length > 0 &&
      !ctx.bodyTruncatedForInspect &&
      ctx.contentType.toLowerCase().includes('application/json')
    ) {
      try {
        JSON.parse(ctx.bodyText);
      } catch {
        return {
          ruleId: 'encoding.invalid_json',
          category: 'malformed_encoding',
          severity: 'medium',
          action: 'block',
          target: 'body',
          excerpt: ctx.bodyText.slice(0, maxLen),
          message: 'Malformed JSON body',
          statusCode: 400,
        };
      }
    }

    return null;
  },
};

export const nullBytesRule: WafRule = {
  id: 'null_bytes',
  name: 'Null Byte Injection',
  category: 'null_bytes',
  flag: 'nullBytes',
  check(ctx, config) {
    const maxLen = config.inspect.maxExcerptLength;

    const checks: Array<{ target: string; values: string[] }> = [
      { target: 'path', values: ctx.pathDecoded.variants },
      { target: 'query', values: ctx.queryDecoded.variants },
    ];
    for (const b64 of ctx.base64QueryParams) {
      checks.push({ target: `query.base64:${b64.name}`, values: b64.variants });
    }
    if (ctx.bodyDecoded) {
      checks.push({ target: 'body', values: ctx.bodyDecoded.variants });
    }
    for (const h of ctx.headersDecoded) {
      checks.push({ target: `header:${h.name}`, values: h.decoded.variants });
    }

    for (const entry of checks) {
      for (const value of entry.values) {
        const match = RAW_NULL_BYTE_RE.exec(value);
        if (match) {
          return {
            ruleId: 'nullbyte.detected',
            category: 'null_bytes',
            severity: 'critical',
            action: 'block',
            target: entry.target,
            excerpt: extractExcerpt(value.replace(/\x00/g, '\\x00'), match.index, match[0].length, maxLen),
            message: `Null byte injection detected in ${entry.target}`,
            statusCode: 400,
          };
        }
      }
    }

    return null;
  },
};
