import { extractExcerpt, type WafRule } from './types.js';

const CRLF_RAW_RE = /[\r\n]|%0[da]|%250[da]/i;
// Non-printable ASCII control characters (excluding TAB 0x09 and NUL 0x00 handled by null_bytes).
const HEADER_CTL_RE = /[\x01-\x08\x0b\x0c\x0e-\x1f\x7f]/;
const INVALID_HOST_RE = /[\s@/\\?#]|[^a-zA-Z0-9.\-:\[\]]/;

const VALID_TRANSFER_ENCODINGS = new Set(['chunked', 'compress', 'deflate', 'gzip', 'identity']);

export const headerInjectionRule: WafRule = {
  id: 'header_injection',
  name: 'Header Injection & Request Smuggling',
  category: 'header_injection',
  flag: 'headerInjection',
  check(ctx, config) {
    const maxLen = config.inspect.maxExcerptLength;

    // 1. CRLF / HTTP response splitting in request URL (raw and decoded).
    for (const urlVariant of [ctx.rawUrl, ...ctx.pathDecoded.variants, ...ctx.queryDecoded.variants]) {
      const m = CRLF_RAW_RE.exec(urlVariant);
      if (m) {
        return {
          ruleId: 'header_injection.crlf_url',
          category: 'header_injection',
          severity: 'critical',
          action: 'block',
          target: 'url',
          excerpt: extractExcerpt(urlVariant, m.index, m[0].length, maxLen),
          message: 'CRLF header injection sequence detected in URL',
          statusCode: 400,
        };
      }
    }

    // 2. CRLF & control characters in header names/values.
    for (let i = 0; i < ctx.rawHeaders.length; i += 2) {
      const name = ctx.rawHeaders[i] ?? '';
      const val = ctx.rawHeaders[i + 1] ?? '';

      const nameBad = CRLF_RAW_RE.exec(name) ?? HEADER_CTL_RE.exec(name);
      if (nameBad) {
        return {
          ruleId: 'header_injection.invalid_name',
          category: 'header_injection',
          severity: 'critical',
          action: 'block',
          target: `header:${name}`,
          excerpt: extractExcerpt(name, nameBad.index, nameBad[0].length, maxLen),
          message: 'Invalid control character in HTTP header name',
          statusCode: 400,
        };
      }

      const crlfMatch = CRLF_RAW_RE.exec(val);
      if (crlfMatch) {
        return {
          ruleId: 'header_injection.crlf_header',
          category: 'header_injection',
          severity: 'critical',
          action: 'block',
          target: `header:${name.toLowerCase()}`,
          excerpt: extractExcerpt(val, crlfMatch.index, crlfMatch[0].length, maxLen),
          message: `CRLF injection sequence detected in header "${name}"`,
          statusCode: 400,
        };
      }

      const ctlMatch = HEADER_CTL_RE.exec(val);
      if (ctlMatch) {
        return {
          ruleId: 'header_injection.control_char',
          category: 'header_injection',
          severity: 'high',
          action: 'block',
          target: `header:${name.toLowerCase()}`,
          excerpt: extractExcerpt(val, ctlMatch.index, ctlMatch[0].length, maxLen),
          message: `Control character detected in header "${name}"`,
          statusCode: 400,
        };
      }
    }

    // 3. Also check decoded header variants for encoded CRLF (e.g. %250d%250a).
    for (const h of ctx.headersDecoded) {
      for (const variant of h.decoded.variants) {
        const m = /[\r\n]/.exec(variant);
        if (m) {
          return {
            ruleId: 'header_injection.encoded_crlf',
            category: 'header_injection',
            severity: 'critical',
            action: 'block',
            target: `header:${h.name}`,
            excerpt: extractExcerpt(variant, m.index, m[0].length, maxLen),
            message: `Encoded CRLF injection detected in header "${h.name}"`,
            statusCode: 400,
          };
        }
      }
    }

    // 4. Multiple Host headers or malformed Host header.
    let hostCount = 0;
    let teCount = 0;
    const clValues: string[] = [];
    for (let i = 0; i < ctx.rawHeaders.length; i += 2) {
      const lower = (ctx.rawHeaders[i] ?? '').toLowerCase();
      const val = ctx.rawHeaders[i + 1] ?? '';
      if (lower === 'host') hostCount += 1;
      if (lower === 'transfer-encoding') {
        teCount += 1;
        const encodings = val
          .split(',')
          .map((e) => e.trim().toLowerCase())
          .filter(Boolean);
        for (const enc of encodings) {
          if (!VALID_TRANSFER_ENCODINGS.has(enc)) {
            return {
              ruleId: 'header_injection.obfuscated_te',
              category: 'header_injection',
              severity: 'critical',
              action: 'block',
              target: 'header:transfer-encoding',
              excerpt: val.slice(0, maxLen),
              message: `Invalid or obfuscated Transfer-Encoding value: "${enc}"`,
              statusCode: 400,
            };
          }
        }
      }
      if (lower === 'content-length') {
        clValues.push(val.trim());
      }
    }

    if (hostCount > 1) {
      return {
        ruleId: 'header_injection.duplicate_host',
        category: 'header_injection',
        severity: 'high',
        action: 'block',
        target: 'header:host',
        excerpt: `Host count=${hostCount}`,
        message: 'Multiple Host headers detected',
        statusCode: 400,
      };
    }

    if (ctx.hostHeader && INVALID_HOST_RE.test(ctx.hostHeader)) {
      return {
        ruleId: 'header_injection.invalid_host',
        category: 'header_injection',
        severity: 'high',
        action: 'block',
        target: 'header:host',
        excerpt: ctx.hostHeader.slice(0, maxLen),
        message: 'Malformed Host header detected',
        statusCode: 400,
      };
    }

    // 5. HTTP Request Smuggling checks (CL.TE / TE.CL / conflicting Content-Length).
    if (teCount > 0 && clValues.length > 0) {
      return {
        ruleId: 'header_injection.smuggling_cl_te',
        category: 'header_injection',
        severity: 'critical',
        action: 'block',
        target: 'headers',
        excerpt: `Transfer-Encoding + Content-Length=${clValues.join(',')}`,
        message: 'Conflicting Transfer-Encoding and Content-Length headers detected',
        statusCode: 400,
      };
    }

    if (clValues.length > 1) {
      const unique = new Set(clValues);
      if (unique.size > 1) {
        return {
          ruleId: 'header_injection.smuggling_dup_cl',
          category: 'header_injection',
          severity: 'critical',
          action: 'block',
          target: 'header:content-length',
          excerpt: clValues.join(', ').slice(0, maxLen),
          message: 'Conflicting duplicate Content-Length headers detected',
          statusCode: 400,
        };
      }
    }

    for (const cl of clValues) {
      if (!/^\d+$/.test(cl)) {
        return {
          ruleId: 'header_injection.invalid_content_length',
          category: 'header_injection',
          severity: 'high',
          action: 'block',
          target: 'header:content-length',
          excerpt: cl.slice(0, maxLen),
          message: 'Invalid non-numeric Content-Length header',
          statusCode: 400,
        };
      }
    }

    return null;
  },
};
