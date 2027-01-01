export interface DecoderOptions {
  maxDecodeDepth: number;
  decodeHtmlEntities: boolean;
  unicodeNormalize: boolean;
  decodeBase64QueryParams: boolean;
  maxBase64DecodeBytes: number;
  maxBase64Params: number;
}

export interface DecodeResult {
  raw: string;
  variants: string[];
  final: string;
  decodeDepth: number;
  doubleEncoded: boolean;
  overEncoded: boolean;
  malformedPercentEncoding: boolean;
  invalidUtf8Sequence: boolean;
}

const NAMED_HTML_ENTITIES: Record<string, string> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
  sol: '/',
  bsol: '\\',
  colon: ':',
  semi: ';',
  lpar: '(',
  rpar: ')',
  lcub: '{',
  rcub: '}',
  lsqb: '[',
  rsqb: ']',
  equals: '=',
  comma: ',',
  period: '.',
  newline: '\n',
  tab: '\t',
};

// Zero-width, BOM, bidi controls, soft hyphen used to split attack signatures.
const INVISIBLE_FORMAT_RE = /[\u00AD\u034F\u061C\u115F\u1160\u17B4\u17B5\u180E\u200B-\u200F\u202A-\u202E\u2060-\u206F\u3164\uFEFF\uFFA0]/g;

const HEX_ESCAPE_RE = /\\x([0-9a-fA-F]{2})/g;
const UNICODE_ESCAPE_RE = /\\u([0-9a-fA-F]{4})/g;
const UNICODE_BRACED_ESCAPE_RE = /\\u\{([0-9a-fA-F]{1,6})\}/g;
const HTML_ENTITY_RE = /&(?:#x([0-9a-fA-F]{1,6})|#(\d{1,7})|([a-zA-Z]{2,12}));?/g;

const strictUtf8Decoder = new TextDecoder('utf-8', { fatal: true });

export function decodeHtmlEntities(input: string): string {
  if (!input.includes('&')) return input;
  return input.replace(HTML_ENTITY_RE, (full, hex?: string, dec?: string, named?: string) => {
    if (hex) {
      const code = Number.parseInt(hex, 16);
      if (code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    if (dec) {
      const code = Number.parseInt(dec, 10);
      if (code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    if (named) {
      const replacement = NAMED_HTML_ENTITIES[named.toLowerCase()];
      if (replacement !== undefined) {
        return replacement;
      }
    }
    return full;
  });
}

export function decodeEscapeSequences(input: string): string {
  if (!input.includes('\\')) return input;
  return input
    .replace(HEX_ESCAPE_RE, (_m, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)))
    .replace(UNICODE_BRACED_ESCAPE_RE, (full, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return code >= 0 && code <= 0x10ffff ? String.fromCodePoint(code) : full;
    })
    .replace(UNICODE_ESCAPE_RE, (_m, hex: string) => String.fromCharCode(Number.parseInt(hex, 16)));
}

export function normalizeUnicode(input: string): string {
  // NFKC collapses fullwidth ASCII (e.g. ＜script＞ -> <script>), superscripts, ligatures.
  const folded = input.normalize('NFKC');
  return folded.replace(INVISIBLE_FORMAT_RE, '');
}

/**
 * Decodes percent-encoding one layer at a time while strictly flagging
 * malformed %XX sequences and invalid/overlong UTF-8 byte sequences.
 */
export function decodePercentOnce(
  input: string,
  plusAsSpace = false,
): { value: string; malformed: boolean; invalidUtf8: boolean; changed: boolean } {
  const source = plusAsSpace ? input.replace(/\+/g, ' ') : input;
  if (!source.includes('%')) {
    return {
      value: source,
      malformed: false,
      invalidUtf8: false,
      changed: source !== input,
    };
  }

  let malformed = false;
  let invalidUtf8 = false;
  const outParts: string[] = [];
  let i = 0;

  while (i < source.length) {
    if (source[i] === '%') {
      // Collect contiguous %XX byte runs so multi-byte UTF-8 sequences validate together.
      const bytes: number[] = [];
      while (i < source.length && source[i] === '%') {
        const h1 = source[i + 1];
        const h2 = source[i + 2];
        if (
          h1 === undefined ||
          h2 === undefined ||
          !/^[0-9a-fA-F]$/.test(h1) ||
          !/^[0-9a-fA-F]$/.test(h2)
        ) {
          malformed = true;
          outParts.push('%');
          i += 1;
          break;
        }
        bytes.push(Number.parseInt(h1 + h2, 16));
        i += 3;
      }

      if (bytes.length > 0) {
        const arr = new Uint8Array(bytes);
        // Check for ASCII fast-path vs multi-byte UTF-8.
        try {
          outParts.push(strictUtf8Decoder.decode(arr));
        } catch {
          invalidUtf8 = true;
          // Still preserve raw Latin-1 byte values so downstream rules (e.g. null byte, traversal) see them.
          let fallback = '';
          for (const b of bytes) {
            fallback += String.fromCharCode(b);
          }
          outParts.push(fallback);
        }
      }
    } else {
      outParts.push(source[i]!);
      i += 1;
    }
  }

  const value = outParts.join('');
  return {
    value,
    malformed,
    invalidUtf8,
    changed: value !== input,
  };
}

export function decodeVariants(
  raw: string,
  options: DecoderOptions,
  context: { checkPercent: boolean; plusAsSpace: boolean },
): DecodeResult {
  const seen = new Set<string>();
  const variants: string[] = [];
  const addVariant = (v: string) => {
    if (!seen.has(v)) {
      seen.add(v);
      variants.push(v);
    }
  };

  addVariant(raw);

  let current = raw;
  let decodeDepth = 0;
  let malformedPercentEncoding = false;
  let invalidUtf8Sequence = false;
  let doubleEncoded = false;
  let overEncoded = false;

  if (context.checkPercent) {
    for (let depth = 1; depth <= options.maxDecodeDepth; depth++) {
      const step = decodePercentOnce(current, depth === 1 && context.plusAsSpace);
      // Only flag malformed % sequences on raw input (depth 1); decoded literal '%'
      // produced from valid '%25' (e.g. "100%25+pure") is legitimate text.
      if (depth === 1 && step.malformed) malformedPercentEncoding = true;
      if (depth === 1 && step.invalidUtf8) invalidUtf8Sequence = true;
      // Still catch invalid/overlong UTF-8 introduced by double-encoding (e.g. %25c0%25af).
      if (depth > 1 && step.invalidUtf8 && /%[0-9a-fA-F]{2}/.test(current)) {
        invalidUtf8Sequence = true;
      }
      if (!step.changed) break;

      current = step.value;
      decodeDepth = depth;
      addVariant(current);

      if (depth >= 2 && /%[0-9a-fA-F]{2}/.test(variants[depth - 1] ?? '')) {
        doubleEncoded = true;
      }

      if (depth === options.maxDecodeDepth && /%[0-9a-fA-F]{2}/.test(current)) {
        overEncoded = true;
      }
    }
  } else if (context.plusAsSpace && current.includes('+')) {
    current = current.replace(/\+/g, ' ');
    addVariant(current);
  }

  if (options.decodeHtmlEntities) {
    const htmlDecoded = decodeHtmlEntities(current);
    if (htmlDecoded !== current) {
      current = htmlDecoded;
      addVariant(current);
    }
  }

  const escapeDecoded = decodeEscapeSequences(current);
  if (escapeDecoded !== current) {
    current = escapeDecoded;
    addVariant(current);
  }

  if (options.unicodeNormalize) {
    const normalized = normalizeUnicode(current);
    if (normalized !== current) {
      current = normalized;
      addVariant(current);
    }
    // Re-check percent/html decoding after fullwidth/invisible folding (e.g. ％3c or ＜%73cript＞).
    if (context.checkPercent && /%[0-9a-fA-F]{2}/.test(normalized)) {
      const afterNorm = decodePercentOnce(normalized, false);
      if (afterNorm.changed) {
        current = afterNorm.value;
        addVariant(current);
        if (afterNorm.malformed) malformedPercentEncoding = true;
        if (afterNorm.invalidUtf8) invalidUtf8Sequence = true;
      }
    }
    if (options.decodeHtmlEntities && current.includes('&')) {
      const afterNormHtml = decodeHtmlEntities(current);
      if (afterNormHtml !== current) {
        current = afterNormHtml;
        addVariant(current);
      }
    }
  }

  return {
    raw,
    variants,
    final: current,
    decodeDepth,
    doubleEncoded,
    overEncoded,
    malformedPercentEncoding,
    invalidUtf8Sequence,
  };
}

export interface DecodedBase64Param {
  name: string;
  encoded: string;
  decoded: string;
  variants: string[];
}

const BASE64_STD_RE = /^[A-Za-z0-9+/]{8,}={0,2}$/;
const BASE64_URL_RE = /^[A-Za-z0-9_-]{8,}={0,2}$/;

function isMostlyPrintableText(text: string): boolean {
  if (text.length < 4) return false;
  let printable = 0;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (
      (code >= 32 && code <= 126) ||
      code === 9 ||
      code === 10 ||
      code === 13 ||
      code === 0 // keep null-byte payloads visible to null-byte rule
    ) {
      printable += 1;
    }
  }
  return printable / text.length >= 0.85;
}

/**
 * Attempts strict base64/base64url decoding on a candidate query parameter value.
 * Returns null for ordinary words, UUIDs, pure hex hashes, or binary blobs.
 */
export function tryDecodeBase64Value(raw: string, maxBytes: number): string | null {
  const value = raw.trim();
  if (value.length < 8 || value.length > maxBytes * 2) return null;

  // Skip plain hex strings (e.g. SHA hashes, ObjectIds) and pure numbers.
  if (/^[0-9a-f]+$/i.test(value)) return null;
  // Skip plain lowercase/uppercase identifiers with underscores or dashes unless base64 padding is present.
  if (/^[a-z_-]+$/i.test(value) && !value.endsWith('=')) return null;

  const isStd = BASE64_STD_RE.test(value);
  const isUrl = !isStd && BASE64_URL_RE.test(value);
  if (!isStd && !isUrl) return null;

  let normalized = isUrl ? value.replace(/-/g, '+').replace(/_/g, '/') : value;
  const mod = normalized.length % 4;
  if (mod === 1) return null;
  if (mod > 0) {
    normalized += '='.repeat(4 - mod);
  }

  let buf: Buffer;
  try {
    buf = Buffer.from(normalized, 'base64');
  } catch {
    return null;
  }

  if (buf.length < 4 || buf.length > maxBytes) return null;

  // Ensure canonical round-trip so random tokens with stray bits aren't misinterpreted.
  const reencoded = buf.toString('base64').replace(/=+$/, '');
  const stripped = normalized.replace(/=+$/, '');
  if (reencoded !== stripped) return null;

  let text: string;
  try {
    text = strictUtf8Decoder.decode(buf);
  } catch {
    return null;
  }

  if (!isMostlyPrintableText(text)) return null;
  return text;
}

export function extractBase64QueryParams(
  rawQuery: string,
  options: DecoderOptions,
): DecodedBase64Param[] {
  if (!options.decodeBase64QueryParams || !rawQuery) return [];
  const results: DecodedBase64Param[] = [];
  const query = rawQuery.startsWith('?') ? rawQuery.slice(1) : rawQuery;
  if (!query) return [];

  const pairs = query.split('&');
  for (const pair of pairs) {
    if (results.length >= options.maxBase64Params) break;
    if (!pair) continue;

    const eqIdx = pair.indexOf('=');
    const rawName = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
    const rawVal = eqIdx === -1 ? '' : pair.slice(eqIdx + 1);
    if (!rawVal) continue;

    const name = decodePercentOnce(rawName, true).value;
    const urlDecodedVal = decodePercentOnce(rawVal, true).value;

    const decoded = tryDecodeBase64Value(urlDecodedVal, options.maxBase64DecodeBytes);
    if (decoded === null) continue;

    const nested = decodeVariants(decoded, options, {
      checkPercent: true,
      plusAsSpace: false,
    });

    results.push({
      name,
      encoded: urlDecodedVal,
      decoded,
      variants: nested.variants,
    });
  }

  return results;
}
