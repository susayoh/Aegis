import { describe, expect, it } from 'vitest';
import {
  decodeHtmlEntities,
  decodeVariants,
  extractBase64QueryParams,
  normalizeUnicode,
  tryDecodeBase64Value,
} from '../../src/security/decoder.js';

const OPTS = {
  maxDecodeDepth: 5,
  decodeHtmlEntities: true,
  unicodeNormalize: true,
  decodeBase64QueryParams: true,
  maxBase64DecodeBytes: 4096,
  maxBase64Params: 20,
};

describe('decoder & canonicalization pipeline', () => {
  it('decodes single and double URL encoding', () => {
    const single = decodeVariants('%2e%2e%2fetc%2fpasswd', OPTS, {
      checkPercent: true,
      plusAsSpace: false,
    });
    expect(single.final).toBe('../etc/passwd');
    expect(single.doubleEncoded).toBe(false);

    const dbl = decodeVariants('%252e%252e%252fetc%252fpasswd', OPTS, {
      checkPercent: true,
      plusAsSpace: false,
    });
    expect(dbl.final).toBe('../etc/passwd');
    expect(dbl.doubleEncoded).toBe(true);
    expect(dbl.decodeDepth).toBeGreaterThanOrEqual(2);
  });

  it('flags malformed percent-encoding, overlong UTF-8, and over-encoding', () => {
    const badPct = decodeVariants('q=100%ZZ', OPTS, { checkPercent: true, plusAsSpace: true });
    expect(badPct.malformedPercentEncoding).toBe(true);

    const overlong = decodeVariants('%c0%afetc%c0%afpasswd', OPTS, {
      checkPercent: true,
      plusAsSpace: false,
    });
    expect(overlong.invalidUtf8Sequence).toBe(true);

    // 7-times encoded '<'
    const over = decodeVariants('%2525252525253cscript%2525252525253e', OPTS, {
      checkPercent: true,
      plusAsSpace: false,
    });
    expect(over.overEncoded).toBe(true);
  });

  it('decodes HTML entities, unicode fullwidth, invisible chars, and JS escapes', () => {
    expect(decodeHtmlEntities('&#x3c;script&#x3e;alert(1)&lt;/script&gt;')).toBe(
      '<script>alert(1)</script>',
    );
    expect(normalizeUnicode('＜scr\u200bipt＞alert(1)＜/script＞')).toBe(
      '<script>alert(1)</script>',
    );

    const escaped = decodeVariants('\\x3cscript\\u003ealert(1)\\x3c/script\\x3e', OPTS, {
      checkPercent: false,
      plusAsSpace: false,
    });
    expect(escaped.final).toBe('<script>alert(1)</script>');
  });

  it('decodes base64 and base64url query parameters without misinterpreting plain hashes/words', () => {
    const sqliB64 = Buffer.from("' OR 1=1--").toString('base64');
    const extracted = extractBase64QueryParams(`filter=${encodeURIComponent(sqliB64)}&hash=deadbeefcafebabe`, OPTS);
    expect(extracted).toHaveLength(1);
    expect(extracted[0]?.name).toBe('filter');
    expect(extracted[0]?.decoded).toBe("' OR 1=1--");

    expect(tryDecodeBase64Value('hello_world_identifier', 4096)).toBeNull();
    expect(tryDecodeBase64Value('5f4dcc3b5aa765d61d8327deb882cf99', 4096)).toBeNull();
    expect(tryDecodeBase64Value('short', 4096)).toBeNull();
  });
});
