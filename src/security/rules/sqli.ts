import {
  extractExcerpt,
  getTextCandidates,
  type InspectionCandidate,
  type RuleMatch,
  type WafRule,
} from './types.js';

function collapseSqlComments(input: string): string {
  // Replace inline SQL comments used to split keywords (e.g. UN/**/ION SEL/**/ECT -> UNION SELECT).
  return input.replace(/\/\*![0-9]*\s*([\s\S]*?)\*\//g, ' $1 ').replace(/\/\*[\s\S]*?\*\//g, ' ');
}

function withCollapsedComments(candidates: InspectionCandidate[]): InspectionCandidate[] {
  const expanded: InspectionCandidate[] = [];
  for (const c of candidates) {
    expanded.push(c);
    if (c.value.includes('/*')) {
      const collapsed = collapseSqlComments(c.value);
      if (collapsed !== c.value) {
        expanded.push({ target: `${c.target}[decomment]`, value: collapsed });
      }
      // Also test direct removal without space for UN/**/ION -> UNION bypasses.
      const stripped = c.value.replace(/\/\*[\s\S]*?\*\//g, '');
      if (stripped !== c.value && stripped !== collapsed) {
        expanded.push({ target: `${c.target}[decomment]`, value: stripped });
      }
    }
  }
  return expanded;
}

const SKIP_SQLI_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'authorization',
  'content-type',
  'content-length',
  'host',
  'origin',
  'connection',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'cache-control',
  'pragma',
  'upgrade-insecure-requests',
  'if-none-match',
  'if-modified-since',
  'date',
]);

interface SqliSignature {
  id: string;
  pattern: RegExp;
  severity: 'medium' | 'high' | 'critical';
  message: string;
}

const SQLI_SIGNATURES: SqliSignature[] = [
  {
    id: 'sqli.union_select',
    pattern: /\bunion\s+(?:all\s+|distinct\s+)?select\b/i,
    severity: 'critical',
    message: 'SQL UNION SELECT injection attempt detected',
  },
  {
    id: 'sqli.tautology',
    pattern:
      /(?:['"]\s*(?:or|and)\s+(?:['"]?\d+['"]?\s*=\s*['"]?\d+['"]?|['"]([a-z0-9_]+)['"]\s*=\s*['"]\1['"]|true\b|false\b|1\s+like\s+1|not\s+0\b))|(?:\b(?:or|and)\s+(\d+)\s*=\s*\2(?:\s*(?:--|\#|\/\*|&|$)))|(?:\b(?:or|and)\s+['"]([a-z0-9_]+)['"]\s*=\s*['"]\3['"])/i,
    severity: 'critical',
    message: 'SQL boolean tautology injection attempt detected',
  },
  {
    id: 'sqli.stacked_query',
    pattern:
      /;\s*(?:drop\s+(?:table|database|schema|view|index|procedure|function)|delete\s+from\s+[a-z_`"\[]+|truncate\s+(?:table\s+)?[a-z_`"\[]+|alter\s+(?:table|database|user)|insert\s+into\s+[a-z_`"\[]+|update\s+[a-z_`"\[]+\s+set\b|create\s+(?:table|database|user|function|procedure)|grant\s+(?:all|select|insert|update|delete)\b|exec(?:ute)?\s+(?:xp_|sp_|@|\(|['"]))\b/i,
    severity: 'critical',
    message: 'SQL stacked query injection attempt detected',
  },
  {
    id: 'sqli.time_based',
    pattern:
      /\b(?:pg_sleep|sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+['"]\d{1,2}:\d{1,2}|\bdbms_pipe\.receive_message\s*\(/i,
    severity: 'critical',
    message: 'Time-based blind SQL injection attempt detected',
  },
  {
    id: 'sqli.metadata_enum',
    pattern:
      /\b(?:information_schema\.(?:tables|columns|schemata|routines|views)|sqlite_master|pg_catalog\.pg_|sys\.(?:tables|columns|objects|sysobjects)|xp_cmdshell|load_file\s*\(|into\s+(?:out|dump)file\s+['"])/i,
    severity: 'critical',
    message: 'SQL metadata enumeration or file-access attempt detected',
  },
  {
    id: 'sqli.error_based',
    pattern:
      /\b(?:extractvalue|updatexml)\s*\([^)]*concat\s*\(|\bfloor\s*\(\s*rand\s*\(\s*0?\s*\)\s*\*\s*2\s*\)|\bchar\s*\(\s*(?:\d{2,3}\s*,\s*){3,}\d{2,3}\s*\)|\bconcat(?:_ws)?\s*\([^)]{0,80}(?:version|user|database)\s*\(\s*\)/i,
    severity: 'high',
    message: 'Error-based or obfuscated SQL injection attempt detected',
  },
  {
    id: 'sqli.comment_termination',
    pattern:
      /(?:\b(?:admin|root|user|test|guest|\d+)['"]\s*(?:--|#|\/\*)|(?:^|[=?&\s])['"]\s*(?:--[\s\-]*$|#|\/\*!\d*)|['"]\s*;\s*--)/i,
    severity: 'high',
    message: 'SQL comment termination injection attempt detected',
  },
  {
    id: 'sqli.select_from_injection',
    pattern:
      /\bselect\s+(?:@@version|version\s*\(\)|user\s*\(\)|current_user|database\s*\(\)|sqlite_version\s*\(\)|chr\s*\(\d+\))|(?:['";)]\s*select\s+(?:distinct\s+|top\s+\d+\s+|\*|[a-z0-9_.,`"\s]{1,40})\s+from\s+[a-z_`"\[]+)/i,
    severity: 'high',
    message: 'SQL SELECT probe injection attempt detected',
  },
  {
    id: 'sqli.having_order_probe',
    pattern: /(?:['"]\s*(?:having|group\s+by|order\s+by)\s+\d+(?:\s*(?:--|\#|\/\*|$)))|(?:\b1\s+order\s+by\s+\d+\s*(?:--|\#|\/\*))/i,
    severity: 'high',
    message: 'SQL ORDER BY / HAVING column enumeration detected',
  },
  {
    id: 'sqli.hex_keyword',
    pattern: /\b(?:union|select|where|concat|char|having)\b[\s\S]{0,40}\b0x(?:[0-9a-f]{2}){4,}\b/i,
    severity: 'high',
    message: 'SQL hex-encoded keyword injection detected',
  },
];

const HEX_LITERAL_RE = /\b0x([0-9a-f]{8,256})\b/gi;
const SQL_KEYWORD_IN_HEX_RE = /\b(?:select|union|from|where|drop|sleep|passwd|admin|information_schema)\b/i;

function checkDecodedHexSql(candidates: InspectionCandidate[], maxExcerptLen: number): RuleMatch | null {
  for (const c of candidates) {
    if (!c.value.includes('0x') && !c.value.includes('0X')) continue;
    HEX_LITERAL_RE.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = HEX_LITERAL_RE.exec(c.value)) !== null) {
      const hex = m[1]!;
      if (hex.length % 2 !== 0) continue;
      const decoded = Buffer.from(hex, 'hex').toString('utf8');
      if (SQL_KEYWORD_IN_HEX_RE.test(decoded)) {
        return {
          ruleId: 'sqli.hex_decoded',
          category: 'sqli',
          severity: 'high',
          action: 'block',
          target: c.target,
          excerpt: extractExcerpt(`${c.value} [hex=>${decoded}]`, m.index, m[0].length, maxExcerptLen),
          message: 'Hex-encoded SQL payload detected',
          statusCode: 403,
        };
      }
    }
  }
  return null;
}

export const sqliRule: WafRule = {
  id: 'sqli',
  name: 'SQL Injection',
  category: 'sqli',
  flag: 'sqli',
  check(ctx, config) {
    const baseCandidates = getTextCandidates(ctx, {
      includeHeaders: true,
      headerSkip: SKIP_SQLI_HEADERS,
    });
    const candidates = withCollapsedComments(baseCandidates);
    const maxLen = config.inspect.maxExcerptLength;

    for (const sig of SQLI_SIGNATURES) {
      for (const candidate of candidates) {
        const match = sig.pattern.exec(candidate.value);
        if (match) {
          return {
            ruleId: sig.id,
            category: 'sqli',
            severity: sig.severity,
            action: 'block',
            target: candidate.target,
            excerpt: extractExcerpt(candidate.value, match.index, match[0].length, maxLen),
            message: sig.message,
            statusCode: 403,
          };
        }
      }
    }

    return checkDecodedHexSql(candidates, maxLen);
  },
};
