import { getTextCandidates, matchRegexCandidates, type WafRule } from './types.js';

const SKIP_XSS_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'authorization',
  'content-type',
  'content-length',
  'host',
  'connection',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'cache-control',
  'pragma',
  'if-none-match',
  'if-modified-since',
  'date',
]);

const XSS_PATTERNS: Array<{
  id: string;
  pattern: RegExp;
  severity: 'medium' | 'high' | 'critical';
  message: string;
}> = [
  {
    id: 'xss.script_tag',
    pattern: /<\s*\/?\s*script\b[^>]*>|<\s*script\s*$/i,
    severity: 'critical',
    message: 'XSS <script> tag detected',
  },
  {
    id: 'xss.dangerous_tag',
    pattern: /<\s*(?:iframe|object|embed|applet|base\s+href|meta\s+http-equiv\s*=\s*['"]?refresh)\b[^>]*>/i,
    severity: 'high',
    message: 'XSS dangerous HTML element detected',
  },
  {
    id: 'xss.svg_math_tag',
    pattern: /<\s*(?:svg|math|body|img|video|audio|source|details|marquee|input|form|textarea|select|button|a)\b[^>]*(?:\bon[a-z]+\s*=|srcdoc\s*=|(?:src|href|xlink:href|action|formaction|poster|data)\s*=\s*['"]?\s*(?:javascript|vbscript|data\s*:\s*(?:text\/html|image\/svg\+xml)))/i,
    severity: 'critical',
    message: 'XSS active HTML tag with event handler or script URI detected',
  },
  {
    id: 'xss.event_handler',
    pattern: /(?:[<"'\s;/]|^)\bon(?:error|load|click|dblclick|mouseover|mouseout|mouseenter|mouseleave|mousedown|mouseup|focus|blur|change|submit|input|keydown|keyup|keypress|animationstart|animationend|transitionend|toggle|beforetoggle|pointerover|pointerenter|contextmenu|copy|cut|paste|drag|drop|wheel)\s*=\s*['"]?\s*[a-zA-Z_$][a-zA-Z0-9_$.]*\s*(?:\(|=|`)/i,
    severity: 'high',
    message: 'XSS inline DOM event handler detected',
  },
  {
    id: 'xss.javascript_uri',
    pattern: /\b(?:javascript|vbscript)\s*:\s*(?:\/\/|\/\*|void\s*\(|alert\s*\(|confirm\s*\(|prompt\s*\(|eval\s*\(|fetch\s*\(|document\.|window\.|location\.|[a-z_$][\w$]*\s*\(|%[0-9a-f]{2}|['"`])/i,
    severity: 'critical',
    message: 'XSS executable javascript:/vbscript: URI detected',
  },
  {
    id: 'xss.data_html_uri',
    pattern: /\bdata\s*:\s*(?:text\/html|application\/xhtml\+xml|image\/svg\+xml)\s*(?:;|,)/i,
    severity: 'high',
    message: 'XSS executable data: URI detected',
  },
  {
    id: 'xss.dom_sink',
    pattern: /\b(?:document\.(?:cookie|domain|write|writeln)\b|window\.location\s*=|\.innerHTML\s*=|\.outerHTML\s*=|eval\s*\(\s*(?:atob|decodeURIComponent|unescape|String\.fromCharCode|['"`])|String\.fromCharCode\s*\(\s*\d)/i,
    severity: 'high',
    message: 'XSS DOM manipulation sink or obfuscation payload detected',
  },
  {
    id: 'xss.expression_style',
    pattern: /\bstyle\s*=\s*['"]?[^'">]*\bexpression\s*\(|url\s*\(\s*['"]?\s*javascript\s*:/i,
    severity: 'high',
    message: 'XSS CSS expression or script URL detected',
  },
];

export const xssRule: WafRule = {
  id: 'xss',
  name: 'Cross-Site Scripting (XSS)',
  category: 'xss',
  flag: 'xss',
  check(ctx, config) {
    const candidates = getTextCandidates(ctx, {
      includeHeaders: true,
      headerSkip: SKIP_XSS_HEADERS,
    });
    const maxLen = config.inspect.maxExcerptLength;

    for (const sig of XSS_PATTERNS) {
      const match = matchRegexCandidates(
        candidates,
        sig.pattern,
        {
          ruleId: sig.id,
          category: 'xss',
          severity: sig.severity,
          message: sig.message,
        },
        maxLen,
      );
      if (match) return match;
    }

    return null;
  },
};
