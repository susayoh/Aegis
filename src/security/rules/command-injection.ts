import { getTextCandidates, matchRegexCandidates, type WafRule } from './types.js';

const SKIP_CMD_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'authorization',
  'content-type',
  'content-length',
  'host',
  'origin',
  'connection',
  'cache-control',
  'pragma',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'if-none-match',
  'if-modified-since',
  'date',
  'user-agent',
]);

const OS_COMMANDS =
  '(?:cat|ls|dir|whoami|id|uname|pwd|hostname|nc|ncat|netcat|bash|sh|zsh|dash|ksh|curl|wget|python[23]?|perl|ruby|php|gcc|chmod|chown|rm|mv|cp|kill|pkill|ps|env|printenv|ifconfig|ipconfig|netstat|ss|ping|nslookup|dig|traceroute|telnet|socat|awk|sed|grep|xargs|base64|xxd|dd|tar|sleep|echo|type)';

const CMD_PATTERNS: Array<{
  id: string;
  pattern: RegExp;
  severity: 'high' | 'critical';
  message: string;
}> = [
  {
    id: 'cmd.shell_separator',
    pattern: new RegExp(
      `(?:;|\\|\\||&&|\\|)\\s*(?:\\$\\{IFS\\}|\\s)*(?:/(?:usr/)?(?:s?bin)/)?${OS_COMMANDS}(?:\\s+(?:-[a-zA-Z]|/|\\$|['"a-zA-Z0-9._\\-\\\\])|\\s*(?:$|;|\\||&|>|<))`,
      'i',
    ),
    severity: 'critical',
    message: 'OS command separator injection detected',
  },
  {
    id: 'cmd.newline_exec',
    pattern: /\r?\n\s*(?:\/(?:usr\/)?(?:s?bin)\/[a-z0-9_]+|(?:cat|curl|wget|nc|ncat|bash|sh|whoami|uname|id|chmod)\s+(?:-[a-zA-Z]|\/|https?:\/\/))/i,
    severity: 'critical',
    message: 'Newline-delimited OS command injection detected',
  },
  {
    id: 'cmd.subshell',
    pattern: new RegExp(
      `\\$\\(\\s*(?:/(?:usr/)?(?:s?bin)/)?${OS_COMMANDS}\\b[^)]*\\)`,
      'i',
    ),
    severity: 'critical',
    message: 'Shell command substitution $(...) detected',
  },
  {
    id: 'cmd.backtick',
    pattern: new RegExp(
      `\`\\s*(?:/(?:usr/)?(?:s?bin)/)?(?:cat|ls|dir|whoami|id|uname|pwd|hostname|nc|ncat|bash|sh|curl|wget|python[23]?|perl|ruby|php|sleep|env|printenv|ping|nslookup)\\b(?:\\s+[^\`]{0,120})?\s*\``,
      'i',
    ),
    severity: 'critical',
    message: 'Backtick command substitution detected',
  },
  {
    id: 'cmd.binary_path',
    pattern:
      /(?:^|[\s;|&"'`(=:,])\/(?:bin|usr\/bin|sbin|usr\/sbin)\/(?:sh|bash|zsh|dash|ksh|csh|nc|ncat|netcat|curl|wget|python[23]?|perl|ruby|php|whoami|id|cat|chmod)\b/i,
    severity: 'high',
    message: 'Reference to sensitive Unix command binary path detected',
  },
  {
    id: 'cmd.ifs_bypass',
    pattern: /\$\{IFS\}/,
    severity: 'critical',
    message: 'Shell ${IFS} whitespace evasion pattern detected',
  },
  {
    id: 'cmd.powershell_or_cmd',
    pattern:
      /\b(?:powershell(?:\.exe)?\s+(?:-[a-z]+\s+)*(?:-enc|-encodedcommand|-e\s+[A-Za-z0-9+/=]{8,}|-command|-c\s|iex|invoke-expression)|invoke-expression\s*\(|invoke-webrequest\s+|new-object\s+net\.webclient|cmd(?:\.exe)?\s+\/c\b)/i,
    severity: 'critical',
    message: 'Windows shell / PowerShell command injection detected',
  },
  {
    id: 'cmd.reverse_shell',
    pattern: /\/dev\/tcp\/[0-9a-z.\-]+\/\d{1,5}|\bnc(?:at)?\s+(?:-[a-z]*e\b|\d{1,3}(?:\.\d{1,3}){3}\s+\d{1,5})/i,
    severity: 'critical',
    message: 'Reverse shell payload detected',
  },
];

export const commandInjectionRule: WafRule = {
  id: 'command_injection',
  name: 'Command Injection',
  category: 'command_injection',
  flag: 'commandInjection',
  check(ctx, config) {
    const candidates = getTextCandidates(ctx, {
      includeHeaders: true,
      headerSkip: SKIP_CMD_HEADERS,
    });
    const maxLen = config.inspect.maxExcerptLength;

    for (const sig of CMD_PATTERNS) {
      const match = matchRegexCandidates(
        candidates,
        sig.pattern,
        {
          ruleId: sig.id,
          category: 'command_injection',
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
