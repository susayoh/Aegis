import { getTextCandidates, matchRegexCandidates, type WafRule } from './types.js';

const SKIP_TRAVERSAL_HEADERS = new Set([
  'accept',
  'accept-encoding',
  'accept-language',
  'authorization',
  'content-type',
  'content-length',
  'host',
  'connection',
  'user-agent',
  'cache-control',
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-site',
  'sec-fetch-mode',
  'sec-fetch-dest',
  'date',
]);

// Matches ../, ..\, ....//, /.., \.., and standalone .. while ignoring prose ellipsis ("wait...").
const DOTDOT_RE = /(?:^|[\\/=:'"\s])\.{2,}[\\/]|[\\/]\.{2,}(?:$|[?#&;"'\s])|^\.{2,}$/;

// High-confidence sensitive OS / credential file paths.
const SENSITIVE_FILE_RE =
  /(?:^|[\\/\s'"=])(?:etc[\\/](?:passwd|shadow|group|hosts|sudoers|issue|resolv\.conf|ssh[\\/](?:sshd_config|ssh_config))|proc[\\/](?:self|environ|cmdline|version|[0-9]+[\\/](?:environ|cmdline|maps))|var[\\/]log[\\/](?:auth\.log|syslog|secure|nginx[\\/]|apache2?[\\/])|windows[\\/](?:system32|syswow64|win\.ini|repair[\\/]sam)|(?:^|[\\/])(?:win\.ini|boot\.ini)|\.ssh[\\/](?:id_rsa|id_ed25519|id_dsa|authorized_keys)|\.aws[\\/]credentials)/i;

// Windows drive-letter local file inclusion (e.g. C:\Windows\... or file=C:/boot.ini).
const WINDOWS_DRIVE_RE = /(?:^|[=?&\s'"])[a-z]:[\\/](?:windows|winnt|system32|syswow64|inetpub|boot\.ini|etc)[\\/]?/i;

export const pathTraversalRule: WafRule = {
  id: 'path_traversal',
  name: 'Path Traversal',
  category: 'path_traversal',
  flag: 'pathTraversal',
  check(ctx, config) {
    const candidates = getTextCandidates(ctx, {
      includeHeaders: true,
      headerSkip: SKIP_TRAVERSAL_HEADERS,
    });
    const maxLen = config.inspect.maxExcerptLength;

    const dotdot = matchRegexCandidates(
      candidates,
      DOTDOT_RE,
      {
        ruleId: 'path_traversal.dotdot',
        category: 'path_traversal',
        severity: 'high',
        message: 'Directory traversal sequence detected',
      },
      maxLen,
    );
    if (dotdot) return dotdot;

    const sensitive = matchRegexCandidates(
      candidates,
      SENSITIVE_FILE_RE,
      {
        ruleId: 'path_traversal.sensitive_file',
        category: 'path_traversal',
        severity: 'critical',
        message: 'Attempt to access sensitive operating system file detected',
      },
      maxLen,
    );
    if (sensitive) return sensitive;

    return matchRegexCandidates(
      candidates,
      WINDOWS_DRIVE_RE,
      {
        ruleId: 'path_traversal.windows_path',
        category: 'path_traversal',
        severity: 'high',
        message: 'Windows absolute filesystem path injection detected',
      },
      maxLen,
    );
  },
};
