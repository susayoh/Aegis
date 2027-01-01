import { describe, expect, it } from 'vitest';
import { loadConfigFromObject } from '../../src/config/loader.js';
import { WafEngine } from '../../src/security/rules/index.js';

const CFG = loadConfigFromObject({
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'app', pathPrefix: '/', upstream: 'app' }],
  security: {
    customRules: [
      {
        id: 'custom.block_secret_flag',
        description: 'Block legacy secret flag',
        category: 'custom',
        severity: 'medium',
        target: 'query',
        pattern: 'debug_backdoor=1',
        action: 'block',
      },
    ],
  },
}).security;

function inspect(rawUrl: string, userAgent = 'Mozilla/5.0 TestBrowser') {
  const headers = { host: 'app.example.com', 'user-agent': userAgent };
  return new WafEngine(CFG).inspect({
    method: 'GET',
    rawUrl,
    headers,
    rawHeaders: Object.entries(headers).flat(),
    clientIp: '198.51.100.17',
    bodyText: null,
    config: CFG,
  });
}

describe('Bot, scanner, honeypot & custom rules', () => {
  it('blocks known scanner user-agents', () => {
    for (const ua of ['sqlmap/1.8', 'Mozilla/5.0 Nikto/2.1.6', 'nuclei - Open-source project', 'Gobuster/3.6', 'WPScan v3.8']) {
      const res = inspect('/', ua);
      expect(res.blocked).toBe(true);
      expect(res.primaryMatch?.ruleId).toBe('bot.scanner_ua');
    }
  });

  it('allows standard curl and browser user-agents', () => {
    expect(inspect('/', 'curl/8.6.0').blocked).toBe(false);
    expect(inspect('/', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64)').blocked).toBe(false);
  });

  it('blocks suspicious probe paths', () => {
    for (const p of ['/.env', '/.git/config', '/wp-admin', '/wp-login.php', '/phpmyadmin/', '/.aws/credentials', '/web.config']) {
      const res = inspect(p);
      expect(res.blocked).toBe(true);
      expect(res.primaryMatch?.ruleId).toBe('bot.probe_path');
    }
  });

  it('flags honeypot trap routes for instant ban', () => {
    for (const trap of ['/__aegis_trap', '/wp-admin/install.php', '/.env.secret']) {
      const res = inspect(trap);
      expect(res.blocked).toBe(true);
      expect(res.honeypot).toBe(true);
      expect(res.primaryMatch?.ruleId).toBe('bot.honeypot');
    }
  });

  it('evaluates custom user-defined regex rules', () => {
    const res = inspect('/api/info?debug_backdoor=1');
    expect(res.blocked).toBe(true);
    expect(res.primaryMatch?.ruleId).toBe('custom.block_secret_flag');
  });
});
