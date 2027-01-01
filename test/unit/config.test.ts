import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  applyEnvOverrides,
  ConfigError,
  ConfigManager,
  loadConfigFromFile,
  loadConfigFromObject,
} from '../../src/config/index.js';

const BASE = {
  upstreams: { app: { url: 'http://127.0.0.1:3000' } },
  routes: [{ name: 'default', pathPrefix: '/', upstream: 'app' }],
};

describe('config loader & validation', () => {
  it('applies sensible defaults for minimal config', () => {
    const cfg = loadConfigFromObject(BASE, {});
    expect(cfg.server.port).toBe(8080);
    expect(cfg.security.mode).toBe('enforce');
    expect(cfg.security.rules.sqli).toBe(true);
    expect(cfg.security.bans.durationsSec).toEqual([60, 300, 1800, 86400]);
    expect(cfg.admin.prefix).toBe('/_aegis');
    expect(cfg.hotReload.enabled).toBe(true);
  });

  it('applies AEGIS_* environment overrides cleanly', () => {
    const overridden = applyEnvOverrides(BASE, {
      AEGIS_HOST: '127.0.0.1',
      AEGIS_PORT: '9090',
      AEGIS_UPSTREAM_URL: 'http://127.0.0.1:4567',
      AEGIS_MODE: 'monitor',
      AEGIS_TRUST_PROXY: 'true',
      AEGIS_TRUSTED_PROXIES: '10.0.0.0/8, 127.0.0.1/32',
      AEGIS_IP_DENYLIST: '203.0.113.5',
      AEGIS_ADMIN_API_KEY: 'super-secret-key',
      AEGIS_LOG_LEVEL: 'debug',
      AEGIS_HOT_RELOAD: 'false',
    });
    const cfg = loadConfigFromObject(overridden, {});
    expect(cfg.server.host).toBe('127.0.0.1');
    expect(cfg.server.port).toBe(9090);
    expect(cfg.upstreams.app?.url).toBe('http://127.0.0.1:4567');
    expect(cfg.security.mode).toBe('monitor');
    expect(cfg.server.trustProxy).toBe(true);
    expect(cfg.server.trustedProxies).toEqual(['10.0.0.0/8', '127.0.0.1/32']);
    expect(cfg.security.ipFilter.denylist).toEqual(['203.0.113.5']);
    expect(cfg.admin.auth.enabled).toBe(true);
    expect(cfg.admin.auth.apiKeys).toEqual(['super-secret-key']);
    expect(cfg.logging.level).toBe('debug');
    expect(cfg.hotReload.enabled).toBe(false);
  });

  it('loads JSON and YAML config files and rejects invalid configs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-cfg-'));
    try {
      const jsonPath = path.join(dir, 'aegis.json');
      fs.writeFileSync(jsonPath, JSON.stringify(BASE));
      expect(loadConfigFromFile(jsonPath, {}).routes[0]?.upstream).toBe('app');

      const yamlPath = path.join(dir, 'aegis.yaml');
      fs.writeFileSync(
        yamlPath,
        'upstreams:\n  api:\n    url: http://127.0.0.1:4000\nroutes:\n  - name: api\n    pathPrefix: /api\n    upstream: api\n',
      );
      expect(loadConfigFromFile(yamlPath, {}).upstreams.api?.url).toBe('http://127.0.0.1:4000');

      const badPath = path.join(dir, 'bad.toml');
      fs.writeFileSync(badPath, '[server]\nport = 8080\n');
      expect(() => loadConfigFromFile(badPath, {})).toThrow(ConfigError);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects dangling upstream references, bad CIDRs, and empty admin auth', () => {
    expect(() =>
      loadConfigFromObject({
        upstreams: { a: { url: 'http://127.0.0.1:3000' } },
        routes: [{ name: 'r', pathPrefix: '/', upstream: 'missing' }],
      }),
    ).toThrow(ConfigError);

    expect(() =>
      loadConfigFromObject({
        ...BASE,
        security: { ipFilter: { denylist: ['999.0.0.1/24'] } },
      }),
    ).toThrow(ConfigError);

    expect(() =>
      loadConfigFromObject({
        ...BASE,
        admin: { auth: { enabled: true, mode: 'apiKey', apiKeys: [] } },
      }),
    ).toThrow(ConfigError);
  });

  it('hot-reloads valid config and preserves previous config on invalid reload', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-reload-'));
    try {
      const cfgPath = path.join(dir, 'aegis.json');
      fs.writeFileSync(cfgPath, JSON.stringify({ ...BASE, security: { mode: 'enforce' } }));
      const manager = ConfigManager.fromFile(cfgPath, {});
      expect(manager.config.security.mode).toBe('enforce');

      fs.writeFileSync(cfgPath, JSON.stringify({ ...BASE, security: { mode: 'monitor' } }));
      expect(manager.reload()).toBe(true);
      expect(manager.config.security.mode).toBe('monitor');
      expect(manager.getStatus().version).toBe(2);

      let reloadErrorFired = false;
      manager.on('reloadError', () => {
        reloadErrorFired = true;
      });
      fs.writeFileSync(cfgPath, '{ invalid json');
      expect(manager.reload()).toBe(false);
      expect(reloadErrorFired).toBe(true);
      expect(manager.config.security.mode).toBe('monitor');
      expect(manager.getStatus().reloadErrorCount).toBe(1);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
