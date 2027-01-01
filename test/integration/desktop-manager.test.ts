import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { loadConfigFromFile } from '../../src/config/loader.js';
import { AegisProcessManager } from '../../desktop/src/process-manager.js';
import {
  DEFAULT_SETTINGS,
  loadSettings,
  saveSettings,
  writeManagedConfig,
} from '../../desktop/src/settings.js';

describe('Aegis desktop wrapper backend', () => {
  it('persists, normalizes, and generates valid Aegis managed configs', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-desktop-cfg-'));
    try {
      const settingsPath = path.join(dir, 'settings.json');
      expect(loadSettings(settingsPath)).toEqual(DEFAULT_SETTINGS);

      const saved = saveSettings(settingsPath, {
        ...DEFAULT_SETTINGS,
        configMode: 'quick',
        upstreamUrl: 'http://127.0.0.1:4567',
        listenPort: 18085,
        securityMode: 'monitor',
        adminApiKey: 'desktop-test-key',
      });
      expect(loadSettings(settingsPath)).toEqual(saved);

      const { configPath } = writeManagedConfig(dir, saved);
      const parsed = loadConfigFromFile(configPath, {});
      expect(parsed.server.port).toBe(18085);
      expect(parsed.security.mode).toBe('monitor');
      expect(parsed.upstreams.app?.url).toBe('http://127.0.0.1:4567');
      expect(parsed.admin.auth.enabled).toBe(true);
      expect(parsed.admin.auth.apiKeys).toEqual(['desktop-test-key']);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('starts Aegis in demo mode, fires sample traffic & attacks, reloads config, and stops cleanly', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'aegis-desktop-pm-'));
    const cliPath = path.resolve('dist/cli.js');
    const manager = new AegisProcessManager({
      aegisCliPath: cliPath,
      dataDir: dir,
      nodeExecutable: process.execPath,
      useElectronAsNode: false,
    });

    try {
      const started = await manager.start({
        ...DEFAULT_SETTINGS,
        configMode: 'demo',
        listenPort: 18181,
        demoWebPort: 18182,
        demoApiPort: 18183,
      });
      expect(started.state).toBe('running');
      expect(started.demoActive).toBe(true);
      expect(started.dashboardUrl).toBe('http://127.0.0.1:18181/_aegis/dashboard');

      const sample = await manager.fireSampleTraffic();
      expect(sample.ok).toBe(true);
      expect(sample.results.some((r) => r.includes('Clean GET / -> HTTP 200'))).toBe(true);
      expect(sample.results.some((r) => r.includes('SQLi probe -> HTTP 403'))).toBe(true);
      expect(sample.results.some((r) => r.includes('XSS probe -> HTTP 403'))).toBe(true);
      expect(sample.results.some((r) => r.includes('SSRF metadata probe -> HTTP 403'))).toBe(true);

      const reloaded = await manager.reloadConfig();
      expect(reloaded.ok).toBe(true);
      expect(manager.getLogs().length).toBeGreaterThan(5);
    } finally {
      const stopped = await manager.stop();
      expect(stopped.state).toBe('stopped');
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
