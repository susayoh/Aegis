import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import path from 'node:path';
import type { AegisConfig } from './schema.js';
import { loadConfigFromFile } from './loader.js';

export interface ConfigManagerEvents {
  reload: [newConfig: AegisConfig, oldConfig: AegisConfig, version: number];
  reloadError: [error: Error];
}

export interface ConfigStatus {
  filePath: string | null;
  version: number;
  reloadCount: number;
  reloadErrorCount: number;
  lastReloadedAt: string | null;
  lastError: string | null;
  watching: boolean;
}

export class ConfigManager extends EventEmitter<ConfigManagerEvents> {
  private currentConfig: AegisConfig;
  private readonly filePath: string | null;
  private readonly env: NodeJS.ProcessEnv;
  private watcher: fs.FSWatcher | null = null;
  private debounceTimer: NodeJS.Timeout | null = null;
  private sighupHandler: (() => void) | null = null;
  private version = 1;
  private reloadCount = 0;
  private reloadErrorCount = 0;
  private lastReloadedAt: string | null = null;
  private lastError: string | null = null;

  constructor(initialConfig: AegisConfig, filePath: string | null = null, env: NodeJS.ProcessEnv = process.env) {
    super();
    this.currentConfig = initialConfig;
    this.filePath = filePath ? path.resolve(filePath) : null;
    this.env = env;
  }

  public static fromFile(filePath: string, env: NodeJS.ProcessEnv = process.env): ConfigManager {
    const config = loadConfigFromFile(filePath, env);
    return new ConfigManager(config, filePath, env);
  }

  public get config(): AegisConfig {
    return this.currentConfig;
  }

  public getStatus(): ConfigStatus {
    return {
      filePath: this.filePath,
      version: this.version,
      reloadCount: this.reloadCount,
      reloadErrorCount: this.reloadErrorCount,
      lastReloadedAt: this.lastReloadedAt,
      lastError: this.lastError,
      watching: this.watcher !== null,
    };
  }

  public startWatching(): void {
    if (!this.filePath || !this.currentConfig.hotReload.enabled || this.watcher) {
      return;
    }

    const dir = path.dirname(this.filePath);
    const targetName = path.basename(this.filePath);

    try {
      this.watcher = fs.watch(dir, { persistent: false }, (_eventType, filename) => {
        if (!filename) {
          this.scheduleReload();
          return;
        }
        const changed = filename.toString();
        if (changed === targetName) {
          this.scheduleReload();
        }
      });
      this.watcher.on('error', (err) => {
        this.recordError(err);
      });
    } catch (err) {
      this.recordError(err as Error);
    }

    if (this.currentConfig.hotReload.watchSignals && process.platform !== 'win32' && !this.sighupHandler) {
      this.sighupHandler = () => {
        this.reload();
      };
      process.on('SIGHUP', this.sighupHandler);
    }
  }

  public stopWatching(): void {
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
      this.debounceTimer = null;
    }
    if (this.watcher) {
      this.watcher.close();
      this.watcher = null;
    }
    if (this.sighupHandler) {
      process.off('SIGHUP', this.sighupHandler);
      this.sighupHandler = null;
    }
  }

  public scheduleReload(): void {
    if (this.debounceTimer) {
      clearTimeout(this.debounceTimer);
    }
    this.debounceTimer = setTimeout(() => {
      this.debounceTimer = null;
      this.reload();
    }, this.currentConfig.hotReload.debounceMs);
    this.debounceTimer.unref?.();
  }

  public reload(): boolean {
    if (!this.filePath) {
      return false;
    }

    try {
      const next = loadConfigFromFile(this.filePath, this.env);
      const prev = this.currentConfig;
      this.currentConfig = next;
      this.version += 1;
      this.reloadCount += 1;
      this.lastReloadedAt = new Date().toISOString();
      this.lastError = null;
      this.emit('reload', next, prev, this.version);
      return true;
    } catch (err) {
      this.recordError(err as Error);
      return false;
    }
  }

  public updateConfig(next: AegisConfig): void {
    const prev = this.currentConfig;
    this.currentConfig = next;
    this.version += 1;
    this.reloadCount += 1;
    this.lastReloadedAt = new Date().toISOString();
    this.lastError = null;
    this.emit('reload', next, prev, this.version);
  }

  private recordError(err: Error): void {
    this.reloadErrorCount += 1;
    this.lastError = err.message;
    this.emit('reloadError', err);
  }
}
