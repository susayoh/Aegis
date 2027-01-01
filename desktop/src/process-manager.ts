import { spawn, type ChildProcess } from 'node:child_process';
import { EventEmitter } from 'node:events';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import type { AddressInfo } from 'node:net';
import { writeManagedConfig, type DesktopSettings } from './settings';

export type ProxyState = 'stopped' | 'starting' | 'running' | 'error';

export interface ProcessLogLine {
  timestamp: string;
  source: 'aegis' | 'demo' | 'desktop';
  stream: 'stdout' | 'stderr' | 'info';
  text: string;
}

export interface ProcessStatus {
  state: ProxyState;
  pid: number | null;
  url: string | null;
  dashboardUrl: string | null;
  configPath: string | null;
  logsDir: string;
  configMode: DesktopSettings['configMode'];
  securityMode: DesktopSettings['securityMode'];
  lastError: string | null;
  demoActive: boolean;
}

export interface ProcessManagerOptions {
  aegisCliPath: string;
  dataDir: string;
  nodeExecutable?: string;
  useElectronAsNode?: boolean;
  maxLogLines?: number;
}

function createDemoServer(name: string, port: number): Promise<http.Server> {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      res.setHeader('Server', `DemoUpstream/1.0 (${name})`);
      res.setHeader('X-Powered-By', 'Aegis-Demo');

      if ((req.url ?? '/').startsWith('/health')) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, upstream: name }));
        return;
      }

      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => {
        if (chunks.length < 16) chunks.push(chunk);
      });
      req.on('end', () => {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            upstream: name,
            method: req.method,
            url: req.url,
            requestId: req.headers['x-request-id'] ?? null,
            forwardedFor: req.headers['x-forwarded-for'] ?? null,
            receivedBody: Buffer.concat(chunks).toString('utf8').slice(0, 200),
          }),
        );
      });
    });

    server.once('error', reject);
    server.listen(port, '127.0.0.1', () => {
      server.removeListener('error', reject);
      resolve(server);
    });
  });
}

function httpGetStatus(url: string, headers: Record<string, string> = {}, timeoutMs = 1500): Promise<number> {
  return new Promise((resolve) => {
    const req = http.get(url, { headers, timeout: timeoutMs }, (res) => {
      res.resume();
      resolve(res.statusCode ?? 0);
    });
    req.on('timeout', () => {
      req.destroy();
      resolve(0);
    });
    req.on('error', () => resolve(0));
  });
}

function httpRequestJson(
  url: string,
  method: 'GET' | 'POST' | 'DELETE',
  headers: Record<string, string> = {},
  timeoutMs = 2000,
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(url);
    const req = http.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 80,
        path: `${parsed.pathname}${parsed.search}`,
        method,
        headers,
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }),
        );
      },
    );
    req.on('timeout', () => req.destroy(new Error('Request timed out')));
    req.on('error', reject);
    req.end();
  });
}

function httpPost(url: string, headers: Record<string, string> = {}, timeoutMs = 2000): Promise<{ status: number; body: string }> {
  return httpRequestJson(url, 'POST', headers, timeoutMs);
}

export class AegisProcessManager extends EventEmitter {
  private readonly aegisCliPath: string;
  private readonly dataDir: string;
  private readonly logsDir: string;
  private readonly nodeExecutable: string;
  private readonly useElectronAsNode: boolean;
  private readonly maxLogLines: number;

  private child: ChildProcess | null = null;
  private demoWeb: http.Server | null = null;
  private demoApi: http.Server | null = null;
  private state: ProxyState = 'stopped';
  private activeSettings: DesktopSettings | null = null;
  private activeConfigPath: string | null = null;
  private activeBaseUrl: string | null = null;
  private lastError: string | null = null;
  private stopRequested = false;
  private logLines: ProcessLogLine[] = [];
  private attackIpCounter = 10;

  constructor(options: ProcessManagerOptions) {
    super();
    this.aegisCliPath = path.resolve(options.aegisCliPath);
    this.dataDir = path.resolve(options.dataDir);
    this.logsDir = path.join(this.dataDir, 'logs');
    this.nodeExecutable = options.nodeExecutable ?? process.execPath;
    this.useElectronAsNode = options.useElectronAsNode ?? false;
    this.maxLogLines = options.maxLogLines ?? 500;
    fs.mkdirSync(this.logsDir, { recursive: true });
  }

  public getStatus(): ProcessStatus {
    const prefix = this.activeSettings?.adminPrefix ?? '/_aegis';
    return {
      state: this.state,
      pid: this.child?.pid ?? null,
      url: this.activeBaseUrl,
      dashboardUrl: this.activeBaseUrl ? `${this.activeBaseUrl}${prefix}/dashboard` : null,
      configPath: this.activeConfigPath,
      logsDir: this.logsDir,
      configMode: this.activeSettings?.configMode ?? 'demo',
      securityMode: this.activeSettings?.securityMode ?? 'enforce',
      lastError: this.lastError,
      demoActive: this.demoWeb !== null || this.demoApi !== null,
    };
  }

  public getLogs(): ProcessLogLine[] {
    return [...this.logLines];
  }

  public clearLogs(): void {
    this.logLines = [];
  }

  public async start(settings: DesktopSettings): Promise<ProcessStatus> {
    if (this.state === 'running' || this.state === 'starting') {
      await this.stop();
    }

    if (!fs.existsSync(this.aegisCliPath)) {
      this.setError(`Aegis runtime not found at ${this.aegisCliPath}. Run "npm run build" in the repo root first.`);
      throw new Error(this.lastError!);
    }

    this.stopRequested = false;
    this.activeSettings = settings;
    this.lastError = null;
    this.setState('starting');

    try {
      let configPath: string;
      let targetPort = settings.listenPort;
      let adminPrefix = settings.adminPrefix;

      if (settings.configMode === 'file') {
        if (!settings.configPath || !fs.existsSync(settings.configPath)) {
          throw new Error(`Config file not found: ${settings.configPath || '(none selected)'}`);
        }
        configPath = path.resolve(settings.configPath);
        try {
          const ext = path.extname(configPath).toLowerCase();
          if (ext === '.json') {
            const parsed = JSON.parse(fs.readFileSync(configPath, 'utf8')) as {
              server?: { port?: number };
              admin?: { prefix?: string };
            };
            if (typeof parsed.server?.port === 'number') targetPort = parsed.server.port;
            if (typeof parsed.admin?.prefix === 'string') adminPrefix = parsed.admin.prefix;
          }
        } catch {
          // Validation inside Aegis CLI will report syntax errors cleanly.
        }
      } else {
        if (settings.configMode === 'demo') {
          await this.startDemoUpstreams(settings.demoWebPort, settings.demoApiPort);
        }
        const managed = writeManagedConfig(this.dataDir, settings);
        configPath = managed.configPath;
      }

      this.activeConfigPath = configPath;
      const env: NodeJS.ProcessEnv = { ...process.env };
      if (this.useElectronAsNode) {
        env.ELECTRON_RUN_AS_NODE = '1';
      }
      if (settings.configMode === 'file') {
        env.AEGIS_PORT = String(targetPort);
        if (settings.adminApiKey) {
          env.AEGIS_ADMIN_API_KEY = settings.adminApiKey;
        }
      }

      this.pushLog('desktop', 'info', `Starting Aegis with config: ${configPath}`);
      const child = spawn(this.nodeExecutable, [this.aegisCliPath, 'start', '--config', configPath], {
        env,
        cwd: path.dirname(configPath),
        stdio: ['ignore', 'pipe', 'pipe'],
      });
      this.child = child;

      this.attachStream(child.stdout, 'aegis', 'stdout');
      this.attachStream(child.stderr, 'aegis', 'stderr');

      let exitedEarly = false;
      let earlyExitMsg = '';

      child.once('error', (err) => {
        exitedEarly = true;
        earlyExitMsg = `Failed to spawn Aegis process: ${err.message}`;
        this.pushLog('desktop', 'stderr', earlyExitMsg);
      });

      child.once('exit', (code, signal) => {
        const expected = this.stopRequested;
        this.child = null;
        if (!expected) {
          exitedEarly = true;
          earlyExitMsg = `Aegis exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'})`;
          this.pushLog('desktop', 'stderr', earlyExitMsg);
          void this.stopDemoUpstreams();
          this.setError(earlyExitMsg);
        }
      });

      const baseUrl = `http://127.0.0.1:${targetPort}`;
      const healthUrl = `${baseUrl}${adminPrefix}/health`;

      const ready = await this.waitForHealth(healthUrl, () => exitedEarly, 10000);
      if (!ready) {
        await this.stop();
        const reason = earlyExitMsg || `Timed out waiting for Aegis health endpoint (${healthUrl})`;
        this.setError(reason);
        throw new Error(reason);
      }

      this.activeBaseUrl = baseUrl;
      this.setState('running');
      this.pushLog('desktop', 'info', `Aegis is live at ${baseUrl} (dashboard: ${baseUrl}${adminPrefix}/dashboard)`);
      return this.getStatus();
    } catch (err) {
      await this.stopDemoUpstreams();
      if (this.state !== 'error') {
        this.setError((err as Error).message);
      }
      throw err;
    }
  }

  public async stop(): Promise<ProcessStatus> {
    this.stopRequested = true;
    const child = this.child;
    this.child = null;

    if (child && child.exitCode === null && !child.killed) {
      this.pushLog('desktop', 'info', `Stopping Aegis (PID ${child.pid ?? '?'})...`);
      await new Promise<void>((resolve) => {
        const timer = setTimeout(() => {
          try {
            child.kill('SIGKILL');
          } catch {
            // Process may already be gone.
          }
          resolve();
        }, 4000);
        timer.unref?.();
        child.once('exit', () => {
          clearTimeout(timer);
          resolve();
        });
        try {
          child.kill('SIGTERM');
        } catch {
          clearTimeout(timer);
          resolve();
        }
      });
    }

    await this.stopDemoUpstreams();
    this.activeBaseUrl = null;
    this.setState('stopped');
    this.pushLog('desktop', 'info', 'Aegis stopped.');
    return this.getStatus();
  }

  public async restart(settings: DesktopSettings): Promise<ProcessStatus> {
    await this.stop();
    return this.start(settings);
  }

  public async reloadConfig(): Promise<{ ok: boolean; message: string }> {
    if (this.state !== 'running' || !this.activeBaseUrl || !this.activeSettings) {
      return { ok: false, message: 'Aegis is not running.' };
    }
    const headers: Record<string, string> = {};
    if (this.activeSettings.adminApiKey) {
      headers['X-API-Key'] = this.activeSettings.adminApiKey;
    }
    try {
      const res = await httpPost(`${this.activeBaseUrl}${this.activeSettings.adminPrefix}/api/reload`, headers);
      if (res.status === 200) {
        this.pushLog('desktop', 'info', 'Configuration reloaded via Admin API.');
        return { ok: true, message: 'Configuration reloaded.' };
      }
      return { ok: false, message: `Reload returned HTTP ${res.status}: ${res.body.slice(0, 160)}` };
    } catch (err) {
      return { ok: false, message: `Reload failed: ${(err as Error).message}` };
    }
  }

  public async getOverview(): Promise<unknown | null> {
    return this.adminGet('/api/overview');
  }

  public async getReady(): Promise<unknown | null> {
    return this.adminGet('/ready');
  }

  public async getConfigSummary(): Promise<unknown | null> {
    return this.adminGet('/api/config-summary');
  }

  private async adminGet(subPath: string): Promise<unknown | null> {
    if (this.state !== 'running' || !this.activeBaseUrl || !this.activeSettings) {
      return null;
    }
    const headers: Record<string, string> = {};
    if (this.activeSettings.adminApiKey) {
      headers['X-API-Key'] = this.activeSettings.adminApiKey;
    }
    try {
      const res = await httpRequestJson(
        `${this.activeBaseUrl}${this.activeSettings.adminPrefix}${subPath}`,
        'GET',
        headers,
        1500,
      );
      if (res.status < 200 || res.status >= 504) return null;
      return JSON.parse(res.body) as unknown;
    } catch {
      return null;
    }
  }

  public async banIp(ip: string, durationSec: number, reason: string): Promise<{ ok: boolean; message: string }> {
    if (this.state !== 'running' || !this.activeBaseUrl || !this.activeSettings) {
      return { ok: false, message: 'Aegis is not running.' };
    }
    const payload = JSON.stringify({ ip, durationSec, reason });
    const headers: Record<string, string> = {
      'Content-Type': 'application/json',
      'Content-Length': String(Buffer.byteLength(payload)),
    };
    if (this.activeSettings.adminApiKey) {
      headers['X-API-Key'] = this.activeSettings.adminApiKey;
    }
    try {
      const parsed = new URL(`${this.activeBaseUrl}${this.activeSettings.adminPrefix}/api/bans`);
      const res = await new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = http.request(
          {
            hostname: parsed.hostname,
            port: parsed.port || 80,
            path: parsed.pathname,
            method: 'POST',
            headers,
            timeout: 2000,
          },
          (resp) => {
            const chunks: Buffer[] = [];
            resp.on('data', (c: Buffer) => chunks.push(c));
            resp.on('end', () => resolve({ status: resp.statusCode ?? 0, body: Buffer.concat(chunks).toString('utf8') }));
          },
        );
        req.on('timeout', () => req.destroy(new Error('Request timed out')));
        req.on('error', reject);
        req.write(payload);
        req.end();
      });
      if (res.status === 201 || res.status === 200) {
        this.pushLog('desktop', 'info', `Banned IP ${ip} for ${durationSec}s (${reason})`);
        return { ok: true, message: `Banned ${ip} (${durationSec}s)` };
      }
      return { ok: false, message: `Ban failed: HTTP ${res.status}` };
    } catch (err) {
      return { ok: false, message: `Ban failed: ${(err as Error).message}` };
    }
  }

  public async unbanIp(ip: string): Promise<{ ok: boolean; message: string }> {
    if (this.state !== 'running' || !this.activeBaseUrl || !this.activeSettings) {
      return { ok: false, message: 'Aegis is not running.' };
    }
    const headers: Record<string, string> = {};
    if (this.activeSettings.adminApiKey) {
      headers['X-API-Key'] = this.activeSettings.adminApiKey;
    }
    try {
      const res = await httpRequestJson(
        `${this.activeBaseUrl}${this.activeSettings.adminPrefix}/api/bans/${encodeURIComponent(ip)}`,
        'DELETE',
        headers,
        2000,
      );
      if (res.status === 200) {
        this.pushLog('desktop', 'info', `Unbanned IP ${ip}`);
        return { ok: true, message: `Unbanned ${ip}` };
      }
      return { ok: false, message: `Unban failed: HTTP ${res.status}` };
    } catch (err) {
      return { ok: false, message: `Unban failed: ${(err as Error).message}` };
    }
  }

  public async fireSampleTraffic(): Promise<{ ok: boolean; results: string[] }> {
    if (this.state !== 'running' || !this.activeBaseUrl) {
      return { ok: false, results: ['Aegis is not running.'] };
    }
    const base = this.activeBaseUrl;
    this.attackIpCounter = (this.attackIpCounter % 200) + 10;
    const ip = `198.51.100.${this.attackIpCounter}`;
    const samples = [
      { label: 'Clean GET /', path: '/', ua: 'Mozilla/5.0 AegisDesktop/1.0' },
      { label: 'Clean GET /api/items', path: '/api/items?page=1', ua: 'Mozilla/5.0 AegisDesktop/1.0' },
      { label: 'SQLi probe', path: "/api/search?q=' UNION SELECT password FROM users--", ua: 'Mozilla/5.0' },
      { label: 'XSS probe', path: '/api/search?q=%3Cscript%3Ealert(1)%3C/script%3E', ua: 'Mozilla/5.0' },
      { label: 'Path traversal probe', path: '/%252e%252e%252fetc%252fpasswd', ua: 'Mozilla/5.0' },
      { label: 'Scanner UA (sqlmap)', path: '/', ua: 'sqlmap/1.8' },
      { label: 'SSRF metadata probe', path: '/api/fetch?url=http://169.254.169.254/latest/meta-data/', ua: 'Mozilla/5.0' },
    ];

    const results: string[] = [];
    for (let i = 0; i < samples.length; i++) {
      const sample = samples[i]!;
      const sampleIp = i < 2 ? ip : `198.51.100.${((this.attackIpCounter + i) % 200) + 10}`;
      const status = await httpGetStatus(`${base}${sample.path}`, {
        'User-Agent': sample.ua,
        'X-Forwarded-For': sampleIp,
      });
      const line = `${sample.label} -> HTTP ${status}`;
      results.push(line);
      this.pushLog('desktop', 'info', `[sample] ${line}`);
    }
    return { ok: true, results };
  }

  private async startDemoUpstreams(webPort: number, apiPort: number): Promise<void> {
    await this.stopDemoUpstreams();
    this.demoWeb = await createDemoServer('web', webPort);
    this.demoApi = await createDemoServer('api', apiPort);
    const wPort = (this.demoWeb.address() as AddressInfo).port;
    const aPort = (this.demoApi.address() as AddressInfo).port;
    this.pushLog('demo', 'info', `Demo upstreams ready (web :${wPort}, api :${aPort})`);
  }

  private async stopDemoUpstreams(): Promise<void> {
    const closeOne = (srv: http.Server | null) =>
      new Promise<void>((resolve) => {
        if (!srv) {
          resolve();
          return;
        }
        srv.closeAllConnections?.();
        srv.close(() => resolve());
      });
    const w = this.demoWeb;
    const a = this.demoApi;
    this.demoWeb = null;
    this.demoApi = null;
    await Promise.all([closeOne(w), closeOne(a)]);
  }

  private async waitForHealth(
    url: string,
    hasExited: () => boolean,
    timeoutMs: number,
  ): Promise<boolean> {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      if (hasExited()) return false;
      const status = await httpGetStatus(url, {}, 800);
      if (status >= 200 && status < 300) return true;
      await new Promise((r) => setTimeout(r, 150));
    }
    return false;
  }

  private attachStream(
    stream: NodeJS.ReadableStream | null,
    source: ProcessLogLine['source'],
    kind: ProcessLogLine['stream'],
  ): void {
    if (!stream) return;
    let remainder = '';
    stream.on('data', (chunk: Buffer) => {
      remainder += chunk.toString('utf8');
      const lines = remainder.split(/\r?\n/);
      remainder = lines.pop() ?? '';
      for (const line of lines) {
        if (line.trim().length > 0) {
          this.pushLog(source, kind, line);
        }
      }
    });
  }

  private pushLog(source: ProcessLogLine['source'], stream: ProcessLogLine['stream'], text: string): void {
    const entry: ProcessLogLine = {
      timestamp: new Date().toISOString(),
      source,
      stream,
      text,
    };
    this.logLines.push(entry);
    if (this.logLines.length > this.maxLogLines) {
      this.logLines.splice(0, this.logLines.length - this.maxLogLines);
    }
    this.emit('log', entry);
  }

  private setState(state: ProxyState): void {
    this.state = state;
    this.emit('status', this.getStatus());
  }

  private setError(message: string): void {
    this.lastError = message;
    this.state = 'error';
    this.emit('status', this.getStatus());
  }
}
