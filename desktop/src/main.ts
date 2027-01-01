import fs from 'node:fs';
import path from 'node:path';
import {
  app,
  BrowserWindow,
  dialog,
  ipcMain,
  Menu,
  nativeImage,
  shell,
  Tray,
} from 'electron';
import {
  AegisProcessManager,
  type ProcessLogLine,
  type ProcessStatus,
} from './process-manager';
import {
  loadSettings,
  saveSettings,
  type DesktopSettings,
} from './settings';

let mainWindow: BrowserWindow | null = null;
let tray: Tray | null = null;
let isQuitting = false;
let processManager: AegisProcessManager;
let settingsPath = '';
let currentSettings: DesktopSettings;

function resolveAegisCliPath(): string {
  if (app.isPackaged) {
    return path.join(process.resourcesPath, 'aegis', 'dist', 'cli.js');
  }
  return path.resolve(__dirname, '..', '..', 'dist', 'cli.js');
}

function resolveAssetPath(fileName: string): string {
  return path.resolve(__dirname, '..', 'assets', fileName);
}

function resolveRendererPath(): string {
  return path.resolve(__dirname, '..', 'src', 'renderer', 'index.html');
}

function sendToWindow(channel: string, payload: unknown): void {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send(channel, payload);
  }
}

function updateTrayMenu(status: ProcessStatus): void {
  if (!tray) return;
  const label =
    status.state === 'running'
      ? `Aegis WAF — Running (${status.url ?? ''})`
      : status.state === 'starting'
        ? 'Aegis WAF — Starting…'
        : status.state === 'error'
          ? 'Aegis WAF — Error'
          : 'Aegis WAF — Stopped';

  tray.setToolTip(label);
  const menu = Menu.buildFromTemplate([
    { label, enabled: false },
    { type: 'separator' },
    {
      label: 'Open Aegis Desktop',
      click: () => showWindow(),
    },
    {
      label: status.state === 'running' ? 'Stop Aegis' : 'Start Aegis',
      click: () => {
        if (status.state === 'running') {
          void processManager.stop();
        } else {
          void processManager.start(currentSettings).catch(() => undefined);
        }
      },
    },
    {
      label: 'Reload Config',
      enabled: status.state === 'running',
      click: () => void processManager.reloadConfig(),
    },
    {
      label: 'Open Dashboard in Browser',
      enabled: Boolean(status.dashboardUrl),
      click: () => {
        if (status.dashboardUrl) void shell.openExternal(status.dashboardUrl);
      },
    },
    { type: 'separator' },
    {
      label: 'Quit Aegis',
      click: () => {
        isQuitting = true;
        app.quit();
      },
    },
  ]);
  tray.setContextMenu(menu);
}

function showWindow(): void {
  if (!mainWindow || mainWindow.isDestroyed()) {
    createWindow();
    return;
  }
  if (mainWindow.isMinimized()) mainWindow.restore();
  mainWindow.show();
  mainWindow.focus();
}

function createWindow(): void {
  const iconPath = resolveAssetPath('icon.png');
  const icon = fs.existsSync(iconPath) ? nativeImage.createFromPath(iconPath) : undefined;

  mainWindow = new BrowserWindow({
    width: 1400,
    height: 880,
    minWidth: 1024,
    minHeight: 640,
    backgroundColor: '#090b0f',
    title: 'Aegis WAF',
    icon,
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  mainWindow.webContents.setWindowOpenHandler(({ url }) => {
    if (url.startsWith('http://') || url.startsWith('https://')) {
      void shell.openExternal(url);
    }
    return { action: 'deny' };
  });

  mainWindow.webContents.on('will-navigate', (event, url) => {
    if (url.startsWith('file://')) return;
    event.preventDefault();
    if (url.startsWith('http://') || url.startsWith('https://')) {
      void shell.openExternal(url);
    }
  });

  mainWindow.on('close', (event) => {
    if (!isQuitting && currentSettings.minimizeToTray && tray) {
      event.preventDefault();
      mainWindow?.hide();
    }
  });

  mainWindow.on('closed', () => {
    mainWindow = null;
  });

  void mainWindow.loadFile(resolveRendererPath());
}

function createTray(): void {
  const trayPath = resolveAssetPath('tray-icon.png');
  if (!fs.existsSync(trayPath)) return;
  const img = nativeImage.createFromPath(trayPath);
  tray = new Tray(img);
  tray.on('double-click', () => showWindow());
  updateTrayMenu(processManager.getStatus());
}

function registerIpcHandlers(): void {
  ipcMain.handle('aegis:get-settings', () => currentSettings);

  ipcMain.handle('aegis:save-settings', (_event, next: Partial<DesktopSettings>) => {
    currentSettings = saveSettings(settingsPath, { ...currentSettings, ...next });
    return currentSettings;
  });

  ipcMain.handle('aegis:get-status', () => processManager.getStatus());
  ipcMain.handle('aegis:get-logs', () => processManager.getLogs());
  ipcMain.handle('aegis:clear-logs', () => {
    processManager.clearLogs();
  });

  ipcMain.handle('aegis:start', async (_event, patch?: Partial<DesktopSettings>) => {
    if (patch) {
      currentSettings = saveSettings(settingsPath, { ...currentSettings, ...patch });
    }
    return processManager.start(currentSettings);
  });

  ipcMain.handle('aegis:stop', () => processManager.stop());

  ipcMain.handle('aegis:restart', async (_event, patch?: Partial<DesktopSettings>) => {
    if (patch) {
      currentSettings = saveSettings(settingsPath, { ...currentSettings, ...patch });
    }
    return processManager.restart(currentSettings);
  });

  ipcMain.handle('aegis:reload-config', () => processManager.reloadConfig());
  ipcMain.handle('aegis:fire-sample-traffic', () => processManager.fireSampleTraffic());
  ipcMain.handle('aegis:get-overview', () => processManager.getOverview());
  ipcMain.handle('aegis:get-ready', () => processManager.getReady());
  ipcMain.handle('aegis:get-config-summary', () => processManager.getConfigSummary());
  ipcMain.handle('aegis:ban-ip', (_event, ip: string, durationSec: number, reason: string) =>
    processManager.banIp(String(ip || ''), Number(durationSec) || 300, String(reason || 'Manual admin ban')),
  );
  ipcMain.handle('aegis:unban-ip', (_event, ip: string) => processManager.unbanIp(String(ip || '')));

  ipcMain.handle('aegis:pick-config-file', async () => {
    const result = await dialog.showOpenDialog({
      title: 'Select Aegis Config File',
      properties: ['openFile'],
      filters: [{ name: 'Config Files', extensions: ['json', 'yaml', 'yml'] }],
    });
    if (result.canceled || result.filePaths.length === 0) return null;
    return result.filePaths[0] ?? null;
  });

  ipcMain.handle('aegis:open-in-browser', async (_event, url: string) => {
    if (typeof url === 'string' && (url.startsWith('http://') || url.startsWith('https://'))) {
      await shell.openExternal(url);
    }
  });

  ipcMain.handle('aegis:open-logs-folder', async () => {
    const dir = processManager.getStatus().logsDir;
    fs.mkdirSync(dir, { recursive: true });
    await shell.openPath(dir);
  });

  ipcMain.handle('aegis:open-config-file', async () => {
    const cfgPath = processManager.getStatus().configPath ?? currentSettings.configPath;
    if (cfgPath && fs.existsSync(cfgPath)) {
      await shell.openPath(cfgPath);
    }
  });
}

const gotLock = app.requestSingleInstanceLock();
if (!gotLock) {
  app.quit();
} else {
  app.on('second-instance', () => showWindow());

  app.whenReady().then(() => {
    const dataDir = path.join(app.getPath('userData'), 'aegis');
    settingsPath = path.join(dataDir, 'desktop-settings.json');
    currentSettings = loadSettings(settingsPath);

    processManager = new AegisProcessManager({
      aegisCliPath: resolveAegisCliPath(),
      dataDir,
      nodeExecutable: process.execPath,
      useElectronAsNode: true,
    });

    processManager.on('status', (status: ProcessStatus) => {
      updateTrayMenu(status);
      sendToWindow('aegis:status', status);
    });
    processManager.on('log', (line: ProcessLogLine) => {
      sendToWindow('aegis:log', line);
    });

    registerIpcHandlers();
    createWindow();
    createTray();

    if (currentSettings.autoStart) {
      void processManager.start(currentSettings).catch(() => undefined);
    }
  });

  app.on('before-quit', (event) => {
    if (!isQuitting && processManager?.getStatus().state !== 'stopped') {
      isQuitting = true;
      event.preventDefault();
      void processManager.stop().finally(() => app.exit(0));
      return;
    }
    isQuitting = true;
  });

  app.on('window-all-closed', () => {
    if (process.platform !== 'darwin' && !currentSettings?.minimizeToTray) {
      app.quit();
    }
  });

  app.on('activate', () => {
    if (BrowserWindow.getAllWindows().length === 0) {
      createWindow();
    } else {
      showWindow();
    }
  });
}
