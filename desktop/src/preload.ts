import { contextBridge, ipcRenderer } from 'electron';
import type { ProcessLogLine, ProcessStatus } from './process-manager';
import type { DesktopSettings } from './settings';

export interface AegisDesktopApi {
  getSettings: () => Promise<DesktopSettings>;
  saveSettings: (next: Partial<DesktopSettings>) => Promise<DesktopSettings>;
  getStatus: () => Promise<ProcessStatus>;
  getLogs: () => Promise<ProcessLogLine[]>;
  clearLogs: () => Promise<void>;
  start: (settings?: Partial<DesktopSettings>) => Promise<ProcessStatus>;
  stop: () => Promise<ProcessStatus>;
  restart: (settings?: Partial<DesktopSettings>) => Promise<ProcessStatus>;
  reloadConfig: () => Promise<{ ok: boolean; message: string }>;
  fireSampleTraffic: () => Promise<{ ok: boolean; results: string[] }>;
  getOverview: () => Promise<unknown | null>;
  getReady: () => Promise<unknown | null>;
  getConfigSummary: () => Promise<unknown | null>;
  banIp: (ip: string, durationSec: number, reason: string) => Promise<{ ok: boolean; message: string }>;
  unbanIp: (ip: string) => Promise<{ ok: boolean; message: string }>;
  pickConfigFile: () => Promise<string | null>;
  openInBrowser: (url: string) => Promise<void>;
  openLogsFolder: () => Promise<void>;
  openConfigFile: () => Promise<void>;
  onStatus: (cb: (status: ProcessStatus) => void) => () => void;
  onLog: (cb: (line: ProcessLogLine) => void) => () => void;
}

const api: AegisDesktopApi = {
  getSettings: () => ipcRenderer.invoke('aegis:get-settings'),
  saveSettings: (next) => ipcRenderer.invoke('aegis:save-settings', next),
  getStatus: () => ipcRenderer.invoke('aegis:get-status'),
  getLogs: () => ipcRenderer.invoke('aegis:get-logs'),
  clearLogs: () => ipcRenderer.invoke('aegis:clear-logs'),
  start: (settings) => ipcRenderer.invoke('aegis:start', settings),
  stop: () => ipcRenderer.invoke('aegis:stop'),
  restart: (settings) => ipcRenderer.invoke('aegis:restart', settings),
  reloadConfig: () => ipcRenderer.invoke('aegis:reload-config'),
  fireSampleTraffic: () => ipcRenderer.invoke('aegis:fire-sample-traffic'),
  getOverview: () => ipcRenderer.invoke('aegis:get-overview'),
  getReady: () => ipcRenderer.invoke('aegis:get-ready'),
  getConfigSummary: () => ipcRenderer.invoke('aegis:get-config-summary'),
  banIp: (ip, durationSec, reason) => ipcRenderer.invoke('aegis:ban-ip', ip, durationSec, reason),
  unbanIp: (ip) => ipcRenderer.invoke('aegis:unban-ip', ip),
  pickConfigFile: () => ipcRenderer.invoke('aegis:pick-config-file'),
  openInBrowser: (url) => ipcRenderer.invoke('aegis:open-in-browser', url),
  openLogsFolder: () => ipcRenderer.invoke('aegis:open-logs-folder'),
  openConfigFile: () => ipcRenderer.invoke('aegis:open-config-file'),
  onStatus: (cb) => {
    const listener = (_event: Electron.IpcRendererEvent, status: ProcessStatus) => cb(status);
    ipcRenderer.on('aegis:status', listener);
    return () => ipcRenderer.off('aegis:status', listener);
  },
  onLog: (cb) => {
    const listener = (_event: Electron.IpcRendererEvent, line: ProcessLogLine) => cb(line);
    ipcRenderer.on('aegis:log', listener);
    return () => ipcRenderer.off('aegis:log', listener);
  },
};

contextBridge.exposeInMainWorld('aegisDesktop', api);
