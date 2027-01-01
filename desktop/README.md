# Aegis Desktop

Native Electron desktop wrapper for **Aegis WAF & Reverse Proxy**.

## Features
- **One-click Start / Stop / Restart** of Aegis from the sidebar or system tray
- **3 launch modes**:
  - **Demo Mode**: spins up built-in dummy `web` and `api` backends alongside Aegis so you can test live traffic and WAF blocks right away
  - **Quick Proxy**: point Aegis at any local/remote upstream URL (`http://127.0.0.1:3000`, etc.) with `enforce` or `monitor` mode
  - **Config File**: browse and load any custom `aegis.json` / `aegis.yaml`
- **Live Dashboard tab**: embeds Aegis's live `/_aegis/dashboard` with KPIs, blocks by rule, top offenders, recent blocks, live traffic, and one-click Unban
- **Process Logs tab**: live stdout/stderr console from Aegis and demo upstreams with Copy/Clear
- **Quick Actions**: **Fire Sample Traffic & Attacks**, **Hot-Reload Config**, **Open in Browser**, **Open Config File**, **Open Logs Folder**
- **System Tray**: minimize-to-tray support, live status tooltip, quick start/stop/reload/quit
- **Security**: `contextIsolation: true`, `nodeIntegration: false`, `sandbox: true`, narrow `contextBridge` IPC, single-instance lock, and `ELECTRON_RUN_AS_NODE=1` so packaged builds run without a separate system Node install

## Usage

From the repository root:

```bash
npm run desktop:install   # one-time install inside desktop/
npm run desktop:start     # build Aegis + desktop wrapper and launch window
```

Or package a standalone executable:

```bash
npm run desktop:pack      # unpacked directory in desktop/release/
npm run desktop:dist:win  # portable Windows .exe in desktop/release/
```
