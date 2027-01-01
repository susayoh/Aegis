# Aegis Desktop

Native Electron desktop console for **Aegis WAF & Reverse Proxy** with its own Obsidian Precision dark UI (graphite surfaces, emerald shield status, rose-crimson threat accents, and tabular monospace telemetry).

## Views
- **Overview**: live Shield status, 5 KPI cards (Requests, Blocked Threats, Block Rate, Active Bans, p95 Latency), rolling 60-tick dual-series Allowed/Blocked SVG timeline chart, attack category breakdown, latency distribution, recent blocks, and top offending IPs with quick Ban/Unban.
- **Live Traffic**: filterable request stream (`All` / `Allowed` / `Blocked` / `Rate Limited` / `Banned` / `Honeypot`) with instant search and click-to-inspect **Forensic Detail Drawer**.
- **Threat Events**: searchable security event explorer with category dropdown, severity chips, payload excerpts, forensic drawer, and one-click Ban IP.
- **IP Access & Bans**: manual ban form with duration presets, active bans table with live remaining time and escalation count, and one-click Unban.
- **Routes & Rules**: live upstream health & latency cards (from `/_aegis/ready`), routing table, and active security rule toggles (from `/_aegis/api/config-summary`, exposing zero secrets).
- **Console**: process log console with source/error filters, search, pause scroll, copy, and clear.
- **Settings**: launch mode (**Demo Sandbox** / **Quick Reverse Proxy** / **Custom Config File**), listen port, WAF mode (`enforce` / `monitor`), upstream URL, optional Admin API key, auto-start, and minimize-to-tray.

## Usage

From the repository root:

```bash
npm run desktop:install   # one-time install inside desktop/
npm run desktop:start     # build Aegis + desktop console and launch
```

Package standalone executables:

```bash
npm run desktop:pack      # unpacked directory in desktop/release/
npm run desktop:dist:win  # portable Windows .exe in desktop/release/
```
