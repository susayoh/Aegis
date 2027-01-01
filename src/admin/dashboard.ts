import type { AegisConfig } from '../config/schema.js';
import type { ConfigStatus } from '../config/manager.js';
import type { AccessLogEntry, SecurityEventEntry } from '../observability/logger.js';
import type { MetricsSnapshot } from '../observability/metrics.js';
import type { BanView } from '../security/ban-manager.js';

function escapeJsValue(str: string): string {
  return JSON.stringify(str).replace(/</g, '\\u003c');
}

export interface DashboardOptions {
  adminPrefix: string;
  refreshIntervalMs: number;
  proxyName: string;
}

export interface OverviewPayload {
  status: string;
  mode: AegisConfig['security']['mode'];
  config: ConfigStatus;
  metrics: MetricsSnapshot;
  bans: BanView[];
  recentEvents: SecurityEventEntry[];
  recentTraffic: AccessLogEntry[];
}

export function renderDashboardHtml(options: DashboardOptions): string {
  const apiBase = escapeJsValue(options.adminPrefix);
  const refreshMs = Math.max(500, Math.min(60000, options.refreshIntervalMs));
  const title = options.proxyName.replace(/[<>&"']/g, '');

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} WAF Dashboard</title>
<style>
  :root {
    --bg-deep: #12110f;
    --bg: #181714;
    --panel: #1d1b18;
    --panel-alt: #23211d;
    --border: #2d2a25;
    --hairline: rgba(236, 234, 228, 0.08);
    --text: #eceae4;
    --muted: #a6a29a;
    --dim: #7a766e;
    --accent: #d97757;
    --accent-hover: #e58a6b;
    --gold: #d4a853;
    --ok: #6b9e78;
    --warn: #d4a853;
    --bad: #d97757;
    --mono: 'IBM Plex Mono', ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: 'Plus Jakarta Sans', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    --display: 'Source Serif 4', Georgia, serif;
  }
  * { box-sizing: border-box; }
  ::-webkit-scrollbar { width: 7px; height: 7px; }
  ::-webkit-scrollbar-track { background: transparent; }
  ::-webkit-scrollbar-thumb { background: #33302b; border: 2px solid transparent; background-clip: padding-box; border-radius: 999px; }
  ::-webkit-scrollbar-thumb:hover { background: #4b4740; }
  body {
    margin: 0;
    background-color: #131210;
    background-image: radial-gradient(64% 58% at 50% 0%, rgba(217,119,87,.06) 0%, rgba(212,168,83,.018) 42%, transparent 72%);
    color: var(--text);
    font-family: var(--sans);
    font-size: 13px;
    line-height: 1.45;
    letter-spacing: -0.006em;
    -webkit-font-smoothing: antialiased;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    justify-content: space-between;
    padding: 10px 18px;
    background: var(--bg-deep);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 17px; }
  .brand span:nth-child(2) { font-family: var(--display); letter-spacing: -0.018em; font-size: 19px; }
  .shield {
    width: 26px; height: 26px; border-radius: 6px;
    background: linear-gradient(180deg, #e28363 0%, #cf6d4d 100%);
    border: 1px solid rgba(255,198,174,.28);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.22), 0 2px 10px rgba(217,119,87,.24);
    display: inline-flex; align-items: center; justify-content: center;
    font-size: 13px; font-weight: 800; color: #141311;
  }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 10.5px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em;
    font-family: var(--mono);
  }
  .badge-enforce { background: rgba(107,158,120,.14); color: #8fc09b; border: 1px solid rgba(107,158,120,.38); }
  .badge-monitor { background: rgba(212,168,83,.14); color: #e2c179; border: 1px solid rgba(212,168,83,.38); }
  .badge-bad { background: rgba(217,119,87,.16); color: #eb9a7e; border: 1px solid rgba(217,119,87,.4); }
  .badge-ok { background: rgba(107,158,120,.14); color: #8fc09b; border: 1px solid rgba(107,158,120,.3); }
  .badge-warn { background: rgba(212,168,83,.14); color: #e2c179; border: 1px solid rgba(212,168,83,.32); }
  .controls { display: flex; flex-wrap: wrap; gap: 7px; align-items: center; }
  input, button {
    font-family: inherit; font-size: 12px; border-radius: 6px;
    border: 1px solid var(--border); background: #141311; color: var(--text);
    padding: 5px 10px;
    outline: none;
  }
  input:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(217,119,87,.2); }
  button { background: var(--panel-alt); cursor: pointer; font-weight: 600; border-color: #35322c; }
  button:hover { border-color: var(--accent); color: #f1a88e; }
  button.danger {
    background: linear-gradient(180deg, #e28363 0%, #cf6d4d 100%);
    border: 1px solid rgba(255,198,174,.28);
    box-shadow: inset 0 1px 0 rgba(255,255,255,.22), 0 2px 10px rgba(217,119,87,.24);
    color: #141311;
  }
  button.danger:hover { background: linear-gradient(180deg, #eb9071 0%, #d97757 100%); color: #141311; }
  main { padding: 14px 18px 28px; max-width: 1480px; margin: 0 auto; }
  .kpis {
    display: grid; gap: 10px;
    grid-template-columns: repeat(auto-fit, minmax(168px, 1fr));
    margin-bottom: 12px;
  }
  .card {
    background: linear-gradient(180deg, rgba(31,29,25,.94) 0%, rgba(25,24,21,.94) 100%);
    border: 1px solid var(--border);
    box-shadow: inset 0 1px 0 rgba(255,248,235,.04), 0 1px 2px rgba(0,0,0,.22);
    border-radius: 8px;
    padding: 12px 14px;
  }
  .kpi-label { color: var(--muted); font-size: 10.5px; text-transform: uppercase; letter-spacing: .06em; margin-bottom: 5px; font-weight: 600; }
  .kpi-val { font-size: 21px; font-weight: 600; font-family: var(--mono); font-variant-numeric: tabular-nums; color: #eceae4; }
  .kpi-sub { color: var(--dim); font-size: 11px; margin-top: 3px; font-family: var(--mono); font-variant-numeric: tabular-nums; }
  .grid { display: grid; gap: 12px; grid-template-columns: 1fr 1fr; margin-bottom: 12px; }
  @media (max-width: 1024px) { .grid { grid-template-columns: 1fr; } }
  .panel-title {
    display: flex; align-items: center; justify-content: space-between;
    font-weight: 600; margin-bottom: 10px; font-size: 11px;
    text-transform: uppercase; letter-spacing: .07em; color: var(--accent);
  }
  .panel-title .muted { text-transform: none; letter-spacing: 0; font-weight: 400; color: var(--dim); font-family: var(--mono); }
  .table-wrap { overflow-x: auto; max-height: 320px; overflow-y: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td {
    text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--hairline);
    vertical-align: top;
  }
  th { color: var(--dim); font-weight: 600; font-size: 10.5px; text-transform: uppercase; letter-spacing: .05em; position: sticky; top: 0; background: #1c1a17; }
  tbody tr:hover { background: rgba(236,234,228,.025); }
  .mono { font-family: var(--mono); font-variant-numeric: tabular-nums; word-break: break-all; }
  .muted { color: var(--muted); }
  .status-bar { font-size: 11px; color: var(--dim); margin-bottom: 10px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; font-family: var(--mono); }
  .error-banner {
    display: none; background: rgba(217,119,87,.14); border: 1px solid rgba(217,119,87,.45);
    color: #f3b8a2; padding: 9px 12px; border-radius: 7px; margin-bottom: 12px;
  }
  .ban-form { display: flex; gap: 7px; flex-wrap: wrap; margin-bottom: 10px; }
  .bar-row { display: flex; align-items: center; gap: 8px; margin: 6px 0; font-size: 12px; }
  .bar-label { width: 190px; flex-shrink: 0; font-family: var(--mono); color: #dcd8cf; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .bar-track { flex: 1; background: #12110f; border: 1px solid #2a2722; height: 8px; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, #c96949 0%, #e38866 60%, #d4a853 100%); }
  .bar-count { width: 48px; text-align: right; font-family: var(--mono); color: var(--muted); }
</style>
</head>
<body>
<header>
  <div class="brand">
    <span class="shield">A</span>
    <span>${title} WAF</span>
    <span id="modeBadge" class="badge badge-enforce">enforce</span>
  </div>
  <div class="controls">
    <input id="apiKeyInput" type="password" placeholder="Admin API Key (optional)" autocomplete="off">
    <button id="saveKeyBtn" type="button">Set Key</button>
    <button id="reloadBtn" type="button">Reload Config</button>
    <button id="refreshBtn" type="button">Refresh</button>
  </div>
</header>
<main>
  <div id="errorBanner" class="error-banner"></div>
  <div class="status-bar">
    <span id="statusText">Loading telemetry...</span>
    <span id="configText"></span>
  </div>

  <section class="kpis">
    <div class="card"><div class="kpi-label">Total Requests</div><div class="kpi-val" id="kpiRequests">0</div><div class="kpi-sub" id="kpiConn">active: 0 | ws: 0</div></div>
    <div class="card"><div class="kpi-label">Blocked Requests</div><div class="kpi-val" id="kpiBlocks">0</div><div class="kpi-sub" id="kpiBlockBreak">rl: 0 | hp: 0</div></div>
    <div class="card"><div class="kpi-label">Active Bans</div><div class="kpi-val" id="kpiBans">0</div><div class="kpi-sub" id="kpiBanHits">ban hits: 0</div></div>
    <div class="card"><div class="kpi-label">Latency p50 / p95 / p99</div><div class="kpi-val" id="kpiLat">-</div><div class="kpi-sub" id="kpiLatAvg">avg: 0ms</div></div>
    <div class="card"><div class="kpi-label">Upstream Errors</div><div class="kpi-val" id="kpiUpstreamErr">0</div><div class="kpi-sub" id="kpiUptime">uptime: 0s</div></div>
  </section>

  <section class="grid">
    <div class="card">
      <div class="panel-title"><span>Blocks by Rule</span><span class="muted">live counts</span></div>
      <div id="ruleBars"><div class="muted">No blocks recorded yet.</div></div>
    </div>
    <div class="card">
      <div class="panel-title"><span>Top Offending IPs</span><span class="muted">highest block counts</span></div>
      <div class="table-wrap">
        <table>
          <thead><tr><th>IP</th><th>Blocks</th><th>Last Rule</th><th>Last Seen</th></tr></thead>
          <tbody id="offendersBody"><tr><td colspan="4" class="muted">No offenders yet.</td></tr></tbody>
        </table>
      </div>
    </div>
  </section>

  <section class="card" style="margin-bottom:16px">
    <div class="panel-title"><span>Banned IPs</span><span class="muted" id="banCountLabel">0 active</span></div>
    <form id="banForm" class="ban-form">
      <input id="banIp" type="text" placeholder="IP address (e.g. 203.0.113.10)" required>
      <input id="banDuration" type="number" min="1" value="300" style="width:120px" title="Duration (seconds)">
      <input id="banReason" type="text" placeholder="Reason" value="Manual admin ban" style="min-width:220px">
      <button type="submit" class="danger">Ban IP</button>
    </form>
    <div class="table-wrap">
      <table>
        <thead><tr><th>IP</th><th>Reason</th><th>Rule</th><th>Remaining</th><th>Ban #</th><th>Action</th></tr></thead>
        <tbody id="bansBody"><tr><td colspan="6" class="muted">No active bans.</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card" style="margin-bottom:16px">
    <div class="panel-title"><span>Recent Security Events</span><span class="muted">last 100 events</span></div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>Event</th><th>Rule</th><th>IP</th><th>Target</th><th>Path</th><th>Payload Excerpt</th></tr></thead>
        <tbody id="eventsBody"><tr><td colspan="7" class="muted">No security events yet.</td></tr></tbody>
      </table>
    </div>
  </section>

  <section class="card">
    <div class="panel-title"><span>Live Traffic</span><span class="muted">last 100 requests</span></div>
    <div class="table-wrap">
      <table>
        <thead><tr><th>Time</th><th>IP</th><th>Method</th><th>Path</th><th>Status</th><th>Action</th><th>Latency</th><th>Route</th></tr></thead>
        <tbody id="trafficBody"><tr><td colspan="8" class="muted">No traffic yet.</td></tr></tbody>
      </table>
    </div>
  </section>
</main>
<script>
(() => {
  const API_BASE = ${apiBase};
  const REFRESH_MS = ${refreshMs};
  const KEY_STORE = 'aegis_admin_api_key';

  const el = (id) => document.getElementById(id);
  const keyInput = el('apiKeyInput');
  keyInput.value = sessionStorage.getItem(KEY_STORE) || '';

  function authHeaders(extra) {
    const h = Object.assign({}, extra || {});
    const k = sessionStorage.getItem(KEY_STORE);
    if (k) h['X-API-Key'] = k;
    return h;
  }

  function showError(msg) {
    const b = el('errorBanner');
    if (!msg) { b.style.display = 'none'; b.textContent = ''; return; }
    b.style.display = 'block';
    b.textContent = msg;
  }

  function td(text, cls) {
    const cell = document.createElement('td');
    if (cls) cell.className = cls;
    cell.textContent = text == null ? '' : String(text);
    return cell;
  }

  function badgeTd(text, variant) {
    const cell = document.createElement('td');
    const span = document.createElement('span');
    span.className = 'badge ' + variant;
    span.textContent = text;
    cell.appendChild(span);
    return cell;
  }

  function shortTime(iso) {
    try { return new Date(iso).toLocaleTimeString(); } catch { return String(iso); }
  }

  async function fetchOverview() {
    try {
      const res = await fetch(API_BASE + '/api/overview', { headers: authHeaders() });
      if (!res.ok) {
        if (res.status === 401) {
          throw new Error('Authentication required (401). Enter an Admin API Key above or sign in with Basic Auth.');
        }
        throw new Error('Failed to load overview: HTTP ' + res.status);
      }
      const data = await res.json();
      showError('');
      render(data);
    } catch (err) {
      showError(err && err.message ? err.message : String(err));
    }
  }

  function render(data) {
    const m = data.metrics;
    const modeBadge = el('modeBadge');
    modeBadge.textContent = data.mode;
    modeBadge.className = 'badge ' + (data.mode === 'enforce' ? 'badge-enforce' : 'badge-monitor');

    el('statusText').textContent = 'Updated ' + new Date().toLocaleTimeString() + ' | auto-refresh ' + (REFRESH_MS / 1000) + 's';
    el('configText').textContent = 'config v' + data.config.version + ' | reloads: ' + data.config.reloadCount + (data.config.lastError ? ' | LAST ERROR: ' + data.config.lastError : '');

    el('kpiRequests').textContent = String(m.requestsTotal);
    el('kpiConn').textContent = 'active: ' + m.activeConnections + ' | ws: ' + m.activeWebSockets;
    el('kpiBlocks').textContent = String(m.blocksTotal);
    el('kpiBlockBreak').textContent = 'rl: ' + m.rateLimitHitsTotal + ' | hp: ' + m.honeypotHitsTotal;
    el('kpiBans').textContent = String(data.bans.length);
    el('kpiBanHits').textContent = 'ban hits: ' + m.banBlocksTotal;
    el('kpiLat').textContent = m.latency.p50Ms + ' / ' + m.latency.p95Ms + ' / ' + m.latency.p99Ms + 'ms';
    el('kpiLatAvg').textContent = 'avg: ' + m.latency.avgMs + 'ms (n=' + m.latency.count + ')';
    el('kpiUpstreamErr').textContent = String(m.upstreamErrorsTotal);
    el('kpiUptime').textContent = 'uptime: ' + m.uptimeSec + 's';

    // Rule bars
    const barsRoot = el('ruleBars');
    barsRoot.textContent = '';
    const ruleEntries = Object.entries(m.blocksByRule || {});
    if (ruleEntries.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'muted';
      empty.textContent = 'No blocks recorded yet.';
      barsRoot.appendChild(empty);
    } else {
      const maxVal = Math.max(1, ...ruleEntries.map(([, c]) => c));
      for (const [rule, count] of ruleEntries.slice(0, 12)) {
        const row = document.createElement('div');
        row.className = 'bar-row';
        const lbl = document.createElement('span');
        lbl.className = 'bar-label';
        lbl.textContent = rule;
        const track = document.createElement('div');
        track.className = 'bar-track';
        const fill = document.createElement('div');
        fill.className = 'bar-fill';
        fill.style.width = Math.max(2, Math.round((count / maxVal) * 100)) + '%';
        track.appendChild(fill);
        const cnt = document.createElement('span');
        cnt.className = 'bar-count';
        cnt.textContent = String(count);
        row.appendChild(lbl);
        row.appendChild(track);
        row.appendChild(cnt);
        barsRoot.appendChild(row);
      }
    }

    // Offenders
    const offBody = el('offendersBody');
    offBody.textContent = '';
    if (!m.topOffendingIps || m.topOffendingIps.length === 0) {
      const tr = document.createElement('tr');
      const cell = td('No offenders yet.', 'muted');
      cell.colSpan = 4;
      tr.appendChild(cell);
      offBody.appendChild(tr);
    } else {
      for (const o of m.topOffendingIps) {
        const tr = document.createElement('tr');
        tr.appendChild(td(o.ip, 'mono'));
        tr.appendChild(td(o.blocks, 'mono'));
        tr.appendChild(td(o.lastRule, 'mono'));
        tr.appendChild(td(shortTime(o.lastSeenAt), 'muted'));
        offBody.appendChild(tr);
      }
    }

    // Bans
    el('banCountLabel').textContent = data.bans.length + ' active';
    const bansBody = el('bansBody');
    bansBody.textContent = '';
    if (!data.bans || data.bans.length === 0) {
      const tr = document.createElement('tr');
      const cell = td('No active bans.', 'muted');
      cell.colSpan = 6;
      tr.appendChild(cell);
      bansBody.appendChild(tr);
    } else {
      for (const ban of data.bans) {
        const tr = document.createElement('tr');
        tr.appendChild(td(ban.ip, 'mono'));
        tr.appendChild(td(ban.reason));
        tr.appendChild(td(ban.ruleId, 'mono'));
        tr.appendChild(td(ban.remainingSec + 's', 'mono'));
        tr.appendChild(td('#' + ban.banCount, 'mono'));
        const actionCell = document.createElement('td');
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.textContent = 'Unban';
        btn.addEventListener('click', () => unbanIp(ban.ip));
        actionCell.appendChild(btn);
        tr.appendChild(actionCell);
        bansBody.appendChild(tr);
      }
    }

    // Security Events
    const evBody = el('eventsBody');
    evBody.textContent = '';
    const events = (data.recentEvents || []).slice(0, 100);
    if (events.length === 0) {
      const tr = document.createElement('tr');
      const cell = td('No security events yet.', 'muted');
      cell.colSpan = 7;
      tr.appendChild(cell);
      evBody.appendChild(tr);
    } else {
      for (const ev of events) {
        const tr = document.createElement('tr');
        tr.appendChild(td(shortTime(ev.timestamp), 'muted'));
        const variant = ev.action === 'block' || ev.action === 'ban' || ev.eventType === 'honeypot'
          ? 'badge-bad'
          : (ev.action === 'rate_limit' || ev.eventType === 'waf_monitor' ? 'badge-warn' : 'badge-ok');
        tr.appendChild(badgeTd(ev.eventType, variant));
        tr.appendChild(td(ev.ruleId, 'mono'));
        tr.appendChild(td(ev.clientIp, 'mono'));
        tr.appendChild(td(ev.matchedTarget || '-', 'mono'));
        tr.appendChild(td(ev.path, 'mono'));
        tr.appendChild(td(ev.payloadExcerpt || ev.message || '', 'mono'));
        evBody.appendChild(tr);
      }
    }

    // Live Traffic
    const trBody = el('trafficBody');
    trBody.textContent = '';
    const traffic = (data.recentTraffic || []).slice(0, 100);
    if (traffic.length === 0) {
      const tr = document.createElement('tr');
      const cell = td('No traffic yet.', 'muted');
      cell.colSpan = 8;
      tr.appendChild(cell);
      trBody.appendChild(tr);
    } else {
      for (const req of traffic) {
        const tr = document.createElement('tr');
        tr.appendChild(td(shortTime(req.timestamp), 'muted'));
        tr.appendChild(td(req.clientIp, 'mono'));
        tr.appendChild(td(req.method, 'mono'));
        tr.appendChild(td(req.query ? req.path + '?' + req.query : req.path, 'mono'));
        tr.appendChild(td(req.status, 'mono'));
        const variant = req.action === 'allow' || req.action === 'preflight' || req.action === 'admin'
          ? 'badge-ok'
          : (req.action === 'rate_limit' || req.action === 'monitor_hit' ? 'badge-warn' : 'badge-bad');
        tr.appendChild(badgeTd(req.action, variant));
        tr.appendChild(td(req.durationMs + 'ms', 'mono'));
        tr.appendChild(td(req.route || '-', 'muted'));
        trBody.appendChild(tr);
      }
    }
  }

  async function unbanIp(ip) {
    try {
      const res = await fetch(API_BASE + '/api/bans/' + encodeURIComponent(ip), {
        method: 'DELETE',
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error('Unban failed: HTTP ' + res.status);
      await fetchOverview();
    } catch (err) {
      showError(err.message || String(err));
    }
  }

  el('banForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const ip = el('banIp').value.trim();
    const durationSec = Number(el('banDuration').value) || 300;
    const reason = el('banReason').value.trim() || 'Manual admin ban';
    if (!ip) return;
    try {
      const res = await fetch(API_BASE + '/api/bans', {
        method: 'POST',
        headers: authHeaders({ 'Content-Type': 'application/json' }),
        body: JSON.stringify({ ip, durationSec, reason }),
      });
      if (!res.ok) throw new Error('Ban failed: HTTP ' + res.status);
      el('banIp').value = '';
      await fetchOverview();
    } catch (err) {
      showError(err.message || String(err));
    }
  });

  el('saveKeyBtn').addEventListener('click', () => {
    const val = keyInput.value.trim();
    if (val) sessionStorage.setItem(KEY_STORE, val);
    else sessionStorage.removeItem(KEY_STORE);
    fetchOverview();
  });

  el('reloadBtn').addEventListener('click', async () => {
    try {
      const res = await fetch(API_BASE + '/api/reload', {
        method: 'POST',
        headers: authHeaders(),
      });
      if (!res.ok) throw new Error('Reload failed: HTTP ' + res.status);
      await fetchOverview();
    } catch (err) {
      showError(err.message || String(err));
    }
  });

  el('refreshBtn').addEventListener('click', fetchOverview);

  fetchOverview();
  setInterval(fetchOverview, REFRESH_MS);
})();
</script>
</body>
</html>`;
}
