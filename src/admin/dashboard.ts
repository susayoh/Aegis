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
    --bg: #0b1020;
    --panel: #131b31;
    --panel-alt: #18223d;
    --border: #273459;
    --text: #e6ecff;
    --muted: #93a4cf;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --bad: #ef4444;
    --mono: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    background: var(--bg);
    color: var(--text);
    font-family: var(--sans);
    font-size: 14px;
    line-height: 1.45;
  }
  header {
    display: flex;
    flex-wrap: wrap;
    gap: 12px;
    align-items: center;
    justify-content: space-between;
    padding: 16px 24px;
    background: var(--panel);
    border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 18px; }
  .shield {
    width: 28px; height: 28px; border-radius: 7px;
    background: linear-gradient(135deg, #0ea5e9, #2563eb);
    display: inline-flex; align-items: center; justify-content: center;
    font-size: 14px; font-weight: 800; color: #fff;
  }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px;
    font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: .04em;
  }
  .badge-enforce { background: rgba(34,197,94,.16); color: #4ade80; border: 1px solid rgba(34,197,94,.4); }
  .badge-monitor { background: rgba(245,158,11,.16); color: #fbbf24; border: 1px solid rgba(245,158,11,.4); }
  .badge-bad { background: rgba(239,68,68,.16); color: #f87171; border: 1px solid rgba(239,68,68,.35); }
  .badge-ok { background: rgba(34,197,94,.14); color: #4ade80; }
  .badge-warn { background: rgba(245,158,11,.16); color: #fbbf24; }
  .controls { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
  input, button {
    font-family: inherit; font-size: 13px; border-radius: 6px;
    border: 1px solid var(--border); background: var(--bg); color: var(--text);
    padding: 6px 10px;
  }
  button { background: var(--panel-alt); cursor: pointer; font-weight: 600; }
  button:hover { border-color: var(--accent); color: var(--accent); }
  button.danger { background: rgba(239,68,68,.15); border-color: rgba(239,68,68,.45); color: #fca5a5; }
  button.danger:hover { background: rgba(239,68,68,.28); color: #fff; }
  main { padding: 20px 24px 40px; max-width: 1480px; margin: 0 auto; }
  .kpis {
    display: grid; gap: 14px;
    grid-template-columns: repeat(auto-fit, minmax(170px, 1fr));
    margin-bottom: 18px;
  }
  .card {
    background: var(--panel); border: 1px solid var(--border); border-radius: 10px; padding: 14px 16px;
  }
  .kpi-label { color: var(--muted); font-size: 12px; margin-bottom: 6px; }
  .kpi-val { font-size: 24px; font-weight: 700; font-family: var(--mono); }
  .kpi-sub { color: var(--muted); font-size: 11px; margin-top: 4px; font-family: var(--mono); }
  .grid { display: grid; gap: 16px; grid-template-columns: 1fr 1fr; margin-bottom: 16px; }
  @media (max-width: 1024px) { .grid { grid-template-columns: 1fr; } }
  .panel-title {
    display: flex; align-items: center; justify-content: space-between;
    font-weight: 700; margin-bottom: 10px; font-size: 14px;
  }
  .table-wrap { overflow-x: auto; max-height: 360px; overflow-y: auto; }
  table { width: 100%; border-collapse: collapse; font-size: 12px; }
  th, td {
    text-align: left; padding: 7px 8px; border-bottom: 1px solid rgba(39,52,89,.65);
    vertical-align: top;
  }
  th { color: var(--muted); font-weight: 600; position: sticky; top: 0; background: var(--panel); }
  .mono { font-family: var(--mono); word-break: break-all; }
  .muted { color: var(--muted); }
  .status-bar { font-size: 12px; color: var(--muted); margin-bottom: 14px; display: flex; justify-content: space-between; flex-wrap: wrap; gap: 8px; }
  .error-banner {
    display: none; background: rgba(239,68,68,.15); border: 1px solid rgba(239,68,68,.5);
    color: #fecaca; padding: 10px 14px; border-radius: 8px; margin-bottom: 14px;
  }
  .ban-form { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 10px; }
  .bar-row { display: flex; align-items: center; gap: 8px; margin: 6px 0; font-size: 12px; }
  .bar-label { width: 190px; flex-shrink: 0; font-family: var(--mono); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .bar-track { flex: 1; background: var(--bg); height: 10px; border-radius: 999px; overflow: hidden; }
  .bar-fill { height: 100%; background: linear-gradient(90deg, #ef4444, #f59e0b); }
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
