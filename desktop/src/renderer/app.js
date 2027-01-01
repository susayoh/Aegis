(() => {
  const api = window.aegisDesktop;
  const el = (id) => document.getElementById(id);

  const VIEW_TITLES = {
    overview: 'Overview',
    traffic: 'Live Traffic',
    threats: 'Threat Events',
    bans: 'IP Access & Bans',
    routes: 'Routes & Rules',
    console: 'Process Console',
    settings: 'Settings',
  };

  let settings = null;
  let status = null;
  let overview = null;
  let configSummary = null;
  let readyData = null;
  let activeView = 'overview';
  let trafficFilter = 'all';
  let logFilter = 'all';
  let pauseScroll = false;
  let pollTimer = null;
  let logs = [];

  // Rolling 60-tick series for inline SVG chart
  const SERIES_MAX = 60;
  let lastTotals = null;
  const series = [];

  function toast(msg, ms = 3200) {
    const t = el('toast');
    t.textContent = msg;
    if (toast._timer) clearTimeout(toast._timer);
    if (msg) toast._timer = setTimeout(() => { t.textContent = ''; }, ms);
  }

  function fmtTime(iso) {
    try { return new Date(iso).toLocaleTimeString([], { hour12: false }); } catch { return String(iso || ''); }
  }

  function makeChip(text, variant) {
    const s = document.createElement('span');
    s.className = `chip ${variant}`;
    s.textContent = text;
    return s;
  }

  function statusVariant(code) {
    if (code >= 500) return 'chip-rose';
    if (code >= 400) return 'chip-amber';
    if (code >= 300) return 'chip-sky';
    return 'chip-emerald';
  }

  function actionVariant(action) {
    if (action === 'allow' || action === 'preflight' || action === 'admin') return 'chip-emerald';
    if (action === 'rate_limit' || action === 'monitor_hit') return 'chip-amber';
    return 'chip-rose';
  }

  function severityVariant(sev) {
    if (sev === 'critical' || sev === 'high') return 'chip-rose';
    if (sev === 'medium') return 'chip-amber';
    return 'chip-sky';
  }

  function switchView(view) {
    activeView = view;
    el('viewTitle').textContent = VIEW_TITLES[view] || view;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
    document.querySelectorAll('.view').forEach((s) => s.classList.toggle('active', s.id === `view-${view}`));
    if (view === 'routes' && status?.state === 'running') {
      void refreshRoutesView();
    }
  }

  function updateModeFields() {
    const checked = document.querySelector('input[name="configMode"]:checked');
    const mode = checked ? checked.value : 'demo';
    el('quickUpstreamField').hidden = mode !== 'quick';
    el('customFileField').hidden = mode !== 'file';
    el('demoWebField').hidden = mode !== 'demo';
    el('demoApiField').hidden = mode !== 'demo';
  }

  function populateSettings(s) {
    settings = s;
    const radio = document.querySelector(`input[name="configMode"][value="${s.configMode}"]`);
    if (radio) radio.checked = true;
    el('listenPort').value = String(s.listenPort || 8080);
    el('securityMode').value = s.securityMode || 'enforce';
    el('upstreamUrl').value = s.upstreamUrl || 'http://127.0.0.1:3000';
    el('configPath').value = s.configPath || '';
    el('demoWebPort').value = String(s.demoWebPort || 13000);
    el('demoApiPort').value = String(s.demoApiPort || 13001);
    el('adminApiKey').value = s.adminApiKey || '';
    el('autoStart').checked = Boolean(s.autoStart);
    el('minimizeToTray').checked = s.minimizeToTray !== false;
    el('modeBadge').textContent = s.configMode.toUpperCase();
    el('wafBadge').textContent = s.securityMode.toUpperCase();
    el('wafBadge').className = `chip ${s.securityMode === 'enforce' ? 'chip-emerald' : 'chip-amber'}`;
    updateModeFields();
  }

  function readSettingsForm() {
    const checked = document.querySelector('input[name="configMode"]:checked');
    return {
      configMode: checked ? checked.value : 'demo',
      listenPort: Number(el('listenPort').value) || 8080,
      securityMode: el('securityMode').value === 'monitor' ? 'monitor' : 'enforce',
      upstreamUrl: el('upstreamUrl').value.trim() || 'http://127.0.0.1:3000',
      configPath: el('configPath').value.trim(),
      demoWebPort: Number(el('demoWebPort').value) || 13000,
      demoApiPort: Number(el('demoApiPort').value) || 13001,
      adminApiKey: el('adminApiKey').value.trim(),
      autoStart: el('autoStart').checked,
      minimizeToTray: el('minimizeToTray').checked,
    };
  }

  function renderStatus(st) {
    status = st;
    const card = el('shieldCard');
    card.className = `shield-card state-${st.state}`;
    const titles = {
      stopped: 'Protection Off',
      starting: 'Starting Shield…',
      running: 'Shield Active',
      error: 'Engine Error',
    };
    el('shieldTitle').textContent = titles[st.state] || st.state;
    el('shieldSub').textContent =
      st.state === 'running'
        ? `${st.url} · PID ${st.pid ?? '?'}`
        : st.state === 'error'
          ? st.lastError || 'Check console logs'
          : st.state === 'starting'
            ? 'Binding listener & probes'
            : 'Engine stopped';

    const running = st.state === 'running';
    const busy = st.state === 'starting';

    const btn = el('shieldToggleBtn');
    btn.textContent = running ? 'Stop Shield' : busy ? 'Starting…' : 'Start Shield';
    btn.className = `btn flex-1 ${running ? 'btn-rose' : 'btn-emerald'}`;
    btn.disabled = busy;

    el('restartBtn').disabled = !running;
    el('sampleBtn').disabled = !running;
    el('reloadBtn').disabled = !running;
    el('routesReloadBtn').disabled = !running;
    el('browserBtn').disabled = !st.dashboardUrl;

    el('stoppedHero').hidden = running;
    el('overviewLive').hidden = !running;

    const errBox = el('heroError');
    if (st.state === 'error' && st.lastError) {
      errBox.hidden = false;
      errBox.textContent = st.lastError;
    } else {
      errBox.hidden = true;
    }

    if (running) {
      startPolling();
      void refreshRoutesView();
    } else {
      stopPolling();
      lastTotals = null;
      series.length = 0;
      el('rateChip').textContent = '0.0 req/s';
    }
  }

  function pushSeriesPoint(m) {
    const now = Date.now();
    if (lastTotals) {
      const dt = Math.max(0.5, (now - lastTotals.ts) / 1000);
      const dReq = Math.max(0, m.requestsTotal - lastTotals.req);
      const dBlk = Math.max(0, m.blocksTotal - lastTotals.blk);
      const dAllow = Math.max(0, dReq - dBlk);
      series.push({ allow: dAllow, block: dBlk });
      if (series.length > SERIES_MAX) series.shift();
      el('rateChip').textContent = `${(dReq / dt).toFixed(1)} req/s`;
    }
    lastTotals = { req: m.requestsTotal, blk: m.blocksTotal, ts: now };
  }

  function renderChart() {
    const svg = el('trafficChart');
    const empty = el('chartEmpty');
    if (series.length < 2) {
      svg.textContent = '';
      empty.hidden = false;
      return;
    }
    empty.hidden = true;
    const ns = 'http://www.w3.org/2000/svg';
    const W = 900, H = 180, padTop = 14, padBot = 14;
    const plotH = H - padTop - padBot;
    const maxVal = Math.max(4, ...series.map((p) => Math.max(p.allow + p.block, p.allow, p.block)));

    svg.textContent = '';

    // Defs gradients
    const defs = document.createElementNS(ns, 'defs');
    const makeGrad = (id, color) => {
      const g = document.createElementNS(ns, 'linearGradient');
      g.setAttribute('id', id);
      g.setAttribute('x1', '0'); g.setAttribute('y1', '0'); g.setAttribute('x2', '0'); g.setAttribute('y2', '1');
      const s1 = document.createElementNS(ns, 'stop'); s1.setAttribute('offset', '0%'); s1.setAttribute('stop-color', color); s1.setAttribute('stop-opacity', '0.32');
      const s2 = document.createElementNS(ns, 'stop'); s2.setAttribute('offset', '100%'); s2.setAttribute('stop-color', color); s2.setAttribute('stop-opacity', '0.02');
      g.appendChild(s1); g.appendChild(s2);
      return g;
    };
    defs.appendChild(makeGrad('gAllow', '#10b981'));
    defs.appendChild(makeGrad('gBlock', '#f43f5e'));
    svg.appendChild(defs);

    // Grid lines
    for (let i = 0; i <= 3; i++) {
      const y = padTop + (plotH / 3) * i;
      const line = document.createElementNS(ns, 'line');
      line.setAttribute('x1', '0'); line.setAttribute('x2', String(W));
      line.setAttribute('y1', String(y)); line.setAttribute('y2', String(y));
      line.setAttribute('stroke', 'rgba(148,163,184,0.08)');
      svg.appendChild(line);
    }

    const drawSeries = (key, stroke, gradId) => {
      const step = W / Math.max(1, SERIES_MAX - 1);
      const offset = (SERIES_MAX - series.length) * step;
      const pts = series.map((p, i) => {
        const x = offset + i * step;
        const y = padTop + plotH - (p[key] / maxVal) * plotH;
        return [x.toFixed(1), y.toFixed(1)];
      });
      const lineD = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0]},${p[1]}`).join(' ');
      const areaD = `${lineD} L${pts[pts.length - 1][0]},${padTop + plotH} L${pts[0][0]},${padTop + plotH} Z`;

      const area = document.createElementNS(ns, 'path');
      area.setAttribute('d', areaD);
      area.setAttribute('fill', `url(#${gradId})`);
      svg.appendChild(area);

      const path = document.createElementNS(ns, 'path');
      path.setAttribute('d', lineD);
      path.setAttribute('fill', 'none');
      path.setAttribute('stroke', stroke);
      path.setAttribute('stroke-width', '2');
      path.setAttribute('stroke-linejoin', 'round');
      svg.appendChild(path);
    };

    drawSeries('allow', '#10b981', 'gAllow');
    drawSeries('block', '#f43f5e', 'gBlock');
  }

  function renderBars(rootId, entries, fillClass) {
    const root = el(rootId);
    root.textContent = '';
    if (!entries.length) {
      const e = document.createElement('div');
      e.className = 'empty-note';
      e.textContent = 'No data recorded yet.';
      root.appendChild(e);
      return;
    }
    const maxVal = Math.max(1, ...entries.map(([, v]) => v));
    for (const [label, count] of entries) {
      const row = document.createElement('div');
      row.className = 'bar-row';
      const lbl = document.createElement('span');
      lbl.className = 'bar-label';
      lbl.textContent = label;
      const track = document.createElement('div');
      track.className = 'bar-track';
      const fill = document.createElement('div');
      fill.className = fillClass;
      fill.style.width = `${Math.max(2, Math.round((count / maxVal) * 100))}%`;
      track.appendChild(fill);
      const cnt = document.createElement('span');
      cnt.className = 'bar-count';
      cnt.textContent = String(count);
      row.append(lbl, track, cnt);
      root.appendChild(row);
    }
  }

  function openInspector(title, fields, excerpt, ipToBan) {
    el('drawerTitle').textContent = title;
    const body = el('drawerBody');
    body.textContent = '';

    for (const [k, v] of fields) {
      if (v === undefined || v === null || v === '') continue;
      const kv = document.createElement('div');
      kv.className = 'kv';
      const key = document.createElement('div');
      key.className = 'kv-k';
      key.textContent = k;
      const val = document.createElement('div');
      val.className = 'kv-v';
      val.textContent = String(v);
      kv.append(key, val);
      body.appendChild(kv);
    }

    if (excerpt) {
      const lbl = document.createElement('div');
      lbl.className = 'kv-k';
      lbl.textContent = 'Payload Excerpt';
      const box = document.createElement('div');
      box.className = 'excerpt-box';
      box.textContent = excerpt;
      body.append(lbl, box);
    }

    const foot = el('drawerFoot');
    foot.textContent = '';
    if (ipToBan && ipToBan !== 'local') {
      const banBtn = document.createElement('button');
      banBtn.type = 'button';
      banBtn.className = 'btn btn-rose flex-1';
      banBtn.textContent = `Ban ${ipToBan} (1h)`;
      banBtn.addEventListener('click', async () => {
        const res = await api.banIp(ipToBan, 3600, `Banned from inspector (${title})`);
        toast(res.message);
        void refreshOverview();
      });
      foot.appendChild(banBtn);
    }
    el('inspectorDrawer').hidden = false;
  }

  function renderOverviewView(data) {
    const m = data.metrics;
    const events = data.recentEvents || [];
    const bans = data.bans || [];
    const traffic = data.recentTraffic || [];

    el('navTrafficCount').textContent = String(m.requestsTotal);
    el('navThreatsCount').textContent = String(m.blocksTotal);
    el('navBansCount').textContent = String(bans.length);

    el('kpiRequests').textContent = String(m.requestsTotal);
    el('kpiConn').textContent = `active ${m.activeConnections} · ws ${m.activeWebSockets}`;
    el('kpiBlocks').textContent = String(m.blocksTotal);
    el('kpiBlockBreak').textContent = `rl ${m.rateLimitHitsTotal} · hp ${m.honeypotHitsTotal}`;
    const rate = m.requestsTotal > 0 ? ((m.blocksTotal / m.requestsTotal) * 100).toFixed(1) : '0.0';
    el('kpiBlockRate').textContent = `${rate}%`;
    const sc = m.requestsByStatusClass || {};
    el('kpiStatusSplit').textContent = `2xx ${sc['2xx'] || 0} · 4xx ${sc['4xx'] || 0} · 5xx ${sc['5xx'] || 0}`;
    el('kpiBans').textContent = String(bans.length);
    el('kpiBanHits').textContent = `ban hits ${m.banBlocksTotal}`;
    el('kpiP95').textContent = `${m.latency.p95Ms}ms`;
    el('kpiLatSub').textContent = `p50 ${m.latency.p50Ms} · p99 ${m.latency.p99Ms} · avg ${m.latency.avgMs}`;

    el('wafBadge').textContent = String(data.mode || 'enforce').toUpperCase();
    el('wafBadge').className = `chip ${data.mode === 'enforce' ? 'chip-emerald' : 'chip-amber'}`;

    renderChart();

    const cats = Object.entries(m.blocksByCategory || {}).slice(0, 8);
    el('catTotalLabel').textContent = `${m.blocksTotal} total`;
    renderBars('categoryBars', cats, 'bar-fill');

    const allBuckets = m.latency.buckets || [];
    const shownBuckets = allBuckets.slice(0, 5);
    const nonCum = shownBuckets.map((b, idx) => {
      const prev = idx > 0 ? shownBuckets[idx - 1].count : 0;
      return [`≤ ${b.le}ms`, Math.max(0, b.count - prev)];
    });
    if (allBuckets.length > 5) {
      const lastShown = shownBuckets[shownBuckets.length - 1];
      const infBucket = allBuckets[allBuckets.length - 1];
      nonCum.push([`> ${lastShown.le}ms`, Math.max(0, infBucket.count - lastShown.count)]);
    }
    el('uptimeLabel').textContent = `uptime ${m.uptimeSec}s`;
    renderBars('latencyBars', nonCum, 'bar-fill-sky');
    el('latMin').textContent = `${m.latency.minMs}ms`;
    el('latP50').textContent = `${m.latency.p50Ms}ms`;
    el('latP95').textContent = `${m.latency.p95Ms}ms`;
    el('latP99').textContent = `${m.latency.p99Ms}ms`;
    el('latMax').textContent = `${m.latency.maxMs}ms`;

    // Recent blocks
    const rbBody = el('ovRecentBlocks');
    rbBody.textContent = '';
    const blocks = events.filter((e) => e.action === 'block' || e.action === 'ban' || e.action === 'rate_limit').slice(0, 6);
    if (!blocks.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td'); td.colSpan = 4; td.className = 'empty-cell'; td.textContent = 'No threats blocked yet.';
      tr.appendChild(td); rbBody.appendChild(tr);
    } else {
      for (const ev of blocks) {
        const tr = document.createElement('tr');
        tr.addEventListener('click', () => openEventInspector(ev));
        const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = fmtTime(ev.timestamp);
        const c2 = document.createElement('td'); c2.appendChild(makeChip(ev.ruleId, 'chip-rose'));
        const c3 = document.createElement('td'); c3.className = 'mono'; c3.textContent = ev.clientIp;
        const c4 = document.createElement('td'); c4.className = 'mono'; c4.textContent = ev.path;
        tr.append(c1, c2, c3, c4);
        rbBody.appendChild(tr);
      }
    }

    // Top offenders
    const toBody = el('ovTopOffenders');
    toBody.textContent = '';
    const offenders = (m.topOffendingIps || []).slice(0, 6);
    if (!offenders.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td'); td.colSpan = 4; td.className = 'empty-cell'; td.textContent = 'No offenders recorded yet.';
      tr.appendChild(td); toBody.appendChild(tr);
    } else {
      const bannedSet = new Set(bans.map((b) => b.ip));
      for (const o of offenders) {
        const tr = document.createElement('tr');
        const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = o.ip;
        const c2 = document.createElement('td'); c2.className = 'mono text-rose'; c2.textContent = String(o.blocks);
        const c3 = document.createElement('td'); c3.className = 'mono'; c3.textContent = o.lastRule;
        const c4 = document.createElement('td');
        const isBanned = bannedSet.has(o.ip);
        const act = document.createElement('button');
        act.type = 'button';
        act.className = `btn btn-sm ${isBanned ? '' : 'btn-rose'}`;
        act.textContent = isBanned ? 'Unban' : 'Ban';
        act.addEventListener('click', async (e) => {
          e.stopPropagation();
          const res = isBanned ? await api.unbanIp(o.ip) : await api.banIp(o.ip, 3600, `Top offender (${o.blocks} blocks)`);
          toast(res.message);
          void refreshOverview();
        });
        c4.appendChild(act);
        tr.append(c1, c2, c3, c4);
        toBody.appendChild(tr);
      }
    }

    renderTrafficTable(traffic);
    renderThreatsTable(events);
    renderBansTable(bans);
  }

  function openEventInspector(ev) {
    openInspector(
      ev.ruleId,
      [
        ['Timestamp', new Date(ev.timestamp).toLocaleString()],
        ['Event Type', ev.eventType],
        ['Category', ev.category],
        ['Severity', ev.severity],
        ['Action', ev.action],
        ['Client IP', ev.clientIp],
        ['Request', `${ev.method} ${ev.path}`],
        ['Matched Target', ev.matchedTarget || '-'],
        ['Request ID', ev.requestId],
        ['User-Agent', ev.userAgent],
        ['Message', ev.message],
        ['Ban Duration', ev.banDurationSec ? `${ev.banDurationSec}s` : null],
      ],
      ev.payloadExcerpt || null,
      ev.clientIp,
    );
  }

  function openTrafficInspector(r) {
    openInspector(
      `${r.method} ${r.path}`,
      [
        ['Timestamp', new Date(r.timestamp).toLocaleString()],
        ['Status', String(r.status)],
        ['Action', r.action],
        ['Rule ID', r.ruleId || '-'],
        ['Client IP', r.clientIp],
        ['Query', r.query || '-'],
        ['Route', r.route || '-'],
        ['Upstream', r.upstream || '-'],
        ['Latency', `${r.durationMs}ms`],
        ['Bytes In / Out', `${r.bytesIn} / ${r.bytesOut}`],
        ['Request ID', r.requestId],
        ['User-Agent', r.userAgent],
      ],
      null,
      r.clientIp,
    );
  }

  function renderTrafficTable(traffic) {
    const q = el('trafficSearch').value.trim().toLowerCase();
    const rows = traffic.filter((r) => {
      if (trafficFilter !== 'all' && r.action !== trafficFilter) return false;
      if (!q) return true;
      return `${r.clientIp} ${r.method} ${r.path} ${r.query} ${r.ruleId || ''} ${r.route || ''}`.toLowerCase().includes(q);
    });
    const tbody = el('trafficBody');
    tbody.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td'); td.colSpan = 8; td.className = 'empty-cell'; td.textContent = 'No matching traffic.';
      tr.appendChild(td); tbody.appendChild(tr);
      return;
    }
    for (const r of rows) {
      const tr = document.createElement('tr');
      tr.addEventListener('click', () => openTrafficInspector(r));
      const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = fmtTime(r.timestamp);
      const c2 = document.createElement('td'); c2.appendChild(makeChip(r.method, 'chip-muted'));
      const c3 = document.createElement('td'); c3.className = 'mono'; c3.textContent = r.query ? `${r.path}?${r.query}` : r.path;
      const c4 = document.createElement('td'); c4.className = 'mono'; c4.textContent = r.clientIp;
      const c5 = document.createElement('td'); c5.appendChild(makeChip(String(r.status), statusVariant(r.status)));
      const c6 = document.createElement('td'); c6.appendChild(makeChip(r.action, actionVariant(r.action)));
      const c7 = document.createElement('td'); c7.className = 'mono'; c7.textContent = `${r.durationMs}ms`;
      const c8 = document.createElement('td'); c8.className = 'mono-muted'; c8.textContent = r.route || '-';
      tr.append(c1, c2, c3, c4, c5, c6, c7, c8);
      tbody.appendChild(tr);
    }
  }

  function renderThreatsTable(events) {
    const cat = el('threatCategoryFilter').value;
    const q = el('threatSearch').value.trim().toLowerCase();
    const rows = events.filter((e) => {
      if (cat !== 'all' && e.category !== cat) return false;
      if (!q) return true;
      return `${e.ruleId} ${e.clientIp} ${e.path} ${e.payloadExcerpt || ''} ${e.message}`.toLowerCase().includes(q);
    });
    const tbody = el('threatsBody');
    tbody.textContent = '';
    if (!rows.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td'); td.colSpan = 8; td.className = 'empty-cell'; td.textContent = 'No matching threat events.';
      tr.appendChild(td); tbody.appendChild(tr);
      return;
    }
    for (const ev of rows) {
      const tr = document.createElement('tr');
      tr.addEventListener('click', () => openEventInspector(ev));
      const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = fmtTime(ev.timestamp);
      const c2 = document.createElement('td'); c2.appendChild(makeChip(ev.severity, severityVariant(ev.severity)));
      const c3 = document.createElement('td'); c3.className = 'mono'; c3.textContent = ev.ruleId;
      const c4 = document.createElement('td'); c4.className = 'mono'; c4.textContent = ev.clientIp;
      const c5 = document.createElement('td'); c5.className = 'mono-muted'; c5.textContent = ev.matchedTarget || '-';
      const c6 = document.createElement('td'); c6.className = 'mono'; c6.textContent = ev.path;
      const c7 = document.createElement('td'); c7.className = 'excerpt-cell'; c7.textContent = ev.payloadExcerpt || ev.message || '';
      const c8 = document.createElement('td');
      if (ev.clientIp && ev.clientIp !== 'local') {
        const b = document.createElement('button');
        b.type = 'button'; b.className = 'btn btn-sm btn-rose'; b.textContent = 'Ban';
        b.addEventListener('click', async (e) => {
          e.stopPropagation();
          const res = await api.banIp(ev.clientIp, 3600, ev.message || ev.ruleId);
          toast(res.message);
          void refreshOverview();
        });
        c8.appendChild(b);
      }
      tr.append(c1, c2, c3, c4, c5, c6, c7, c8);
      tbody.appendChild(tr);
    }
  }

  function renderBansTable(bans) {
    el('bansSummary').textContent = `${bans.length} active`;
    const tbody = el('bansBody');
    tbody.textContent = '';
    if (!bans.length) {
      const tr = document.createElement('tr');
      const td = document.createElement('td'); td.colSpan = 7; td.className = 'empty-cell'; td.textContent = 'No active IP bans.';
      tr.appendChild(td); tbody.appendChild(tr);
      return;
    }
    for (const ban of bans) {
      const tr = document.createElement('tr');
      const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = ban.ip;
      const c2 = document.createElement('td'); c2.appendChild(makeChip(ban.manual ? 'manual' : 'auto', ban.manual ? 'chip-sky' : 'chip-rose'));
      const c3 = document.createElement('td'); c3.textContent = ban.reason;
      const c4 = document.createElement('td'); c4.className = 'mono-muted'; c4.textContent = ban.ruleId;
      const c5 = document.createElement('td'); c5.className = 'mono'; c5.textContent = `${ban.remainingSec}s`;
      const c6 = document.createElement('td'); c6.className = 'mono'; c6.textContent = `#${ban.banCount}`;
      const c7 = document.createElement('td');
      const btn = document.createElement('button');
      btn.type = 'button'; btn.className = 'btn btn-sm'; btn.textContent = 'Unban';
      btn.addEventListener('click', async () => {
        const res = await api.unbanIp(ban.ip);
        toast(res.message);
        void refreshOverview();
      });
      c7.appendChild(btn);
      tr.append(c1, c2, c3, c4, c5, c6, c7);
      tbody.appendChild(tr);
    }
  }

  async function refreshRoutesView() {
    if (status?.state !== 'running') return;
    const [sum, ready] = await Promise.all([api.getConfigSummary(), api.getReady()]);
    configSummary = sum;
    readyData = ready;
    if (!sum) return;

    const st = sum.status || {};
    el('cfgStatusLine').textContent = `config v${st.version ?? '?'} · reloads: ${st.reloadCount ?? 0} · mode: ${sum.mode} · listen: ${sum.server.host}:${sum.server.port}`;
    el('rulesModeLabel').textContent = `mode: ${sum.mode}`;

    const healthMap = new Map();
    if (ready && Array.isArray(ready.upstreams)) {
      for (const u of ready.upstreams) healthMap.set(u.name, u);
    }

    const upGrid = el('upstreamsGrid');
    upGrid.textContent = '';
    for (const u of sum.upstreams || []) {
      const h = healthMap.get(u.name);
      const card = document.createElement('div');
      card.className = 'up-card';
      const top = document.createElement('div');
      top.className = 'up-top';
      const nm = document.createElement('span'); nm.className = 'up-name'; nm.textContent = u.name;
      top.append(nm, makeChip(h?.healthy ? `healthy · ${h.latencyMs}ms` : 'unreachable', h?.healthy ? 'chip-emerald' : 'chip-rose'));
      const url = document.createElement('div'); url.className = 'up-url'; url.textContent = u.url;
      const meta = document.createElement('div'); meta.className = 'up-meta'; meta.textContent = `keepAlive=${u.keepAlive} · maxSockets=${u.maxSockets} · timeout=${u.timeoutMs}ms`;
      card.append(top, url, meta);
      upGrid.appendChild(card);
    }

    const rBody = el('routesBody');
    rBody.textContent = '';
    for (const r of sum.routes || []) {
      const tr = document.createElement('tr');
      const c1 = document.createElement('td'); c1.className = 'mono'; c1.textContent = r.name;
      const c2 = document.createElement('td'); c2.className = 'mono'; c2.textContent = r.pathPrefix;
      const c3 = document.createElement('td'); c3.className = 'mono-muted'; c3.textContent = r.upstream;
      const c4 = document.createElement('td'); c4.appendChild(makeChip(r.rateLimitTier, r.rateLimitTier === 'auth' ? 'chip-amber' : 'chip-muted'));
      const flags = [];
      if (r.websocket) flags.push('ws');
      if (r.stripPrefix) flags.push('strip');
      if (r.requireAdminAuth) flags.push('auth');
      if (!r.inspectBody) flags.push('stream');
      const c5 = document.createElement('td'); c5.className = 'mono-muted'; c5.textContent = flags.join(', ') || '-';
      tr.append(c1, c2, c3, c4, c5);
      rBody.appendChild(tr);
    }

    const rm = el('rulesMatrix');
    rm.textContent = '';
    for (const [key, enabled] of Object.entries(sum.rules || {})) {
      const chip = document.createElement('div');
      chip.className = `rule-chip ${enabled ? 'on' : 'off'}`;
      const nm = document.createElement('span'); nm.textContent = key;
      const stChip = document.createElement('span');
      stChip.className = enabled ? 'text-emerald' : 'mono-muted';
      stChip.textContent = enabled ? 'ON' : 'OFF';
      chip.append(nm, stChip);
      rm.appendChild(chip);
    }
  }

  function renderConsole() {
    const q = el('logSearch').value.trim().toLowerCase();
    const out = el('consoleOutput');
    out.textContent = '';
    for (const l of logs) {
      if (logFilter === 'stderr' && l.stream !== 'stderr') continue;
      if (logFilter !== 'all' && logFilter !== 'stderr' && l.source !== logFilter) continue;
      if (q && !`${l.source} ${l.text}`.toLowerCase().includes(q)) continue;
      appendLogDom(out, l);
    }
    if (!pauseScroll) out.scrollTop = out.scrollHeight;
  }

  function appendLogDom(out, l) {
    const row = document.createElement('div');
    row.className = 'log-row';
    const ts = document.createElement('span'); ts.className = 'log-ts'; ts.textContent = fmtTime(l.timestamp);
    const tag = document.createElement('span'); tag.className = `log-tag tag-${l.source}`; tag.textContent = `[${l.source}]`;
    const msg = document.createElement('span'); msg.className = `log-msg ${l.stream === 'stderr' ? 'log-err' : ''}`; msg.textContent = l.text;
    row.append(ts, tag, msg);
    out.appendChild(row);
  }

  function onIncomingLog(l) {
    logs.push(l);
    if (logs.length > 500) logs.shift();
    const q = el('logSearch').value.trim().toLowerCase();
    if (logFilter === 'stderr' && l.stream !== 'stderr') return;
    if (logFilter !== 'all' && logFilter !== 'stderr' && l.source !== logFilter) return;
    if (q && !`${l.source} ${l.text}`.toLowerCase().includes(q)) return;
    const out = el('consoleOutput');
    appendLogDom(out, l);
    while (out.childElementCount > 500) out.removeChild(out.firstChild);
    if (!pauseScroll) out.scrollTop = out.scrollHeight;
  }

  async function refreshOverview() {
    if (status?.state !== 'running') return;
    const data = await api.getOverview();
    if (!data) return;
    overview = data;
    pushSeriesPoint(data.metrics);
    renderOverviewView(data);
  }

  function startPolling() {
    stopPolling();
    void refreshOverview();
    pollTimer = setInterval(() => void refreshOverview(), 1500);
  }

  function stopPolling() {
    if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
  }

  async function toggleShield() {
    if (status?.state === 'running') {
      await api.stop();
      toast('Shield stopped');
    } else {
      try {
        await api.start();
        toast('Shield active');
      } catch (err) {
        toast(err?.message || 'Failed to start', 5000);
      }
    }
  }

  async function init() {
    document.querySelectorAll('.nav-item').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.view)));
    document.querySelectorAll('[data-jump]').forEach((b) => b.addEventListener('click', () => switchView(b.dataset.jump)));
    document.querySelectorAll('input[name="configMode"]').forEach((r) => r.addEventListener('change', updateModeFields));

    el('shieldToggleBtn').addEventListener('click', () => void toggleShield());
    el('heroStartBtn').addEventListener('click', () => void toggleShield());
    el('heroSettingsBtn').addEventListener('click', () => switchView('settings'));
    el('restartBtn').addEventListener('click', async () => {
      try { await api.restart(); toast('Restarted'); } catch (e) { toast(e?.message || 'Restart failed', 5000); }
    });
    el('sampleBtn').addEventListener('click', async () => {
      toast('Simulating traffic & attacks…');
      const res = await api.fireSampleTraffic();
      toast(res.ok ? `Sent ${res.results.length} test requests` : res.results[0] || 'Failed');
      setTimeout(() => void refreshOverview(), 200);
    });
    const doReload = async () => {
      const res = await api.reloadConfig();
      toast(res.message);
      void refreshRoutesView();
    };
    el('reloadBtn').addEventListener('click', () => void doReload());
    el('routesReloadBtn').addEventListener('click', () => void doReload());
    el('routesOpenCfgBtn').addEventListener('click', () => void api.openConfigFile());
    el('browserBtn').addEventListener('click', () => {
      if (status?.dashboardUrl) void api.openInBrowser(status.dashboardUrl);
    });
    el('openLogsBtn').addEventListener('click', () => void api.openLogsFolder());

    // Traffic filters
    document.querySelectorAll('#trafficFilters .fp').forEach((b) => {
      b.addEventListener('click', () => {
        trafficFilter = b.dataset.tfilter;
        document.querySelectorAll('#trafficFilters .fp').forEach((x) => x.classList.toggle('active', x === b));
        if (overview) renderTrafficTable(overview.recentTraffic || []);
      });
    });
    el('trafficSearch').addEventListener('input', () => {
      if (overview) renderTrafficTable(overview.recentTraffic || []);
    });

    // Threat filters
    el('threatCategoryFilter').addEventListener('change', () => {
      if (overview) renderThreatsTable(overview.recentEvents || []);
    });
    el('threatSearch').addEventListener('input', () => {
      if (overview) renderThreatsTable(overview.recentEvents || []);
    });

    // Manual ban form
    el('banForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const ip = el('banIpInput').value.trim();
      const dur = Number(el('banDurationSelect').value) || 3600;
      const reason = el('banReasonInput').value.trim() || 'Manual admin ban';
      if (!ip) return;
      const res = await api.banIp(ip, dur, reason);
      toast(res.message);
      if (res.ok) el('banIpInput').value = '';
      void refreshOverview();
    });

    // Console filters
    document.querySelectorAll('#logFilters .fp').forEach((b) => {
      b.addEventListener('click', () => {
        logFilter = b.dataset.lfilter;
        document.querySelectorAll('#logFilters .fp').forEach((x) => x.classList.toggle('active', x === b));
        renderConsole();
      });
    });
    el('logSearch').addEventListener('input', renderConsole);
    el('pauseLogBtn').addEventListener('click', () => {
      pauseScroll = !pauseScroll;
      el('pauseLogBtn').textContent = pauseScroll ? 'Resume Scroll' : 'Pause Scroll';
    });
    el('copyLogsBtn').addEventListener('click', async () => {
      await navigator.clipboard.writeText(logs.map((l) => `${l.timestamp} [${l.source}] ${l.text}`).join('\n'));
      toast('Logs copied');
    });
    el('clearLogsBtn').addEventListener('click', async () => {
      await api.clearLogs();
      logs = [];
      renderConsole();
    });

    // Settings
    el('browseBtn').addEventListener('click', async () => {
      const p = await api.pickConfigFile();
      if (p) el('configPath').value = p;
    });
    el('settingsForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const saved = await api.saveSettings(readSettingsForm());
      populateSettings(saved);
      toast('Settings saved');
    });
    el('saveRestartBtn').addEventListener('click', async () => {
      try {
        const saved = await api.saveSettings(readSettingsForm());
        populateSettings(saved);
        await api.restart(saved);
        switchView('overview');
        toast('Applied & started');
      } catch (err) {
        toast(err?.message || 'Failed to start', 5000);
      }
    });

    // Inspector drawer
    el('closeDrawerBtn').addEventListener('click', () => { el('inspectorDrawer').hidden = true; });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !el('inspectorDrawer').hidden) el('inspectorDrawer').hidden = true;
    });

    api.onStatus(renderStatus);
    api.onLog(onIncomingLog);

    const [s, st, l] = await Promise.all([api.getSettings(), api.getStatus(), api.getLogs()]);
    populateSettings(s);
    logs = l;
    renderConsole();
    renderStatus(st);
  }

  init();
})();
