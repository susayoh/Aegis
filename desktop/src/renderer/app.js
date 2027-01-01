(() => {
  const api = window.aegisDesktop;
  const el = (id) => document.getElementById(id);

  let currentSettings = null;
  let currentStatus = null;
  let loadedDashboardUrl = null;
  let allLogs = [];
  let activeView = 'dashboard';
  let activeRail = 'events';
  let pollTimer = null;

  function showToast(msg, ms = 3200) {
    const t = el('toast');
    t.textContent = msg;
    if (showToast._timer) clearTimeout(showToast._timer);
    if (msg) {
      showToast._timer = setTimeout(() => {
        t.textContent = '';
      }, ms);
    }
  }

  function shortTime(iso) {
    try {
      return new Date(iso).toLocaleTimeString([], { hour12: false });
    } catch {
      return String(iso || '');
    }
  }

  function setActiveSegButtons() {
    if (!currentSettings) return;
    document.querySelectorAll('[data-mode]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.mode === currentSettings.configMode);
    });
    document.querySelectorAll('[data-waf]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.waf === currentSettings.securityMode);
    });
    const modeLabel = currentSettings.configMode === 'demo'
      ? 'Demo · WAF'
      : currentSettings.configMode === 'file'
        ? 'File · WAF'
        : 'Proxy · WAF';
    el('modePill').textContent = `${modeLabel} · ${currentSettings.securityMode}`;
    el('rrUpstreamInput').disabled = currentSettings.configMode !== 'quick';
    el('rrConfigPath').textContent =
      currentSettings.configMode === 'file'
        ? currentSettings.configPath || '(no file selected)'
        : `managed (${currentSettings.configMode})`;
  }

  function populateSettingsUI(s) {
    currentSettings = s;
    el('rrUpstreamInput').value = s.upstreamUrl || 'http://127.0.0.1:3000';
    el('rrPortInput').value = String(s.listenPort || 8080);
    el('upstreamUrl').value = s.upstreamUrl || 'http://127.0.0.1:3000';
    el('configPath').value = s.configPath || '';
    el('demoWebPort').value = String(s.demoWebPort || 13000);
    el('demoApiPort').value = String(s.demoApiPort || 13001);
    el('securityMode').value = s.securityMode || 'enforce';
    el('listenPort').value = String(s.listenPort || 8080);
    el('adminApiKey').value = s.adminApiKey || '';
    el('autoStart').checked = Boolean(s.autoStart);
    el('minimizeToTray').checked = s.minimizeToTray !== false;
    setActiveSegButtons();
  }

  function readModalSettings() {
    return {
      ...currentSettings,
      upstreamUrl: el('upstreamUrl').value.trim() || 'http://127.0.0.1:3000',
      configPath: el('configPath').value.trim(),
      demoWebPort: Number(el('demoWebPort').value) || 13000,
      demoApiPort: Number(el('demoApiPort').value) || 13001,
      securityMode: el('securityMode').value === 'monitor' ? 'monitor' : 'enforce',
      listenPort: Number(el('listenPort').value) || 8080,
      adminApiKey: el('adminApiKey').value.trim(),
      autoStart: el('autoStart').checked,
      minimizeToTray: el('minimizeToTray').checked,
    };
  }

  async function patchAndSave(patch) {
    const saved = await api.saveSettings(patch);
    populateSettingsUI(saved);
    return saved;
  }

  function switchView(name) {
    activeView = name;
    document.querySelectorAll('[data-view]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === name);
    });
    syncCenterPanels();
  }

  function switchRail(name) {
    activeRail = name;
    document.querySelectorAll('[data-rail]').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.rail === name);
    });
    el('railEvents').hidden = name !== 'events';
    el('railBans').hidden = name !== 'bans';
    el('railHint').textContent = name === 'events' ? 'Live security events' : 'Active temporary bans';
  }

  function syncCenterPanels() {
    const running = currentStatus?.state === 'running' && Boolean(currentStatus.dashboardUrl);
    el('emptyState').hidden = running;
    el('dashboardFrame').hidden = !running || activeView !== 'dashboard';
    el('trafficView').hidden = !running || activeView !== 'traffic';

    if (running && currentStatus.dashboardUrl && loadedDashboardUrl !== currentStatus.dashboardUrl) {
      loadedDashboardUrl = currentStatus.dashboardUrl;
      el('dashboardFrame').src = currentStatus.dashboardUrl;
    }
    if (!running) {
      loadedDashboardUrl = null;
    }
  }

  function renderStatus(status) {
    currentStatus = status;
    const labels = {
      stopped: 'Stopped',
      starting: 'Starting…',
      running: 'Engine ready',
      error: 'Error',
    };
    const pillClass = `chip chip-status-${status.state}`;
    el('enginePill').className = pillClass;
    el('modalStateBadge').className = pillClass;
    el('statusLabel').textContent = labels[status.state] || status.state;
    el('modalStateBadge').textContent = labels[status.state] || status.state;

    const running = status.state === 'running';
    const busy = status.state === 'starting';

    el('startBtn').disabled = running || busy;
    el('stopBtn').disabled = !running && !busy;
    el('restartBtn').disabled = !running;
    el('sampleBtn').disabled = !running;
    el('reloadBtn').disabled = !running;
    el('browserBtn').disabled = !status.dashboardUrl;

    const toggleBtn = el('primaryToggleBtn');
    toggleBtn.textContent = running ? 'Stop Aegis' : busy ? 'Starting…' : 'Start Aegis';
    toggleBtn.disabled = busy;

    el('engineMeta').textContent = running
      ? `${status.url} · pid ${status.pid ?? '?'}`
      : status.state === 'starting'
        ? 'starting proxy…'
        : `aegis-cli · ${status.state}`;

    const errBox = el('errorBox');
    if (status.state === 'error' && status.lastError) {
      errBox.hidden = false;
      errBox.textContent = status.lastError;
    } else {
      errBox.hidden = true;
    }

    syncCenterPanels();

    if (running) {
      startOverviewPolling();
    } else {
      stopOverviewPolling();
    }
  }

  function renderOverview(data) {
    if (!data || !data.metrics) return;
    const m = data.metrics;
    el('topCounters').textContent = `${m.blocksTotal} blocked · ${m.requestsTotal} req`;
    el('latencyReadout').textContent = `p50 ${m.latency.p50Ms}ms · p95 ${m.latency.p95Ms}ms · p99 ${m.latency.p99Ms}ms`;

    const events = data.recentEvents || [];
    const bans = data.bans || [];
    el('eventsCount').textContent = String(events.length);
    el('bansCount').textContent = String(bans.length);

    // Render left rail: Events
    const evRoot = el('railEvents');
    evRoot.textContent = '';
    if (events.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'rail-empty';
      empty.textContent = 'No security events yet.';
      evRoot.appendChild(empty);
    } else {
      for (const ev of events.slice(0, 40)) {
        const card = document.createElement('div');
        card.className = 'rail-card';

        const top = document.createElement('div');
        top.className = 'rail-card-top';
        const rule = document.createElement('span');
        rule.className = 'rail-rule';
        rule.textContent = ev.ruleId;
        const tm = document.createElement('span');
        tm.className = 'rail-time';
        tm.textContent = shortTime(ev.timestamp);
        top.appendChild(rule);
        top.appendChild(tm);

        const meta = document.createElement('div');
        meta.className = 'rail-meta';
        meta.textContent = `${ev.clientIp} · ${ev.method} ${ev.path}`;

        card.appendChild(top);
        card.appendChild(meta);

        if (ev.payloadExcerpt) {
          const ex = document.createElement('div');
          ex.className = 'rail-excerpt';
          ex.textContent = ev.payloadExcerpt;
          card.appendChild(ex);
        }

        const foot = document.createElement('div');
        foot.className = 'rail-card-foot';
        const badge = document.createElement('span');
        badge.className = `rail-badge ${ev.action === 'block' || ev.action === 'ban' ? 'bad' : 'warn'}`;
        badge.textContent = `● ${ev.eventType}`;
        foot.appendChild(badge);
        card.appendChild(foot);

        evRoot.appendChild(card);
      }
    }

    // Render left rail: Bans
    const bansRoot = el('railBans');
    bansRoot.textContent = '';
    if (bans.length === 0) {
      const empty = document.createElement('div');
      empty.className = 'rail-empty';
      empty.textContent = 'No active IP bans.';
      bansRoot.appendChild(empty);
    } else {
      for (const ban of bans) {
        const card = document.createElement('div');
        card.className = 'rail-card';

        const top = document.createElement('div');
        top.className = 'rail-card-top';
        const ip = document.createElement('span');
        ip.className = 'rail-rule';
        ip.textContent = ban.ip;
        const rem = document.createElement('span');
        rem.className = 'rail-time';
        rem.textContent = `${ban.remainingSec}s`;
        top.appendChild(ip);
        top.appendChild(rem);

        const meta = document.createElement('div');
        meta.className = 'rail-meta';
        meta.textContent = ban.reason;

        const foot = document.createElement('div');
        foot.className = 'rail-card-foot';
        const badge = document.createElement('span');
        badge.className = 'rail-badge bad';
        badge.textContent = `ban #${ban.banCount}`;
        const unbanBtn = document.createElement('button');
        unbanBtn.type = 'button';
        unbanBtn.className = 'link-muted';
        unbanBtn.textContent = 'unban';
        unbanBtn.addEventListener('click', async () => {
          const res = await api.unbanIp(ban.ip);
          showToast(res.message);
          void refreshOverview();
        });
        foot.appendChild(badge);
        foot.appendChild(unbanBtn);

        card.appendChild(top);
        card.appendChild(meta);
        card.appendChild(foot);
        bansRoot.appendChild(card);
      }
    }

    // Render Traffic table
    const tbody = el('trafficTableBody');
    tbody.textContent = '';
    const traffic = data.recentTraffic || [];
    if (traffic.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 8;
      td.className = 'td-empty';
      td.textContent = 'No traffic yet.';
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      for (const req of traffic.slice(0, 80)) {
        const tr = document.createElement('tr');
        const cells = [
          shortTime(req.timestamp),
          req.clientIp,
          req.method,
          req.query ? `${req.path}?${req.query}` : req.path,
          String(req.status),
          req.action,
          `${req.durationMs}ms`,
          req.route || '-',
        ];
        for (const val of cells) {
          const td = document.createElement('td');
          td.textContent = val;
          tr.appendChild(td);
        }
        tbody.appendChild(tr);
      }
    }
  }

  async function refreshOverview() {
    if (currentStatus?.state !== 'running') return;
    const data = await api.getOverview();
    if (data) renderOverview(data);
  }

  function startOverviewPolling() {
    stopOverviewPolling();
    void refreshOverview();
    pollTimer = setInterval(() => void refreshOverview(), 2000);
  }

  function stopOverviewPolling() {
    if (pollTimer) {
      clearInterval(pollTimer);
      pollTimer = null;
    }
  }

  function appendLogLine(line) {
    allLogs.push(line);
    if (allLogs.length > 500) allLogs.shift();

    const viewer = el('logViewer');
    const row = document.createElement('div');
    row.className = 'log-line';

    const ts = document.createElement('span');
    ts.className = 'log-time';
    ts.textContent = shortTime(line.timestamp);

    const src = document.createElement('span');
    src.className = `log-src src-${line.source}`;
    src.textContent = `[${line.source}]`;

    const text = document.createElement('span');
    text.className = `log-text ${line.stream === 'stderr' ? 'log-stderr' : ''}`;
    text.textContent = line.text;

    row.appendChild(ts);
    row.appendChild(src);
    row.appendChild(text);
    viewer.appendChild(row);
    while (viewer.childElementCount > 500) {
      viewer.removeChild(viewer.firstChild);
    }
    viewer.scrollTop = viewer.scrollHeight;
  }

  function openSettings() {
    populateSettingsUI(currentSettings);
    el('settingsModal').hidden = false;
  }

  function closeSettings() {
    el('settingsModal').hidden = true;
  }

  async function startAegis() {
    try {
      await api.start();
      showToast('Aegis started.');
    } catch (err) {
      showToast(err?.message || 'Start failed.', 5000);
    }
  }

  async function stopAegis() {
    await api.stop();
    showToast('Aegis stopped.');
  }

  async function init() {
    document.querySelectorAll('[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    });
    document.querySelectorAll('[data-rail]').forEach((btn) => {
      btn.addEventListener('click', () => switchRail(btn.dataset.rail));
    });

    document.querySelectorAll('[data-mode]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await patchAndSave({ configMode: btn.dataset.mode });
        showToast(`Launch mode: ${btn.dataset.mode}`);
      });
    });

    document.querySelectorAll('[data-waf]').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await patchAndSave({ securityMode: btn.dataset.waf });
        showToast(`WAF mode: ${btn.dataset.waf}`);
      });
    });

    el('rrUpstreamInput').addEventListener('change', async () => {
      await patchAndSave({ upstreamUrl: el('rrUpstreamInput').value.trim() });
      showToast('Upstream saved.');
    });

    el('rrPortInput').addEventListener('change', async () => {
      await patchAndSave({ listenPort: Number(el('rrPortInput').value) || 8080 });
      showToast('Port saved.');
    });

    el('primaryToggleBtn').addEventListener('click', () => {
      if (currentStatus?.state === 'running') void stopAegis();
      else void startAegis();
    });
    el('startBtn').addEventListener('click', () => void startAegis());
    el('emptyStartBtn').addEventListener('click', () => void startAegis());
    el('stopBtn').addEventListener('click', () => void stopAegis());
    el('restartBtn').addEventListener('click', async () => {
      try {
        await api.restart();
        showToast('Restarted.');
      } catch (err) {
        showToast(err?.message || 'Restart failed.', 5000);
      }
    });

    el('sampleBtn').addEventListener('click', async () => {
      showToast('Sending sample traffic…');
      const res = await api.fireSampleTraffic();
      showToast(res.ok ? `Sent ${res.results.length} requests` : res.results[0] || 'Failed.');
      setTimeout(() => void refreshOverview(), 200);
    });
    el('reloadBtn').addEventListener('click', async () => {
      const res = await api.reloadConfig();
      showToast(res.message);
    });
    el('refreshOverviewBtn').addEventListener('click', () => void refreshOverview());
    el('browserBtn').addEventListener('click', () => {
      if (currentStatus?.dashboardUrl) void api.openInBrowser(currentStatus.dashboardUrl);
    });
    el('openCfgBtn').addEventListener('click', () => void api.openConfigFile());
    el('openLogsBtn').addEventListener('click', () => void api.openLogsFolder());

    const handleBrowse = async () => {
      const picked = await api.pickConfigFile();
      if (picked) {
        await patchAndSave({ configPath: picked, configMode: 'file' });
        showToast('Config file selected.');
      }
    };
    el('rrBrowseBtn').addEventListener('click', () => void handleBrowse());
    el('browseBtn').addEventListener('click', () => void handleBrowse());

    el('copyLogsBtn').addEventListener('click', async () => {
      const txt = allLogs.map((l) => `${l.timestamp} [${l.source}] ${l.text}`).join('\n');
      await navigator.clipboard.writeText(txt);
      showToast('Logs copied.');
    });
    el('clearLogsBtn').addEventListener('click', async () => {
      await api.clearLogs();
      allLogs = [];
      el('logViewer').textContent = '';
    });

    el('settingsBtn').addEventListener('click', openSettings);
    el('allSettingsLink').addEventListener('click', openSettings);
    el('emptySettingsBtn').addEventListener('click', openSettings);
    el('closeSettingsBtn').addEventListener('click', closeSettings);
    el('settingsModal').addEventListener('click', (e) => {
      if (e.target === el('settingsModal')) closeSettings();
    });
    document.addEventListener('keydown', (e) => {
      if (e.key === 'Escape' && !el('settingsModal').hidden) closeSettings();
    });

    el('saveSettingsBtn').addEventListener('click', async () => {
      await patchAndSave(readModalSettings());
      showToast('Settings saved.');
      closeSettings();
    });
    el('saveAndRestartBtn').addEventListener('click', async () => {
      try {
        const saved = await patchAndSave(readModalSettings());
        closeSettings();
        await api.restart(saved);
        showToast('Applied & restarted.');
      } catch (err) {
        showToast(err?.message || 'Restart failed.', 5000);
      }
    });

    api.onStatus(renderStatus);
    api.onLog(appendLogLine);

    const [settings, status, logs] = await Promise.all([
      api.getSettings(),
      api.getStatus(),
      api.getLogs(),
    ]);
    populateSettingsUI(settings);
    logs.forEach(appendLogLine);
    renderStatus(status);
  }

  init();
})();
