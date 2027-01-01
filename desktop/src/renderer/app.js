(() => {
  const api = window.aegisDesktop;
  const el = (id) => document.getElementById(id);

  let currentStatus = null;
  let loadedDashboardUrl = null;
  let allLogs = [];

  function showToast(msg, ms = 3500) {
    const t = el('toast');
    t.textContent = msg;
    if (showToast._timer) clearTimeout(showToast._timer);
    if (msg) {
      showToast._timer = setTimeout(() => {
        t.textContent = '';
      }, ms);
    }
  }

  function switchTab(tabName) {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.tab === tabName);
    });
    document.querySelectorAll('.tab').forEach((sec) => {
      sec.classList.toggle('active', sec.id === `tab-${tabName}`);
    });
  }

  function updateModeVisibility() {
    const checked = document.querySelector('input[name="configMode"]:checked');
    const mode = checked ? checked.value : 'demo';
    el('quickFields').hidden = mode === 'file';
    el('fileFields').hidden = mode !== 'file';
    el('demoPorts').hidden = mode !== 'demo';
    el('upstreamUrl').disabled = mode === 'demo';
  }

  function populateSettings(s) {
    const radio = document.querySelector(`input[name="configMode"][value="${s.configMode}"]`);
    if (radio) radio.checked = true;
    el('upstreamUrl').value = s.upstreamUrl || 'http://127.0.0.1:3000';
    el('securityMode').value = s.securityMode || 'enforce';
    el('configPath').value = s.configPath || '';
    el('listenPort').value = String(s.listenPort || 8080);
    el('adminApiKey').value = s.adminApiKey || '';
    el('demoWebPort').value = String(s.demoWebPort || 13000);
    el('demoApiPort').value = String(s.demoApiPort || 13001);
    el('autoStart').checked = Boolean(s.autoStart);
    el('minimizeToTray').checked = s.minimizeToTray !== false;
    updateModeVisibility();
  }

  function readSettingsFromForm() {
    const checked = document.querySelector('input[name="configMode"]:checked');
    return {
      configMode: checked ? checked.value : 'demo',
      upstreamUrl: el('upstreamUrl').value.trim(),
      securityMode: el('securityMode').value,
      configPath: el('configPath').value.trim(),
      listenPort: Number(el('listenPort').value) || 8080,
      adminApiKey: el('adminApiKey').value.trim(),
      demoWebPort: Number(el('demoWebPort').value) || 13000,
      demoApiPort: Number(el('demoApiPort').value) || 13001,
      autoStart: el('autoStart').checked,
      minimizeToTray: el('minimizeToTray').checked,
    };
  }

  function renderStatus(status) {
    currentStatus = status;
    const dot = el('statusDot');
    dot.className = `dot dot-${status.state}`;

    const labels = {
      stopped: 'Stopped',
      starting: 'Starting…',
      running: 'Running',
      error: 'Error',
    };
    el('statusLabel').textContent = labels[status.state] || status.state;

    const metaParts = [];
    if (status.url) metaParts.push(status.url);
    if (status.pid) metaParts.push(`PID ${status.pid}`);
    if (status.demoActive) metaParts.push('demo');
    el('statusMeta').textContent = metaParts.length > 0 ? metaParts.join(' · ') : status.lastError || 'Not running';

    const running = status.state === 'running';
    const busy = status.state === 'starting';
    el('startBtn').disabled = running || busy;
    el('stopBtn').disabled = !running && !busy;
    el('restartBtn').disabled = !running;
    el('sampleBtn').disabled = !running;
    el('reloadBtn').disabled = !running;
    el('browserBtn').disabled = !status.dashboardUrl;

    const frame = el('dashboardFrame');
    const empty = el('emptyState');
    const errBox = el('errorBox');

    if (running && status.dashboardUrl) {
      empty.hidden = true;
      frame.hidden = false;
      errBox.style.display = 'none';
      if (loadedDashboardUrl !== status.dashboardUrl) {
        loadedDashboardUrl = status.dashboardUrl;
        frame.src = status.dashboardUrl;
      }
    } else {
      frame.hidden = true;
      empty.hidden = false;
      loadedDashboardUrl = null;
      if (status.state === 'error' && status.lastError) {
        errBox.style.display = 'block';
        errBox.textContent = status.lastError;
      } else {
        errBox.style.display = 'none';
      }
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
    try {
      ts.textContent = new Date(line.timestamp).toLocaleTimeString();
    } catch {
      ts.textContent = line.timestamp;
    }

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

  async function doStart(withFormSettings = false) {
    try {
      const patch = withFormSettings ? readSettingsFromForm() : undefined;
      await api.start(patch);
      showToast('Aegis started.');
      switchTab('dashboard');
    } catch (err) {
      showToast(err?.message || 'Failed to start Aegis.', 6000);
    }
  }

  async function init() {
    document.querySelectorAll('.nav-item').forEach((btn) => {
      btn.addEventListener('click', () => switchTab(btn.dataset.tab));
    });
    document.querySelectorAll('input[name="configMode"]').forEach((r) => {
      r.addEventListener('change', updateModeVisibility);
    });

    el('startBtn').addEventListener('click', () => doStart(false));
    el('emptyStartBtn').addEventListener('click', () => doStart(false));
    el('emptySettingsBtn').addEventListener('click', () => switchTab('settings'));
    el('stopBtn').addEventListener('click', async () => {
      await api.stop();
      showToast('Aegis stopped.');
    });
    el('restartBtn').addEventListener('click', async () => {
      try {
        await api.restart();
        showToast('Aegis restarted.');
      } catch (err) {
        showToast(err?.message || 'Restart failed.', 6000);
      }
    });

    el('sampleBtn').addEventListener('click', async () => {
      showToast('Sending sample traffic & attack probes…');
      const res = await api.fireSampleTraffic();
      showToast(res.ok ? `Sent ${res.results.length} requests — check Live Dashboard!` : res.results[0] || 'Failed.');
    });
    el('reloadBtn').addEventListener('click', async () => {
      const res = await api.reloadConfig();
      showToast(res.message);
    });
    el('browserBtn').addEventListener('click', () => {
      if (currentStatus?.dashboardUrl) api.openInBrowser(currentStatus.dashboardUrl);
    });
    el('openCfgBtn').addEventListener('click', () => api.openConfigFile());
    el('openLogsBtn').addEventListener('click', () => api.openLogsFolder());

    el('copyLogsBtn').addEventListener('click', async () => {
      const txt = allLogs.map((l) => `${l.timestamp} [${l.source}] ${l.text}`).join('\n');
      await navigator.clipboard.writeText(txt);
      showToast('Logs copied to clipboard.');
    });
    el('clearLogsBtn').addEventListener('click', async () => {
      await api.clearLogs();
      allLogs = [];
      el('logViewer').textContent = '';
    });

    el('browseBtn').addEventListener('click', async () => {
      const picked = await api.pickConfigFile();
      if (picked) el('configPath').value = picked;
    });

    el('settingsForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const saved = await api.saveSettings(readSettingsFromForm());
      populateSettings(saved);
      showToast('Settings saved.');
    });

    el('saveAndRestartBtn').addEventListener('click', async () => {
      try {
        const saved = await api.saveSettings(readSettingsFromForm());
        populateSettings(saved);
        await api.restart(saved);
        showToast('Saved and started Aegis.');
        switchTab('dashboard');
      } catch (err) {
        showToast(err?.message || 'Failed to start.', 6000);
      }
    });

    api.onStatus(renderStatus);
    api.onLog(appendLogLine);

    const [settings, status, logs] = await Promise.all([
      api.getSettings(),
      api.getStatus(),
      api.getLogs(),
    ]);
    populateSettings(settings);
    logs.forEach(appendLogLine);
    renderStatus(status);
  }

  init();
})();
