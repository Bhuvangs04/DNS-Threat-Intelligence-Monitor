/**
 * Main App — initializes all modules, connects data pipeline.
 * Simplified: no modal, no CSV export. Added collector status display.
 */
const App = (() => {
  const severityCounts = { critical: 0, high: 0, medium: 0, low: 0 };

  function init() {
    console.log('[App] DNS Threat Intelligence Monitor starting...');

    // Initialize modules
    ChartsManager.init();
    MapManager.init();
    ThreatFeedManager.init();

    // Connect Socket.IO
    SocketManager.connect();

    // Register event handlers
    SocketManager.on('new_query', handleNewQuery);
    SocketManager.on('new_threat', handleNewThreat);
    SocketManager.on('new_alert', handleNewAlert);
    SocketManager.on('stats_update', handleStatsUpdate);
    SocketManager.on('collector_status', handleCollectorStatus);

    // Start clock
    updateClock();
    setInterval(updateClock, 1000);

    // Fetch initial data
    fetchTopThreats();
    setInterval(fetchTopThreats, 30000);

    // Refresh top threats button
    const refreshBtn = document.getElementById('btn-refresh-top');
    if (refreshBtn) refreshBtn.addEventListener('click', fetchTopThreats);

    console.log('[App] Initialized successfully');
  }

  /** --- Event Handlers --- */

  let queryLogCount = 0;
  const MAX_LOG_ENTRIES = 100;

  function handleNewQuery(query) {
    ChartsManager.addQueryToTimeline();
    ChartsManager.updateQueryType(query.queryType || 'A');
    addToQueryLog(query);
  }

  /** Add EVERY query to the live DNS log (safe + malicious) */
  function addToQueryLog(query) {
    const list = document.getElementById('query-log-list');
    if (!list) return;

    // Remove empty state
    const empty = list.querySelector('.feed-empty');
    if (empty) empty.remove();

    queryLogCount++;

    const isThreat = query.isMalicious || query.threatScore > 0;
    const status = isThreat ? 'threat' : 'safe';
    const score = query.threatScore || 0;
    const time = new Date(query.timestamp || Date.now()).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    const domain = query.domain || 'unknown';

    const entry = document.createElement('div');
    entry.className = `query-log-entry ${status}`;
    entry.innerHTML = `
      <span class="query-log-dot"></span>
      <span class="query-log-domain" title="${domain}">${domain}</span>
      <span class="query-log-type">${query.queryType || 'A'}</span>
      <span class="query-log-source">${query.collectorId || query.clientIp || ''}</span>
      <span class="query-log-score ${isThreat ? 'threat' : 'clean'}">${isThreat ? '⚠ ' + score : '✓ Safe'}</span>
      <span class="query-log-time">${time}</span>
    `;

    // Add to top (newest first)
    list.insertBefore(entry, list.firstChild);

    // Remove old entries
    const entries = list.querySelectorAll('.query-log-entry');
    if (entries.length > MAX_LOG_ENTRIES) {
      entries[entries.length - 1].remove();
    }

    // Update counter
    const counter = document.getElementById('query-log-counter');
    if (counter) counter.textContent = queryLogCount + ' queries';
  }

  function handleNewThreat(threat) {
    ChartsManager.addThreatToTimeline();
    ThreatFeedManager.addThreat(threat);
    MapManager.addThreatMarker(threat);

    const severity = getSeverity(threat.threatScore);
    if (severity in severityCounts) {
      severityCounts[severity]++;
      updateSeverityBars();
    }
  }

  function handleNewAlert(alert) {
    // Browser notification for critical alerts
    if (alert.severity === 'critical' && Notification.permission === 'granted') {
      new Notification('🚨 Critical DNS Threat', {
        body: `${alert.domain} — ${alert.description}`,
      });
    }
  }

  function handleStatsUpdate(stats) {
    updateStatValue('stat-total-queries-value', formatNumber(stats.totalQueries));
    updateStatValue('stat-threats-value', formatNumber(stats.totalThreats));
    updateStatValue('stat-alerts-value', formatNumber(stats.activeAlerts));
    updateStatValue('stat-rate-value', stats.threatRate + '%');
    updateStatValue('stat-qpm-value', formatNumber(stats.queriesPerMinute));
  }

  /** --- Collector Status Display --- */

  function handleCollectorStatus(collectors) {
    const list = document.getElementById('collectors-list');
    if (!list) return;

    if (!collectors || collectors.length === 0) {
      list.innerHTML = `
        <div class="collector-node waiting">
          <span class="collector-dot"></span>
          <span>Waiting for collectors...</span>
        </div>
      `;
      return;
    }

    list.innerHTML = collectors.map(c => `
      <div class="collector-node ${c.status}">
        <span class="collector-dot"></span>
        <span>${c.id}</span>
        <span class="collector-count">(${formatNumber(c.queryCount)})</span>
      </div>
    `).join('');
  }

  /** --- Severity Bars --- */

  function updateSeverityBars() {
    const total = Object.values(severityCounts).reduce((a, b) => a + b, 0);
    if (total === 0) return;

    ['critical', 'high', 'medium', 'low'].forEach(sev => {
      const pct = (severityCounts[sev] / total * 100).toFixed(1);
      const bar = document.getElementById(`sev-${sev}`);
      const count = document.getElementById(`sev-${sev}-count`);
      if (bar) bar.style.width = pct + '%';
      if (count) count.textContent = severityCounts[sev];
    });
  }

  /** --- Top Threats Table --- */

  async function fetchTopThreats() {
    try {
      const res = await fetch('/api/threats/top');
      const json = await res.json();
      if (json.success && json.data) {
        renderTopThreats(json.data);
      }
    } catch (err) {
      console.error('[App] Failed to fetch top threats:', err);
    }
  }

  function renderTopThreats(threats) {
    const tbody = document.getElementById('top-threats-tbody');
    if (!tbody) return;

    if (threats.length === 0) {
      tbody.innerHTML = '<tr class="table-empty"><td colspan="5">Collecting data...</td></tr>';
      return;
    }

    tbody.innerHTML = threats.map((t, i) => `
      <tr>
        <td class="table-rank">#${i + 1}</td>
        <td class="table-domain">${t.domain}</td>
        <td>${t.count}</td>
        <td>
          <span class="badge-severity ${getSeverity(t.maxScore)}" style="font-family: var(--font-mono);">
            ${t.maxScore}
          </span>
        </td>
        <td class="table-time">${timeAgo(t.lastSeen)}</td>
      </tr>
    `).join('');
  }

  /** --- Helpers --- */

  function getSeverity(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 35) return 'medium';
    return 'low';
  }

  function updateStatValue(id, value) {
    const el = document.getElementById(id);
    if (!el) return;
    if (el.textContent !== String(value)) {
      el.textContent = value;
      const card = el.closest('.stat-card');
      if (card) {
        card.classList.remove('pulse');
        void card.offsetWidth;
        card.classList.add('pulse');
      }
    }
  }

  function formatNumber(num) {
    if (num >= 1000000) return (num / 1000000).toFixed(1) + 'M';
    if (num >= 1000) return (num / 1000).toFixed(1) + 'K';
    return num.toString();
  }

  function timeAgo(dateStr) {
    const seconds = Math.floor((Date.now() - new Date(dateStr)) / 1000);
    if (seconds < 10) return 'just now';
    if (seconds < 60) return seconds + 's ago';
    if (seconds < 3600) return Math.floor(seconds / 60) + 'm ago';
    if (seconds < 86400) return Math.floor(seconds / 3600) + 'h ago';
    return Math.floor(seconds / 86400) + 'd ago';
  }

  function updateClock() {
    const el = document.getElementById('header-time');
    if (el) {
      el.textContent = new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
    }
  }

  // Request notification permission
  if ('Notification' in window && Notification.permission === 'default') {
    Notification.requestPermission();
  }

  return { init };
})();

// Boot
document.addEventListener('DOMContentLoaded', App.init);
