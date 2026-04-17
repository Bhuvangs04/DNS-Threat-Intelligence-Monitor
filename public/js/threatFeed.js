/**
 * Threat Feed Module — live scrolling threat cards (simplified, no modal)
 */
const ThreatFeedManager = (() => {
  const MAX_CARDS = 50;
  let currentFilter = '';

  function init() {
    const filterEl = document.getElementById('feed-filter-severity');
    if (filterEl) {
      filterEl.addEventListener('change', (e) => {
        currentFilter = e.target.value;
        applyFilter();
      });
    }
  }

  function getSeverity(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 35) return 'medium';
    return 'low';
  }

  function formatTime(timestamp) {
    const date = new Date(timestamp);
    return date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  }

  function truncate(str, maxLen) {
    if (!str) return '';
    return str.length > maxLen ? str.substring(0, maxLen) + '...' : str;
  }

  function addThreat(threat) {
    const list = document.getElementById('threat-feed-list');
    if (!list) return;

    // Remove empty state
    const empty = list.querySelector('.feed-empty');
    if (empty) empty.remove();

    const severity = threat.severity || getSeverity(threat.threatScore);
    const reason = threat.detectionReasons && threat.detectionReasons.length > 0
      ? threat.detectionReasons[0]
      : 'Suspicious activity detected';

    const card = document.createElement('div');
    card.className = `threat-card ${severity}`;
    card.dataset.severity = severity;
    card.innerHTML = `
      <div class="threat-card-header">
        <span class="threat-card-domain" title="${threat.domain}">${truncate(threat.domain, 28)}</span>
        <span class="threat-card-score ${severity}">${threat.threatScore}</span>
      </div>
      <div class="threat-card-reason">${truncate(reason, 50)}</div>
      <div class="threat-card-footer">
        <span class="threat-card-ip">${threat.collectorId || ''} · ${threat.clientIp || ''}</span>
        <span class="threat-card-time">${formatTime(threat.timestamp)}</span>
      </div>
    `;

    // Prepend (newest first)
    list.insertBefore(card, list.firstChild);

    // Apply filter visibility
    if (currentFilter && severity !== currentFilter) {
      card.style.display = 'none';
    }

    // Limit visible cards
    const cards = list.querySelectorAll('.threat-card');
    if (cards.length > MAX_CARDS) {
      cards[cards.length - 1].remove();
    }
  }

  function applyFilter() {
    const list = document.getElementById('threat-feed-list');
    if (!list) return;

    const cards = list.querySelectorAll('.threat-card');
    cards.forEach(card => {
      if (!currentFilter || card.dataset.severity === currentFilter) {
        card.style.display = '';
      } else {
        card.style.display = 'none';
      }
    });
  }

  return { init, addThreat };
})();
