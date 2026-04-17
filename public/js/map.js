/**
 * Map Module — Leaflet world map with pulsing threat markers
 */
const MapManager = (() => {
  let map = null;
  let markers = [];
  const MAX_MARKERS = 200;

  function init() {
    const container = document.getElementById('threat-map');
    if (!container) return;

    // Initialize Leaflet map
    map = L.map('threat-map', {
      center: [20, 0],
      zoom: 2,
      minZoom: 2,
      maxZoom: 12,
      zoomControl: true,
      attributionControl: false,
      worldCopyJump: true,
    });

    // CartoDB Dark Matter tile layer
    L.tileLayer('https://{s}.basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png', {
      subdomains: 'abcd',
      maxZoom: 19,
    }).addTo(map);

    // Attribution
    L.control.attribution({
      prefix: false,
      position: 'bottomleft',
    }).addTo(map).addAttribution('© <a href="https://carto.com/" style="color:#8892a8">CARTO</a>');
  }

  function getSeverityFromScore(score) {
    if (score >= 80) return 'critical';
    if (score >= 60) return 'high';
    if (score >= 35) return 'medium';
    return 'low';
  }

  function addThreatMarker(threat) {
    if (!map) return;
    if (!threat.enrichment || !threat.enrichment.lat || !threat.enrichment.lng) return;

    const severity = getSeverityFromScore(threat.threatScore);

    // Create pulsing div icon
    const icon = L.divIcon({
      className: 'pulse-marker-wrapper',
      html: `<div class="pulse-marker ${severity}"></div>`,
      iconSize: [16, 16],
      iconAnchor: [8, 8],
    });

    const marker = L.marker([threat.enrichment.lat, threat.enrichment.lng], { icon })
      .addTo(map);

    // Popup content
    const popupContent = `
      <div style="font-family: 'Inter', sans-serif; font-size: 12px; min-width: 180px;">
        <div style="font-weight: 700; color: #00f0ff; margin-bottom: 6px; font-family: 'JetBrains Mono', monospace; font-size: 11px;">
          ${threat.domain}
        </div>
        <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
          <span style="color: #8892a8;">Score</span>
          <span style="font-weight: 600; color: ${getScoreColor(threat.threatScore)};">${threat.threatScore}/100</span>
        </div>
        <div style="display: flex; justify-content: space-between; margin-bottom: 4px;">
          <span style="color: #8892a8;">Source IP</span>
          <span style="font-family: 'JetBrains Mono', monospace; font-size: 10px;">${threat.clientIp}</span>
        </div>
        <div style="display: flex; justify-content: space-between;">
          <span style="color: #8892a8;">Location</span>
          <span>${threat.enrichment.city || ''}, ${threat.enrichment.country || ''}</span>
        </div>
      </div>
    `;

    marker.bindPopup(popupContent, {
      closeButton: true,
      className: 'dark-popup',
    });

    markers.push(marker);

    // Remove oldest markers if limit exceeded
    while (markers.length > MAX_MARKERS) {
      const old = markers.shift();
      map.removeLayer(old);
    }
  }

  function getScoreColor(score) {
    if (score >= 80) return '#ef4444';
    if (score >= 60) return '#f97316';
    if (score >= 35) return '#eab308';
    return '#3b82f6';
  }

  return { init, addThreatMarker };
})();
