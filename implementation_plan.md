# Real-Time Distributed DNS Threat Intelligence Monitor

## Overview

A full-stack web application that monitors DNS traffic in real-time, cross-references queries against multiple threat intelligence feeds, detects anomalies (DGA domains, fast-flux, tunneling), and presents everything through a stunning, SOC-style dark dashboard with live charts, world map, and alert feeds.

**Team Size:** 3 members  
**Stack:** Node.js · Express · Socket.IO · MongoDB · Vanilla HTML/CSS/JS · Chart.js

---

## System Architecture

```mermaid
graph TD
    subgraph Ingestion Layer
        A[DNS Packet Sniffer<br/>pcap / mock generator] --> B[Ingestion Service]
        C[External Threat Feeds<br/>AbuseIPDB · OTX · URLhaus] --> B
    end

    subgraph Processing Layer
        B --> D[Normalizer & Enricher]
        D --> E[Threat Scoring Engine]
        E --> F[MongoDB Storage]
    end

    subgraph Intelligence Layer
        E --> G[DGA Detector<br/>entropy + n-gram]
        E --> H[Fast-Flux Detector]
        E --> I[DNS Tunneling Detector]
        G & H & I --> J[Alert Generator]
    end

    subgraph Dashboard Layer
        F --> K[REST API]
        J --> L[Socket.IO Server]
        K & L --> M[Real-Time Web Dashboard]
    end
```

---

## Tech Stack Rationale

| Layer | Choice | Why |
|-------|--------|-----|
| **Backend** | Node.js + Express | Event-driven, handles concurrent WebSocket connections well |
| **Real-time** | Socket.IO | Reliable bidirectional communication with auto-reconnect |
| **Database** | MongoDB + Mongoose | Flexible schema for varied threat data; TTL indexes for auto-cleanup |
| **Frontend** | Vanilla HTML/CSS/JS | No build step — keeps it simple for a college project |
| **Charts** | Chart.js | Lightweight, beautiful charts with animation support |
| **World Map** | Leaflet.js | Open-source mapping with marker clustering |
| **DNS Capture** | `dns2` / `pcap` npm + Mock Generator | Real capture on Linux; mock generator as fallback |

---

## Feature Breakdown

### 1. DNS Traffic Ingestion
- **Mock DNS Traffic Generator** — generates realistic DNS queries at configurable rates (domains, record types, client IPs)
- **Live DNS Sniffer** (optional) — captures real DNS packets on port 53 using raw sockets
- **Threat Feed Sync** — polls free APIs every 5 minutes and caches results in MongoDB
  - **AbuseIPDB** — IP reputation scores
  - **AlienVault OTX** — domain/IP pulse indicators
  - **URLhaus (abuse.ch)** — malware distribution URLs/domains

### 2. Threat Detection Engine
- **Blocklist Matching** — compare each DNS query against cached threat feed data
- **DGA Detection** — entropy analysis + character frequency to flag algorithmically generated domains
- **DNS Tunneling Detection** — detect abnormally long subdomain labels and high query frequency to single domains
- **Fast-Flux Detection** — track rapid IP rotation for a single domain across responses
- **Threat Scoring** — composite score (0–100) based on feed matches + anomaly signals

### 3. Real-Time Dashboard (Dark SOC Theme)
- **Live Stats Bar** — total queries, threats detected, active alerts, threat rate %
- **Query Timeline** — real-time line chart showing query volume & threat volume over time
- **Threat World Map** — geographic heatmap of malicious query origins using GeoIP lookup
- **Live Threat Feed** — scrolling card feed with severity badges (Critical / High / Medium / Low)
- **Top Threats Table** — ranked table of most queried malicious domains
- **Query Type Distribution** — doughnut chart showing A / AAAA / MX / TXT / CNAME breakdown
- **Domain Detail Modal** — click any threat to see full enrichment: WHOIS age, feed matches, detection reason, timeline
- **Search & Filter** — filter by severity, type, time range, source IP

### 4. Alerting & Response
- **Browser Notifications** — push notifications for critical threats
- **Alert History** — paginated log of all generated alerts
- **Export** — download threat data as CSV/JSON for reports

---

## Project Structure

```
NS_Project/
├── server/
│   ├── index.js                    # Express + Socket.IO server entry
│   ├── config/
│   │   └── db.js                   # MongoDB connection
│   ├── models/
│   │   ├── DnsQuery.js             # DNS query log schema
│   │   ├── ThreatIndicator.js      # Cached threat feed data
│   │   └── Alert.js                # Generated alerts
│   ├── services/
│   │   ├── mockDnsGenerator.js     # Simulated DNS traffic
│   │   ├── threatFeedSync.js       # Polls AbuseIPDB, OTX, URLhaus
│   │   ├── enrichmentService.js    # GeoIP + WHOIS enrichment
│   │   └── detectionEngine.js      # DGA, tunneling, fast-flux detection
│   ├── routes/
│   │   ├── queries.js              # GET /api/queries (paginated)
│   │   ├── threats.js              # GET /api/threats, /api/threats/:id
│   │   ├── alerts.js               # GET /api/alerts
│   │   └── stats.js                # GET /api/stats (aggregated)
│   └── utils/
│       ├── threatScorer.js         # Composite scoring logic
│       └── geoip.js                # IP-to-location lookup
├── public/
│   ├── index.html                  # Single-page dashboard
│   ├── css/
│   │   └── styles.css              # Full dark-mode SOC theme
│   ├── js/
│   │   ├── app.js                  # Main app initialization
│   │   ├── socket.js               # Socket.IO client handler
│   │   ├── charts.js               # Chart.js setup & updates
│   │   ├── map.js                  # Leaflet world map
│   │   ├── threatFeed.js           # Live scrolling threat cards
│   │   └── domainDetail.js         # Modal for domain deep-dive
│   └── assets/
│       └── logo.png                # Project logo
├── .env.example                    # API key template
├── package.json
└── README.md                       # Setup instructions & team credits
```

---

## Team Workload Split (Suggested)

> [!TIP]
> Each member owns a vertical slice. Everyone contributes to integration.

| Member | Responsibility | Key Files |
|--------|---------------|-----------|
| **Member 1 — Backend & Infra** | Express server, MongoDB models, REST APIs, Socket.IO setup, project config | `server/index.js`, `server/config/`, `server/models/`, `server/routes/` |
| **Member 2 — Intelligence Engine** | Mock DNS generator, threat feed sync, detection algorithms (DGA, tunneling, fast-flux), scoring | `server/services/`, `server/utils/` |
| **Member 3 — Frontend Dashboard** | Full HTML/CSS dashboard, Chart.js charts, Leaflet map, Socket.IO client, filters & modals | `public/` |

---

## Proposed Changes

### Backend Core

#### [NEW] `server/index.js`
- Express server with CORS, JSON parsing
- Socket.IO integration broadcasting `new_query`, `new_threat`, `new_alert` events
- Starts mock DNS generator and threat feed sync on boot

#### [NEW] `server/config/db.js`
- MongoDB connection using Mongoose with retry logic

#### [NEW] `server/models/DnsQuery.js`
- Schema: `{ domain, queryType, clientIp, timestamp, responseIps[], ttl, enrichment: { country, city, lat, lng }, threatScore, isMalicious }`
- TTL index to auto-expire old logs after 7 days

#### [NEW] `server/models/ThreatIndicator.js`
- Schema: `{ indicator, type (domain|ip|url), source (abuseipdb|otx|urlhaus), confidence, tags[], lastSeen, expiresAt }`

#### [NEW] `server/models/Alert.js`
- Schema: `{ domain, severity (critical|high|medium|low), type, description, detectionReasons[], relatedQuery, createdAt }`

---

### REST API Routes

#### [NEW] `server/routes/queries.js`
- `GET /api/queries` — paginated query log with filters
- `GET /api/queries/:id` — single query detail

#### [NEW] `server/routes/threats.js`
- `GET /api/threats` — all detected threats with filters
- `GET /api/threats/top` — top 10 most queried malicious domains
- `GET /api/threats/:id` — full threat detail with enrichment

#### [NEW] `server/routes/alerts.js`
- `GET /api/alerts` — paginated alert history

#### [NEW] `server/routes/stats.js`
- `GET /api/stats` — aggregated counts (total queries, threats, alert breakdown by severity)
- `GET /api/stats/timeline` — time-series data for charts

---

### Intelligence Services

#### [NEW] `server/services/mockDnsGenerator.js`
- Generates realistic DNS queries every 200–2000ms
- Mix of benign (google.com, github.com) and malicious (random DGA, known bad) domains
- Configurable malicious ratio (~15%)

#### [NEW] `server/services/threatFeedSync.js`
- Fetches from AbuseIPDB, AlienVault OTX, URLhaus APIs
- Upserts indicators into MongoDB with TTL
- Runs on startup + every 5 minutes via `setInterval`
- Graceful fallback with embedded seed list if APIs are unavailable

#### [NEW] `server/services/enrichmentService.js`
- GeoIP lookup using `geoip-lite` (free, no API key needed)
- Domain age estimation via WHOIS

#### [NEW] `server/services/detectionEngine.js`
- `detectDGA(domain)` — Shannon entropy + consonant ratio
- `detectTunneling(query, history)` — subdomain length + query frequency analysis
- `detectFastFlux(domain, responses)` — IP rotation tracking
- Returns detection reasons array and score contribution

---

### Frontend Dashboard

#### [NEW] `public/index.html`
- Single-page dark dashboard layout
- CDN links: Socket.IO client, Chart.js, Leaflet.js
- Semantic grid: stats bar → charts row → map + threat feed → table

#### [NEW] `public/css/styles.css`
- Dark cybersecurity theme with neon accent colors
- CSS Grid + Flexbox responsive layout
- Glassmorphism cards with subtle glow effects
- Smooth animations for threat feed entries
- Color-coded severity badges
- Custom scrollbar styling

#### [NEW] `public/js/app.js`
- Initializes all modules on DOMContentLoaded
- Fetches initial data via REST API
- Connects Socket.IO and routes events to chart/feed/map updates

#### [NEW] `public/js/socket.js`
- Socket.IO client connection with reconnect handling
- Event listeners: `new_query`, `new_threat`, `new_alert`, `stats_update`

#### [NEW] `public/js/charts.js`
- **Timeline Chart** — dual-axis line (queries vs threats) with streaming data
- **Query Type Chart** — animated doughnut
- **Severity Distribution** — horizontal bar chart
- Dark theme configuration for all charts

#### [NEW] `public/js/map.js`
- Leaflet dark tile layer (CartoDB Dark Matter)
- Pulsing markers for threat origins
- Marker clustering for dense regions
- Popup with query details on click

#### [NEW] `public/js/threatFeed.js`
- Prepends new threat cards with slide-in animation
- Severity color coding (red/orange/yellow/blue)
- Click handler to open domain detail modal
- Auto-limits to 50 visible cards

#### [NEW] `public/js/domainDetail.js`
- Modal overlay showing full domain intelligence
- Tabs: Overview · Feed Matches · Detection Reasons · Query Timeline

---

### Project Config

#### [NEW] `package.json`
- Dependencies: `express`, `socket.io`, `mongoose`, `cors`, `dotenv`, `axios`, `geoip-lite`, `node-cron`
- Scripts: `start`, `dev` (nodemon)

#### [NEW] `.env.example`
```
MONGODB_URI=mongodb://localhost:27017/dns-threat-intel
PORT=3000
ABUSEIPDB_API_KEY=your_key_here
OTX_API_KEY=your_key_here
```

#### [NEW] `README.md`
- Project overview, architecture diagram, setup instructions, team credits, API docs

---

## Open Questions

> [!IMPORTANT]
> **MongoDB Setup:** Do you have MongoDB installed locally, or should we use MongoDB Atlas (free cloud tier)? Atlas requires no local setup.

> [!IMPORTANT]
> **API Keys:** The free threat feeds require API keys:
> - **AbuseIPDB** — free at [abuseipdb.com](https://www.abuseipdb.com/) (1,000 checks/day)  
> - **AlienVault OTX** — free at [otx.alienvault.com](https://otx.alienvault.com/)  
> - **URLhaus** — no key needed (fully open)  
> 
> Should I include a **seed/fallback blocklist** so the project works without API keys for demo purposes?

> [!NOTE]
> **Real DNS Capture:** Capturing live DNS packets requires raw socket permissions (admin/root) and works best on Linux. The mock generator is the primary mode for demo/presentation. Should I include the real capture module as an optional feature?

---

## Verification Plan

### Automated Tests
1. **Server startup**: `npm run dev` — confirm Express + Socket.IO boot without errors
2. **MongoDB connection**: Verify successful connection log
3. **API endpoints**: Test all REST routes with sample requests
4. **Socket.IO events**: Open dashboard in browser and verify live data streaming
5. **Detection accuracy**: Feed known DGA domains and verify they're flagged

### Manual Verification
1. **Dashboard UI**: Open `http://localhost:3000` — verify dark theme, live charts updating, map markers appearing
2. **Threat detection**: Confirm mock malicious domains trigger alerts with correct severity
3. **Performance**: Verify smooth rendering with 100+ queries/minute throughput
4. **Responsiveness**: Test dashboard on different screen sizes
5. **Browser recording**: Capture a demo video of the live dashboard for presentation
