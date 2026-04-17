# Real-Time Distributed DNS Threat Intelligence Monitor

A full-stack cybersecurity dashboard that monitors DNS traffic in real-time, cross-references queries against multiple threat intelligence feeds, detects anomalies using behavioral algorithms, and presents everything through a live SOC-style dark dashboard.

![Dashboard Preview](docs/preview.png)

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    INGESTION LAYER                          │
│  Mock DNS Generator ─── Threat Feed Sync (OTX, URLhaus)    │
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                   PROCESSING LAYER                          │
│  Normalizer ─── GeoIP Enricher ─── Threat Scorer           │
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                  INTELLIGENCE LAYER                         │
│  DGA Detector ─── DNS Tunneling ─── Fast-Flux Detection    │
└──────────────────────────┬──────────────────────────────────┘
                           │
┌──────────────────────────▼──────────────────────────────────┐
│                   DASHBOARD LAYER                           │
│  REST API ─── Socket.IO (Real-time) ─── Web Dashboard      │
└─────────────────────────────────────────────────────────────┘
```

## 🔧 Tech Stack

| Layer | Technology |
|-------|-----------|
| Backend | Node.js, Express |
| Real-time | Socket.IO |
| Database | MongoDB + Mongoose |
| Frontend | Vanilla HTML/CSS/JS |
| Charts | Chart.js |
| Map | Leaflet.js (CartoDB Dark Matter tiles) |
| GeoIP | geoip-lite |
| Threat Feeds | URLhaus, AlienVault OTX, AbuseIPDB |

## 🚀 Quick Start

### Prerequisites
- [Node.js](https://nodejs.org/) (v18+)
- [MongoDB](https://www.mongodb.com/) (local or [Atlas](https://www.mongodb.com/atlas) free tier)

### Setup

```bash
# 1. Clone the repository
git clone <repo-url>
cd NS_Project

# 2. Install dependencies
npm install

# 3. Configure environment
cp .env.example .env
# Edit .env with your MongoDB URI and optional API keys

# 4. Start the server
npm run dev

# 5. Open the dashboard
# Navigate to http://localhost:3000
```

### Environment Variables

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `MONGODB_URI` | Yes | `mongodb://localhost:27017/dns-threat-intel` | MongoDB connection string |
| `PORT` | No | `3000` | Server port |
| `ABUSEIPDB_API_KEY` | No | — | AbuseIPDB API key (free tier) |
| `OTX_API_KEY` | No | — | AlienVault OTX API key (free) |
| `MOCK_DNS_ENABLED` | No | `true` | Enable mock DNS traffic generation |
| `MOCK_DNS_INTERVAL_MS` | No | `1500` | Interval between mock queries (ms) |
| `MOCK_MALICIOUS_RATIO` | No | `0.15` | Percentage of malicious traffic (0-1) |

> **Note:** The system includes a built-in seed blocklist with 25+ malicious domains and 8 malicious IPs, so it works fully without any API keys.

## 🛡️ Detection Methods

### 1. DGA Detection (Domain Generation Algorithm)
Uses **Shannon entropy analysis** and **character frequency analysis** to identify algorithmically generated domains. Legitimate domains like `google.com` have low entropy (~2.5), while DGA domains like `xk7qm3nz.xyz` have high entropy (~3.8+).

### 2. DNS Tunneling Detection
Detects data exfiltration via DNS by monitoring:
- Abnormally long subdomain labels (>20 chars)
- High query frequency to the same base domain
- Hex-encoded subdomain patterns
- TXT query type abuse

### 3. Fast-Flux Detection
Identifies fast-flux hosting networks by tracking IP rotation for individual domains. Legitimate domains resolve to 1-3 IPs; fast-flux domains rotate through 5-10+ IPs within minutes.

### 4. Threat Feed Matching
Cross-references every DNS query against cached indicators from:
- **URLhaus (abuse.ch)** — malware distribution URLs
- **AlienVault OTX** — community threat intelligence pulses
- **AbuseIPDB** — IP reputation data
- **Seed Blocklist** — built-in list of known malicious domains

## 📊 Dashboard Features

- **Live Stats Bar** — Total queries, threats, active alerts, threat rate, queries/minute
- **Query Timeline** — Real-time dual-axis line chart (queries vs threats)
- **Query Type Distribution** — Animated doughnut chart (A, AAAA, MX, TXT, CNAME, NS)
- **Severity Breakdown** — Horizontal progress bars by severity level
- **Threat World Map** — Geographic heatmap with pulsing severity markers
- **Live Threat Feed** — Scrolling feed with severity badges, filterable
- **Top Malicious Domains** — Ranked table with hit counts and scores
- **Domain Detail Modal** — Click-through for full threat intelligence
- **CSV Export** — Download threat data for reporting
- **Browser Notifications** — Push alerts for critical threats

## 📁 Project Structure

```
NS_Project/
├── server/
│   ├── index.js                 # Express + Socket.IO server
│   ├── config/db.js             # MongoDB connection
│   ├── models/
│   │   ├── DnsQuery.js          # DNS query schema
│   │   ├── ThreatIndicator.js   # Cached threat indicators
│   │   └── Alert.js             # Generated alerts
│   ├── services/
│   │   ├── mockDnsGenerator.js  # Simulated DNS traffic
│   │   ├── threatFeedSync.js    # Threat feed polling + seed list
│   │   ├── enrichmentService.js # GeoIP enrichment
│   │   └── detectionEngine.js   # DGA, tunneling, fast-flux
│   ├── routes/
│   │   ├── queries.js           # /api/queries
│   │   ├── threats.js           # /api/threats
│   │   ├── alerts.js            # /api/alerts
│   │   └── stats.js             # /api/stats
│   └── utils/
│       ├── threatScorer.js      # Composite scoring
│       └── geoip.js             # IP geolocation
├── public/
│   ├── index.html               # Dashboard SPA
│   ├── css/styles.css           # Dark SOC theme
│   └── js/
│       ├── app.js               # Main initialization
│       ├── socket.js            # Socket.IO client
│       ├── charts.js            # Chart.js setup
│       ├── map.js               # Leaflet map
│       ├── threatFeed.js        # Live feed cards
│       └── domainDetail.js      # Detail modal
├── .env.example
├── package.json
└── README.md
```

## 🔬 Technical Notes

### Real DNS Capture (Advanced)
For production deployment on Linux/Unix systems, the system could be extended to capture real DNS packets on port 53 using:
- **Raw socket capture** via `pcap` or `cap` npm packages
- **eBPF-based** kernel-level DNS hooks for zero-copy capture
- **DNS-over-HTTPS (DoH)** and **DNS-over-TLS (DoT)** interception

This requires root/admin privileges and is not included in the demo configuration.

### Distributed Architecture (Scalability)
For enterprise-scale deployment, the system design supports:
- **Apache Kafka** or **Redis Streams** for distributed message brokering
- **Horizontal scaling** of detection engine workers
- **STIX/TAXII** standard format for machine-to-machine intelligence sharing
- **Response Policy Zones (RPZ)** integration for automated DNS blocking

## 👥 Team

| Member | Role |
|--------|------|
| Member 1 | Backend & Infrastructure |
| Member 2 | Intelligence Engine |
| Member 3 | Frontend Dashboard |

## 📄 License

MIT License — For educational purposes.
