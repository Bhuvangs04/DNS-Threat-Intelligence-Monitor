# 🔍 Project Deep Dive: DNS Threat Intelligence Monitor

## Table of Contents
1. [What This Project Actually Does](#what-this-project-actually-does)
2. [Is It Live Capture or Simulated?](#is-it-live-capture-or-simulated)
3. [Architecture Flow — How Data Moves](#architecture-flow)
4. [Every File Explained](#every-file-explained)
5. [What You'll See During a Demo](#what-youll-see-during-a-demo)
6. [How to Add Real Live DNS Capture](#how-to-add-real-live-dns-capture)

---

## What This Project Actually Does

This is a **DNS Security Monitoring System**. In simple terms:

> Every time your computer visits a website, it first asks a DNS server "What's the IP address of google.com?" — that's a **DNS query**. This project **monitors those DNS queries**, checks if any of them are going to **known malicious domains** (like malware servers, phishing sites), and uses **math algorithms** to detect if someone is trying to hide data inside DNS traffic.

### The 3 Core Capabilities:
1. **DNS Traffic Collection** — Collector nodes gather DNS queries and send them to a central server
2. **Threat Detection** — Each query is checked against a blocklist + analyzed with algorithms (DGA detection, tunneling detection)
3. **Real-Time Dashboard** — A live web dashboard shows everything happening in real-time (maps, charts, alerts)

---

## Is It Live Capture or Simulated?

> [!IMPORTANT]
> **Currently: 100% SIMULATED (mock data). No real DNS packets are being captured.**

### What's Actually Happening Right Now:
- The file [mockDnsGenerator.js](file:///c:/Users/Admin/Desktop/NS_Project/server/services/mockDnsGenerator.js) generates **fake DNS queries** every 1.5 seconds
- It randomly picks from a list of **real domain names** (google.com, facebook.com, etc.) for benign traffic
- It randomly generates **malicious-looking domains** (random strings like `xk7qm3nz.xyz`) for threats
- It mixes them at a **85% benign / 15% malicious** ratio
- The collector nodes ([collector.js](file:///c:/Users/Admin/Desktop/NS_Project/collector/collector.js)) do the same thing — generate fake data and POST it to the server

### Why Simulated?
- Capturing real DNS packets requires **administrator/root privileges**
- Needs **raw network socket access** (not available in standard Node.js)
- Would need the app running on a **DNS server or network gateway**
- For a college demo, simulated data demonstrates the exact same concepts

### ⬇️ [Skip to "How to Add Real Live DNS Capture"](#how-to-add-real-live-dns-capture) if you want real traffic.

---

## Architecture Flow

Here's exactly what happens when a DNS query enters the system, step by step:

```mermaid
flowchart TD
    A["Collector Node A<br/>(generates fake DNS query)"] -->|POST /api/collect| D
    B["Collector Node B<br/>(generates fake DNS query)"] -->|POST /api/collect| D
    C["Built-in Generator<br/>(mockDnsGenerator.js)"] --> D

    D["Central Server<br/>(server/index.js)"] --> E["Step 1: GeoIP Enrichment<br/>enrichmentService.js"]
    E --> F["Step 2: Blocklist Check<br/>threatFeedSync.js"]
    F --> G["Step 3: Detection Engine<br/>detectionEngine.js"]
    G --> H["Step 4: Threat Scoring<br/>threatScorer.js"]
    H --> I["Step 5: Save to MongoDB<br/>DnsQuery model"]
    I --> J{"Score > 0?"}
    
    J -->|"Yes (threat)"| K["Create Alert in DB"]
    J -->|"Yes (threat)"| L["Emit 'new_threat' via Socket.IO"]
    J -->|"No (clean)"| M["Emit 'new_query' via Socket.IO"]
    
    K --> N["Dashboard receives real-time events"]
    L --> N
    M --> N
    
    N --> O["Charts update"]
    N --> P["Map adds marker"]
    N --> Q["Threat feed card appears"]
    N --> R["Stats counters update"]
```

### Step-by-Step Data Flow:

| Step | File | What Happens |
|------|------|-------------|
| 1 | `collector.js` or `mockDnsGenerator.js` | Generates a DNS query like `{domain: "evil-malware.xyz", queryType: "A", clientIp: "192.168.1.45"}` |
| 2 | `server/index.js` → `processQuery()` | Receives the query, starts the pipeline |
| 3 | `enrichmentService.js` → `enrichQuery()` | Looks up the client IP to find country/city/lat/lng using the `geoip-lite` library |
| 4 | `threatFeedSync.js` → `isBlacklisted()` | Checks if the domain exists in the 25-domain seed blocklist (fast `Set.has()` lookup) |
| 5 | `detectionEngine.js` → `analyzeQuery()` | Runs DGA detection (entropy math) and tunneling detection (subdomain length analysis) |
| 6 | `threatScorer.js` → `calculateThreatScore()` | If blocklisted → score 80. If DGA → score 55. If tunneling → score 50. If suspicious TLD → score 15. Else → 0 |
| 7 | `DnsQuery` model | Saves the enriched, scored query to MongoDB |
| 8 | `Socket.IO` | Broadcasts `new_query` to all connected dashboards. If score > 0, also broadcasts `new_threat` and creates an `Alert` in the DB |

---

## Every File Explained

### 📦 Configuration Files

#### [package.json](file:///c:/Users/Admin/Desktop/NS_Project/package.json)
Lists all dependencies:
- `express` — web server framework
- `socket.io` — real-time WebSocket communication
- `mongoose` — MongoDB ORM (Object-Relation Mapper)
- `geoip-lite` — IP → geographic location lookup (offline database, no API key)
- `axios` — HTTP client (used by collectors to POST data)
- `cors` — allows cross-origin requests
- `dotenv` — loads `.env` config file
- `nodemon` — auto-restarts server when code changes (dev only)

#### [.env](file:///c:/Users/Admin/Desktop/NS_Project/.env)
```
MONGODB_URI=mongodb://localhost:27017/dns-threat-intel   ← MongoDB connection
PORT=3000                                                ← server port
MOCK_DNS_ENABLED=true                                    ← turn mock data on/off
MOCK_DNS_INTERVAL_MS=1500                                ← one fake query every 1.5 seconds
MOCK_MALICIOUS_RATIO=0.15                                ← 15% of fake traffic is malicious
```

---

### 🗄️ Database Layer

#### [server/config/db.js](file:///c:/Users/Admin/Desktop/NS_Project/server/config/db.js)
- Connects to MongoDB using Mongoose
- If connection fails, **retries every 5 seconds** (infinite retry loop)
- Uses the `MONGODB_URI` from `.env`

#### [server/models/DnsQuery.js](file:///c:/Users/Admin/Desktop/NS_Project/server/models/DnsQuery.js)
The main data model. Every DNS query that enters the system becomes one document:
```js
{
  domain: "evil-malware.xyz",       // the domain that was queried
  queryType: "A",                    // DNS record type (A, AAAA, MX, TXT, etc.)
  clientIp: "192.168.1.45",         // who made the query
  responseIps: ["45.33.32.1"],      // what IPs the DNS server returned
  ttl: 300,                         // time-to-live in seconds
  responseCode: "NOERROR",          // DNS response status
  enrichment: {                     // added by GeoIP lookup
    country: "Russia",
    city: "Moscow",
    lat: 55.75, lng: 37.61
  },
  threatScore: 80,                  // 0-100 calculated score
  isMalicious: true,                // true if score > 0
  detectionReasons: ["Matched seed blocklist"],
  feedMatches: ["seed"],            // which threat feed matched
  timestamp: "2026-04-12T..."
}
```
**Key feature**: Has a TTL index — MongoDB **auto-deletes** queries older than 7 days. So your database doesn't grow infinitely.

#### [server/models/ThreatIndicator.js](file:///c:/Users/Admin/Desktop/NS_Project/server/models/ThreatIndicator.js)
Stores the blocklist entries. Each entry has:
- `indicator` — the domain or IP (e.g., `"evil-malware.xyz"`)
- `type` — `"domain"` or `"ip"`
- `source` — always `"seed"` (our built-in list)
- `confidence` — how confident we are (90%)
- `tags` — categories like `['malware', 'c2']`
- Auto-expires via TTL index

#### [server/models/Alert.js](file:///c:/Users/Admin/Desktop/NS_Project/server/models/Alert.js)
Created when a threat with score ≥ 35 is detected:
- `severity` — critical/high/medium/low
- `type` — `dga`, `tunneling`, `blocklist`, or `anomaly`
- `acknowledged` — can be marked as "handled" via API
- Auto-deletes after 30 days

---

### 🧠 Intelligence Services

#### [server/services/threatFeedSync.js](file:///c:/Users/Admin/Desktop/NS_Project/server/services/threatFeedSync.js)
**The Blocklist.** Contains:
- **25 hardcoded malicious domains** (like `evil-malware.xyz`, `phishing-bank.tk`, `botnet-controller.cc`)
- **8 hardcoded malicious IPs** (like `185.220.101.1` — known Tor exit node)

How it works:
1. On startup, loads all 33 entries into MongoDB (`loadSeedBlocklist()`)
2. Also creates fast **in-memory `Set`** objects for O(1) lookups
3. `isBlacklisted(domain)` → simply does `Set.has(domain)` — instant check

#### [server/services/detectionEngine.js](file:///c:/Users/Admin/Desktop/NS_Project/server/services/detectionEngine.js)
**The Brain.** Two detection algorithms:

##### DGA Detection (Domain Generation Algorithm)
Malware often generates random domain names to avoid detection. This function detects them:

```
Normal domain:    "google"        → entropy ≈ 2.58 (low randomness)
DGA domain:       "xk7qm3nzp4f"  → entropy ≈ 3.9  (high randomness)
```

The **Shannon entropy formula** measures randomness:
```
H = -Σ p(x) × log₂(p(x))
```
Where `p(x)` is the probability of each character. If entropy > 3.5, it's flagged as DGA.

Additional checks:
- No vowels in domain? → suspicious
- More than 30% digits? → suspicious
- Long label without hyphens? → suspicious

##### DNS Tunneling Detection
Attackers hide data inside DNS queries by encoding it in the subdomain:
```
Normal:     "www.google.com"
Tunneling:  "4a8f9c2d1e3b5a7c8d9e0f1a2b3c4d5e.update-server.com"
```

Detection checks:
- Subdomain longer than 30 chars → very suspicious
- TXT query type → commonly used for tunneling
- Same domain queried 20+ times per minute → abnormal frequency
- Hex-encoded patterns in subdomain → data encoding

#### [server/services/enrichmentService.js](file:///c:/Users/Admin/Desktop/NS_Project/server/services/enrichmentService.js)
Simple wrapper — takes a query, calls `lookupIp()`, attaches country/city/lat/lng to the query object.

#### [server/services/mockDnsGenerator.js](file:///c:/Users/Admin/Desktop/NS_Project/server/services/mockDnsGenerator.js)
**The Fake Traffic Generator.** This is what makes the demo work:

1. Maintains a pool of ~45 benign domains (google.com, facebook.com, etc.)
2. Every 1.5 seconds, generates one query:
   - **85% chance**: picks a random benign domain
   - **15% chance**: generates a malicious query (one of 4 types):
     - 35% → picks from seed blocklist
     - 25% → generates a DGA domain (random characters)
     - 20% → generates a tunneling domain (long hex subdomain)
     - 20% → picks a fast-flux domain
3. Assigns a random client IP and query type (A is most common at 50% weight)

#### [server/utils/threatScorer.js](file:///c:/Users/Admin/Desktop/NS_Project/server/utils/threatScorer.js)
**Simplified scoring rules:**
```
if (in blocklist)      → score = 80  → severity: CRITICAL
if (DGA detected)      → score = 55  → severity: MEDIUM
if (tunneling detected) → score = 50  → severity: MEDIUM
if (suspicious TLD)    → score = 15  → severity: LOW
else                   → score = 0   → severity: NONE (clean)
```

#### [server/utils/geoip.js](file:///c:/Users/Admin/Desktop/NS_Project/server/utils/geoip.js)
Uses the `geoip-lite` npm package which has an **offline MaxMind database** bundled inside it. No API key needed.
- For public IPs: returns real country/city/lat/lng
- For private IPs (192.168.x.x, 10.x.x.x): returns a **random location** from a pool of 15 cities worldwide (this is why you see markers scattered across the globe)

---

### 🌐 Central Server

#### [server/index.js](file:///c:/Users/Admin/Desktop/NS_Project/server/index.js)
**The heart of the application.** Does everything:

1. **Sets up Express + Socket.IO** (lines 41-45)
2. **Mounts 4 REST API routes** (lines 53-56)
3. **`POST /api/collect`** (lines 73-93) — The endpoint collectors send data to. Tracks each collector by name, updates their query count, and processes the query
4. **Live stats tracking** (lines 127-167) — Uses a sliding 60-second window to calculate queries/min and threat rate. Pushes stats to the dashboard every 2 seconds
5. **`processQuery()` function** (lines 173-280) — The 8-step pipeline described above
6. **Socket.IO handler** (lines 286-305) — When a new browser connects, immediately sends current stats and collector statuses
7. **Startup sequence** (lines 313-346):
   - Connect to MongoDB
   - Load stats from DB (so numbers survive restarts)
   - Load seed blocklist
   - Start the built-in mock generator
   - Print startup banner

---

### 📡 Distributed Collector Node

#### [collector/collector.js](file:///c:/Users/Admin/Desktop/NS_Project/collector/collector.js)
A **standalone script** you can run in separate terminals. Each instance acts as a remote sensor:

```bash
node collector/collector.js --name "Collector-A" --server http://localhost:3000
node collector/collector.js --name "Collector-B" --server http://192.168.1.10:3000
node collector/collector.js --name "Collector-C" --interval 2000
```

How it works:
1. Reads config from command-line flags (`--name`, `--server`, `--interval`, `--malicious-ratio`)
2. Every N milliseconds, generates a fake DNS query (same logic as mockDnsGenerator)
3. Sends it via `axios.post()` to the central server's `/api/collect` endpoint
4. Each query includes `collectorId: "Collector-A"` so the server knows which node sent it
5. Prints status every 15 seconds (sent count, error count)

**What makes this "distributed"**: You can run collectors on **different machines** pointing to the same central server. In a real deployment, each collector would sit on a different network segment capturing local DNS traffic.

---

### 📊 REST API Routes

#### [server/routes/queries.js](file:///c:/Users/Admin/Desktop/NS_Project/server/routes/queries.js)
- `GET /api/queries` — Returns paginated DNS query log. Supports filters: `malicious`, `queryType`, `domain`, `startDate`, `endDate`
- `GET /api/queries/:id` — Returns a single query by MongoDB ID

#### [server/routes/threats.js](file:///c:/Users/Admin/Desktop/NS_Project/server/routes/threats.js)
- `GET /api/threats` — Returns only malicious queries (paginated, filterable by severity)
- `GET /api/threats/top` — **MongoDB aggregation** that groups by domain, counts hits, and returns top 10 most-seen malicious domains
- `GET /api/threats/indicators` — Returns all 33 seed blocklist entries from MongoDB
- `GET /api/threats/:id` — Single threat detail with related indicators

#### [server/routes/alerts.js](file:///c:/Users/Admin/Desktop/NS_Project/server/routes/alerts.js)
- `GET /api/alerts` — Paginated alert history with severity/type/acknowledged filters
- `PATCH /api/alerts/:id/acknowledge` — Mark an alert as handled (sets `acknowledged: true`)

#### [server/routes/stats.js](file:///c:/Users/Admin/Desktop/NS_Project/server/routes/stats.js)
- `GET /api/stats` — Dashboard statistics: total queries, threats, severity breakdown, query type distribution, top countries
- `GET /api/stats/timeline` — Time-series data in 5-minute buckets for the last 2 hours (uses MongoDB `$dateTrunc` aggregation)

---

### 🖥️ Frontend Dashboard

#### [public/index.html](file:///c:/Users/Admin/Desktop/NS_Project/public/index.html)
The single-page dashboard. Key sections:
- **Header** — Logo, connection status indicator, live clock
- **Collector Nodes Bar** — Shows which collectors are active/idle/offline with query counts
- **Stats Bar** — 5 cards: Total Queries, Threats, Alerts, Threat Rate, Queries/min
- **Main Grid**: Timeline chart, Query Types doughnut, Severity bars, World map, Live threat feed, Top domains table

Loads CDN libraries:
- **Leaflet.js** — for the world map
- **Chart.js** — for timeline and doughnut charts
- **Socket.IO client** — for real-time events

#### [public/js/socket.js](file:///c:/Users/Admin/Desktop/NS_Project/public/js/socket.js)
Connects to the server via WebSocket. Listens for 5 events:
- `new_query` — every DNS query processed
- `new_threat` — queries with score > 0
- `new_alert` — alerts (score ≥ 35)
- `stats_update` — stats pushed every 2 seconds
- `collector_status` — collector node status updates

Uses a **publish-subscribe pattern**: other modules call `SocketManager.on('event', callback)` to register handlers.

#### [public/js/charts.js](file:///c:/Users/Admin/Desktop/NS_Project/public/js/charts.js)
Two charts:
1. **Timeline (line chart)** — dual-axis showing "Total Queries" (cyan) vs "Threats" (red). Updated every 3 seconds by flushing an accumulator buffer.
2. **Query Types (doughnut chart)** — shows distribution of A, AAAA, MX, TXT, CNAME, NS queries. Updated every 5 seconds.

#### [public/js/map.js](file:///c:/Users/Admin/Desktop/NS_Project/public/js/map.js)
Uses Leaflet with **CartoDB Dark Matter** tiles (dark-themed map). When a threat arrives:
1. Gets lat/lng from the enrichment data
2. Creates a **pulsing colored dot** (red=critical, orange=high, yellow=medium, blue=low)
3. Attaches a click popup showing domain, score, IP, location
4. Caps at 200 markers (oldest removed first)

#### [public/js/threatFeed.js](file:///c:/Users/Admin/Desktop/NS_Project/public/js/threatFeed.js)
A scrolling feed of threat cards. Each card shows:
- Domain name
- Detection reason
- Collector ID + Client IP
- Timestamp
- Severity-colored score badge + left border

Supports filtering by severity dropdown.

#### [public/js/app.js](file:///c:/Users/Admin/Desktop/NS_Project/public/js/app.js)
The **main orchestrator**. On page load:
1. Initializes all modules (Charts, Map, Threat Feed)
2. Connects Socket.IO
3. Registers event handlers that route data to the right modules
4. Starts a clock
5. Fetches initial "Top Threats" data from the REST API
6. Handles collector status updates (renders the collector pills in the header)

---

## What You'll See During a Demo

### Starting the System
```bash
# Terminal 1: Start central server
npm run dev
# → "DNS Threat Intelligence Monitor — Central Server"
# → "Dashboard: http://localhost:3000"

# Terminal 2: Start Collector A
node collector/collector.js --name "Collector-A"

# Terminal 3: Start Collector B
node collector/collector.js --name "Collector-B" --interval 3000
```

### What Happens on the Dashboard (http://localhost:3000):

| Time | What You See |
|------|-------------|
| 0-5s | Dashboard loads, shows "Live" status, collector nodes appear as green pills |
| 5-15s | Stats start counting up. Timeline chart begins drawing. First threat cards appear in the feed. |
| 15-30s | Map shows pulsing dots appearing worldwide. Doughnut chart fills up with query type distribution. |
| 30s+ | Top Malicious Domains table populates with ranked threats. Severity bars show critical/high/medium/low breakdown. |

### Types of Threats You'll See:

| Threat Type | Example Domain | Score | How It's Detected |
|------------|---------------|-------|-------------------|
| **Blocklist match** | `evil-malware.xyz` | 80 (Critical) | Domain exists in the 25-domain seed list |
| **Blocklist match** | `botnet-controller.cc` | 80 (Critical) | Same — direct match |
| **DGA domain** | `r7k8gpkhd7e4c.buzz` | 55 (Medium) | Shannon entropy > 3.5 (too random) |
| **DNS tunneling** | `4a8f9c2d1e3b...cdn-service.net` | 50 (Medium) | Subdomain > 30 chars + hex pattern |
| **Suspicious TLD** | `anything.xyz` | 15 (Low) | `.xyz` is in the suspicious TLD list |
| **Clean traffic** | `google.com` | 0 | Doesn't trigger any detection |

### Demo Talking Points:
1. "The system has a **distributed architecture** — multiple collector nodes push data to a central server"
2. "We use **Shannon entropy** (information theory) to detect algorithmically generated domains"
3. "DNS tunneling detection works by identifying abnormally long subdomains that could encode exfiltrated data"
4. "The dashboard updates in **real-time** via WebSockets (Socket.IO), not HTTP polling"
5. "Data is persisted in **MongoDB** with automatic TTL cleanup — queries expire after 7 days, alerts after 30 days"

---

## How to Add Real Live DNS Capture

> [!WARNING]
> Real DNS capture requires **administrator/root privileges** and a machine that acts as a DNS server or network tap. This is complex and OS-dependent.

### Option 1: Passive DNS Capture (Best for Demo)

Install `dns2` npm package which can create a DNS proxy server:

```bash
npm install dns2
```

Create `collector/live-collector.js`:

```js
const { UDPServer } = require('dns2');
const axios = require('axios');
const dgram = require('dgram');

const CENTRAL_SERVER = 'http://localhost:3000';
const COLLECTOR_NAME = 'Live-Collector';
const UPSTREAM_DNS = '8.8.8.8'; // Forward to Google DNS

const server = new UDPServer({
  handle: async (request, send, rinfo) => {
    const [question] = request.questions;
    const domain = question.name;
    const queryType = getTypeName(question.type);

    // Send to central server for analysis
    try {
      await axios.post(`${CENTRAL_SERVER}/api/collect`, {
        domain,
        queryType,
        clientIp: rinfo.address,
        responseIps: [],
        responseCode: 'NOERROR',
        ttl: 300,
        timestamp: new Date().toISOString(),
        collectorId: COLLECTOR_NAME,
      });
    } catch (err) {
      // Don't block DNS resolution if central server is down
    }

    // Forward the query to real upstream DNS
    const response = await forwardQuery(request, UPSTREAM_DNS);
    send(response);
  },
});

server.listen({ udp: 5353 }); // Listen on port 5353 (non-privileged)
console.log(`[${COLLECTOR_NAME}] Listening on UDP port 5353`);
console.log('Set your computer DNS to 127.0.0.1:5353 to capture real traffic');

function getTypeName(type) {
  const types = { 1: 'A', 28: 'AAAA', 15: 'MX', 16: 'TXT', 5: 'CNAME', 2: 'NS' };
  return types[type] || 'A';
}
```

**How to use it:**
1. Run `node collector/live-collector.js` as administrator
2. Change your computer's DNS settings to `127.0.0.1` port `5353`
3. All your web browsing DNS queries will now flow through the system
4. The collector forwards them to Google DNS (8.8.8.8) so your internet still works

### Option 2: DNS Log Tailing (Easiest)

If you have a DNS server like **Pi-hole**, **dnsmasq**, or **BIND** running, you can tail its log file:

```js
const fs = require('fs');
const { Tail } = require('tail');  // npm install tail
const axios = require('axios');

// Tail the dnsmasq/pihole log
const tail = new Tail('/var/log/pihole.log');

tail.on('line', async (line) => {
  // Parse: "Apr 12 12:00:00 dnsmasq[1234]: query[A] google.com from 192.168.1.5"
  const match = line.match(/query\[(\w+)\]\s+(\S+)\s+from\s+(\S+)/);
  if (match) {
    await axios.post('http://localhost:3000/api/collect', {
      domain: match[2],
      queryType: match[1],
      clientIp: match[3],
      collectorId: 'PiHole-Collector',
      timestamp: new Date().toISOString(),
    });
  }
});
```

### Option 3: Network Packet Capture (Most Advanced)

Requires `pcap` library and root/admin access:

```bash
npm install pcap
```

```js
const pcap = require('pcap');
// Create a capture session on the network interface
const session = pcap.createSession('eth0', { filter: 'udp port 53' });

session.on('packet', (rawPacket) => {
  const packet = pcap.decode.packet(rawPacket);
  // Parse DNS header from UDP payload
  // Extract domain name, query type, source IP
  // POST to http://localhost:3000/api/collect
});
```

> [!CAUTION]
> This requires raw socket access. On Windows, you need **Npcap** installed. On Linux, you need `sudo`. It won't work on most college lab machines without admin access.

### Recommendation for Your Demo:
Stick with the **simulated data**. It demonstrates all the same concepts (entropy analysis, blocklist matching, real-time dashboards, distributed architecture) without needing admin privileges. If a teacher asks "is this real traffic?", say:

> "The system uses simulated DNS traffic for the demo environment. In production, the collector nodes would be replaced with DNS proxy servers or network packet capture tools that feed real queries into the same processing pipeline. The detection algorithms, database design, and real-time dashboard all work identically with real data."

---

## Quick Reference: File → Purpose

| File | One-Line Purpose |
|------|-----------------|
| `package.json` | npm dependencies and scripts |
| `.env` | MongoDB URI, port, mock settings |
| `server/index.js` | Central server: Express + Socket.IO + processing pipeline |
| `server/config/db.js` | MongoDB connection with auto-retry |
| `server/models/DnsQuery.js` | DNS query MongoDB schema (7-day TTL) |
| `server/models/ThreatIndicator.js` | Blocklist entry schema |
| `server/models/Alert.js` | Security alert schema (30-day TTL) |
| `server/services/mockDnsGenerator.js` | Fake DNS traffic (85% good, 15% bad) |
| `server/services/threatFeedSync.js` | 25 malicious domains + 8 IPs blocklist |
| `server/services/detectionEngine.js` | DGA (entropy) + tunneling detection algorithms |
| `server/services/enrichmentService.js` | Attaches GeoIP data to queries |
| `server/utils/threatScorer.js` | Blocklist→80, DGA→55, Tunnel→50, TLD→15 |
| `server/utils/geoip.js` | IP → country/city/coordinates |
| `server/routes/queries.js` | REST API for query logs |
| `server/routes/threats.js` | REST API for threats + top domains aggregation |
| `server/routes/alerts.js` | REST API for alerts + acknowledge |
| `server/routes/stats.js` | REST API for dashboard stats + timeline |
| `collector/collector.js` | Standalone distributed collector node |
| `public/index.html` | Dashboard HTML layout |
| `public/css/styles.css` | Dark SOC theme (600+ lines CSS) |
| `public/js/socket.js` | Socket.IO client connection |
| `public/js/charts.js` | Chart.js timeline + doughnut |
| `public/js/map.js` | Leaflet world map with pulsing markers |
| `public/js/threatFeed.js` | Live scrolling threat card feed |
| `public/js/app.js` | Main app initialization + wiring |
