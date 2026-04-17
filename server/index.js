/**
 * Real-Time Distributed DNS Threat Intelligence Monitor
 * 
 * Central Server — receives data from distributed collector nodes
 * - REST API + Socket.IO for real-time dashboard
 * - POST /api/collect endpoint for collector nodes
 * - Simplified threat pipeline: blocklist check + entropy analysis
 */

require('dotenv').config();
const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const cors = require('cors');
const path = require('path');

// Database
const connectDB = require('./config/db');

// Models
const DnsQuery = require('./models/DnsQuery');
const Alert = require('./models/Alert');

// Services
const { startGenerator } = require('./services/mockDnsGenerator');
const { loadSeedBlocklist, isBlacklisted } = require('./services/threatFeedSync');
const { enrichQuery } = require('./services/enrichmentService');
const { analyzeQuery } = require('./services/detectionEngine');
const { calculateThreatScore } = require('./utils/threatScorer');
const { startLiveCollector } = require('./services/liveDnsCollector');

// Mode: "demo" = simulated traffic, "live" = real DNS capture
const MODE = (process.env.MODE || 'demo').toLowerCase();

// Routes
const queriesRouter = require('./routes/queries');
const threatsRouter = require('./routes/threats');
const alertsRouter = require('./routes/alerts');
const statsRouter = require('./routes/stats');

// ============================================================
// Server Setup
// ============================================================

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: '*', methods: ['GET', 'POST'] },
});

// Middleware
app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));

// API Routes
app.use('/api/queries', queriesRouter);
app.use('/api/threats', threatsRouter);
app.use('/api/alerts', alertsRouter);
app.use('/api/stats', statsRouter);

// Health check
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok', uptime: process.uptime(), timestamp: new Date() });
});

// ============================================================
// Distributed Collector Tracking
// ============================================================

const collectors = new Map(); // collectorId → { lastSeen, queryCount }

/**
 * POST /api/collect
 * Receives DNS query data from distributed collector nodes
 */
app.post('/api/collect', (req, res) => {
  const query = req.body;
  const collectorId = query.collectorId || req.headers['x-collector-id'] || 'Unknown';

  // Track collector
  if (!collectors.has(collectorId)) {
    console.log(`[Collector] New collector registered: ${collectorId}`);
    collectors.set(collectorId, { lastSeen: new Date(), queryCount: 0 });
  }
  const tracker = collectors.get(collectorId);
  tracker.lastSeen = new Date();
  tracker.queryCount++;

  // Broadcast collector status
  io.emit('collector_status', getCollectorStatuses());

  // Process the query through the threat pipeline
  processQuery({ ...query, collectorId });

  res.status(200).json({ status: 'accepted', collectorId });
});

/**
 * GET /api/collectors
 * Returns status of all known collector nodes
 */
app.get('/api/collectors', (req, res) => {
  res.json({ success: true, data: getCollectorStatuses() });
});

function getCollectorStatuses() {
  const statuses = [];
  const now = Date.now();
  for (const [id, data] of collectors.entries()) {
    const ageMs = now - new Date(data.lastSeen).getTime();
    statuses.push({
      id,
      lastSeen: data.lastSeen,
      queryCount: data.queryCount,
      status: ageMs < 10000 ? 'active' : ageMs < 30000 ? 'idle' : 'offline',
    });
  }
  return statuses;
}

// Serve frontend for all other routes
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});

// ============================================================
// Real-time Stats Tracking
// ============================================================

const liveStats = {
  totalQueries: 0,
  totalThreats: 0,
  queriesPerMinute: 0,
  threatsPerMinute: 0,
  threatRate: 0,
  activeAlerts: 0,
  recentQueries: [],
  recentThreats: [],
};

let currentSecondQueries = 0;
let currentSecondThreats = 0;

setInterval(() => {
  liveStats.recentQueries.push(currentSecondQueries);
  liveStats.recentThreats.push(currentSecondThreats);
  if (liveStats.recentQueries.length > 60) liveStats.recentQueries.shift();
  if (liveStats.recentThreats.length > 60) liveStats.recentThreats.shift();

  liveStats.queriesPerMinute = liveStats.recentQueries.reduce((a, b) => a + b, 0);
  liveStats.threatsPerMinute = liveStats.recentThreats.reduce((a, b) => a + b, 0);
  liveStats.threatRate = liveStats.queriesPerMinute > 0
    ? ((liveStats.threatsPerMinute / liveStats.queriesPerMinute) * 100).toFixed(1)
    : 0;

  currentSecondQueries = 0;
  currentSecondThreats = 0;
}, 1000);

// Emit stats every 2 seconds
setInterval(() => {
  io.emit('stats_update', {
    totalQueries: liveStats.totalQueries,
    totalThreats: liveStats.totalThreats,
    queriesPerMinute: liveStats.queriesPerMinute,
    threatsPerMinute: liveStats.threatsPerMinute,
    threatRate: parseFloat(liveStats.threatRate),
    activeAlerts: liveStats.activeAlerts,
  });
}, 2000);

// ============================================================
// DNS Query Processing Pipeline (simplified)
// ============================================================

async function processQuery(rawQuery) {
  try {
    // Step 1: Enrich with GeoIP
    const enriched = enrichQuery(rawQuery);

    // Step 2: Check blocklist (simple boolean)
    const blacklisted = isBlacklisted(enriched.domain);

    // Step 3: Run detection engine (DGA + tunneling only)
    const detections = analyzeQuery(enriched);

    // Step 4: Simple scoring
    const { score, severity, reasons } = calculateThreatScore({
      domain: enriched.domain,
      isBlacklisted: blacklisted,
      detections,
    });

    // Step 5: Save to database
    const queryDoc = new DnsQuery({
      ...enriched,
      threatScore: score,
      isMalicious: score > 0,
      detectionReasons: reasons,
      feedMatches: blacklisted ? ['seed'] : [],
    });
    await queryDoc.save();

    // Step 6: Update stats
    liveStats.totalQueries++;
    currentSecondQueries++;

    // Step 7: Emit query to dashboard
    io.emit('new_query', {
      _id: queryDoc._id,
      domain: queryDoc.domain,
      queryType: queryDoc.queryType,
      clientIp: queryDoc.clientIp,
      collectorId: rawQuery.collectorId || 'local',
      threatScore: queryDoc.threatScore,
      isMalicious: queryDoc.isMalicious,
      enrichment: queryDoc.enrichment,
      timestamp: queryDoc.timestamp,
    });

    // Step 8: If threat, emit + create alert
    if (score > 0) {
      liveStats.totalThreats++;
      currentSecondThreats++;

      const threatData = {
        _id: queryDoc._id,
        domain: queryDoc.domain,
        queryType: queryDoc.queryType,
        clientIp: queryDoc.clientIp,
        collectorId: rawQuery.collectorId || 'local',
        threatScore: score,
        severity,
        detectionReasons: reasons,
        enrichment: queryDoc.enrichment,
        timestamp: queryDoc.timestamp,
      };

      io.emit('new_threat', threatData);

      // Create alert for medium+ severity
      if (score >= 35) {
        const alertType = detections.isDGA ? 'dga'
          : detections.isTunneling ? 'tunneling'
          : blacklisted ? 'blocklist'
          : 'anomaly';

        const alert = new Alert({
          domain: queryDoc.domain,
          severity,
          type: alertType,
          description: `${severity.toUpperCase()}: ${queryDoc.domain} (Score: ${score})`,
          detectionReasons: reasons,
          relatedQuery: queryDoc._id,
          clientIp: queryDoc.clientIp,
          enrichment: {
            country: queryDoc.enrichment?.country,
            countryCode: queryDoc.enrichment?.countryCode,
            lat: queryDoc.enrichment?.lat,
            lng: queryDoc.enrichment?.lng,
          },
        });

        await alert.save();
        liveStats.activeAlerts++;

        io.emit('new_alert', {
          _id: alert._id,
          domain: alert.domain,
          severity: alert.severity,
          type: alert.type,
          description: alert.description,
          detectionReasons: alert.detectionReasons,
          clientIp: alert.clientIp,
          enrichment: alert.enrichment,
          createdAt: alert.createdAt,
        });
      }
    }
  } catch (error) {
    console.error('[Pipeline] Error processing query:', error.message);
  }
}

// ============================================================
// Socket.IO Connection Handler
// ============================================================

io.on('connection', (socket) => {
  console.log(`[Socket] Client connected: ${socket.id}`);

  // Send current stats
  socket.emit('stats_update', {
    totalQueries: liveStats.totalQueries,
    totalThreats: liveStats.totalThreats,
    queriesPerMinute: liveStats.queriesPerMinute,
    threatsPerMinute: liveStats.threatsPerMinute,
    threatRate: parseFloat(liveStats.threatRate || 0),
    activeAlerts: liveStats.activeAlerts,
  });

  // Send collector statuses
  socket.emit('collector_status', getCollectorStatuses());

  socket.on('disconnect', () => {
    console.log(`[Socket] Client disconnected: ${socket.id}`);
  });
});

// ============================================================
// Startup
// ============================================================

const PORT = process.env.PORT || 3000;

async function start() {
  await connectDB();

  // Load initial stats from DB (so counters survive restarts)
  liveStats.totalQueries = await DnsQuery.countDocuments();
  liveStats.totalThreats = await DnsQuery.countDocuments({ isMalicious: true });
  liveStats.activeAlerts = await Alert.countDocuments({ acknowledged: false });

  // Load seed blocklist
  await loadSeedBlocklist();

  // ── MODE SWITCH ──
  if (MODE === 'live') {
    // LIVE MODE: Start real DNS proxy — captures actual DNS from this PC
    const live = startLiveCollector((query) => {
      processQuery(query);
    });

    // If live mode fails (port 53 locked), fall back to demo
    live.onFallback(() => {
      console.log('[Server] Falling back to DEMO mode...');
      startDemoMode();
    });
  } else {
    // DEMO MODE: Simulated traffic + accept dummy collectors
    startDemoMode();
  }

  server.listen(PORT, () => {
    console.log('');
    console.log('╔══════════════════════════════════════════════════════════╗');
    console.log(`║   DNS Threat Intelligence Monitor — Central Server      ║`);
    console.log(`║   Mode:          ${MODE.toUpperCase().padEnd(38)}║`);
    console.log(`║   Dashboard:     http://localhost:${PORT}                   ║`);
    if (MODE === 'live') {
      console.log('║   DNS Proxy:     UDP port 53 (set PC DNS → 127.0.0.1)   ║');
    } else {
      console.log(`║   Collector API: POST http://localhost:${PORT}/api/collect  ║`);
    }
    console.log('║   Socket.IO:     Connected                              ║');
    console.log('╚══════════════════════════════════════════════════════════╝');
    console.log('');
    if (MODE === 'demo') {
      console.log('To run distributed collectors:');
      console.log(`  node collector/collector.js --name "Collector-A" --server http://localhost:${PORT}`);
      console.log(`  node collector/collector.js --name "Collector-B" --server http://localhost:${PORT}`);
      console.log(`  node collector/collector.js --name "Collector-C" --server http://localhost:${PORT}`);
      console.log('');
    }
    if (MODE === 'live') {
      console.log('📌 To capture real DNS traffic:');
      console.log('   1. Run this terminal as Administrator');
      console.log('   2. Go to Settings → Network → Wi-Fi/Ethernet → DNS');
      console.log('   3. Set DNS to Manual → 127.0.0.1');
      console.log('   4. Open any website — queries will appear on the dashboard');
      console.log('');
      console.log('⚠️  Remember to restore your DNS settings when done!');
      console.log('');
    }
  });
}

/** Start demo mode with mock generator */
function startDemoMode() {
  startGenerator((query) => {
    processQuery({ ...query, collectorId: 'Built-in' });
  });
}

start().catch(err => {
  console.error('[FATAL] Server startup failed:', err);
  process.exit(1);
});
