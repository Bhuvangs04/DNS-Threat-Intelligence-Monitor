/**
 * Live DNS Collector — captures REAL DNS queries from the local machine
 * 
 * How it works:
 *   1. Starts a UDP DNS proxy on port 53
 *   2. You set your PC's DNS to 127.0.0.1
 *   3. Every DNS query your PC makes passes through this proxy
 *   4. We extract domain + query type + source IP
 *   5. Forward the raw packet to upstream DNS (8.8.8.8) so internet works
 *   6. Feed the captured query into our processing pipeline
 * 
 * Requires: Run as Administrator (port 53 needs elevated privileges)
 * Uses: Only built-in Node.js modules (dgram) — no extra npm packages
 */

const dgram = require('dgram');

const UPSTREAM_DNS = '8.8.8.8';
const UPSTREAM_PORT = 53;
const LISTEN_PORT = 53;

// DNS query type number → name
const QUERY_TYPE_MAP = {
  1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR',
  15: 'MX', 16: 'TXT', 28: 'AAAA', 33: 'SRV', 255: 'ANY',
};

/**
 * Parse the domain name from a DNS packet's question section.
 * DNS encodes names as length-prefixed labels:
 *   "www.google.com" → [3]w w w [6]g o o g l e [3]c o m [0]
 * 
 * @param {Buffer} packet - raw DNS UDP payload
 * @returns {{ domain: string, queryType: string } | null}
 */
function parseDnsQuestion(packet) {
  try {
    if (packet.length < 12) return null;

    // The question section starts at byte 12 (after the 12-byte header)
    let offset = 12;
    const labels = [];

    // Read labels until we hit a 0-length label (root)
    while (offset < packet.length) {
      const labelLen = packet[offset];
      if (labelLen === 0) {
        offset++; // skip the null terminator
        break;
      }
      // Safety: don't read past the packet
      if (offset + 1 + labelLen > packet.length) return null;

      labels.push(packet.toString('ascii', offset + 1, offset + 1 + labelLen));
      offset += 1 + labelLen;
    }

    if (labels.length === 0) return null;

    // Read QTYPE (2 bytes after the name)
    const qtype = offset + 1 < packet.length ? packet.readUInt16BE(offset) : 1;
    const queryType = QUERY_TYPE_MAP[qtype] || 'A';

    return {
      domain: labels.join('.'),
      queryType,
    };
  } catch (err) {
    return null;
  }
}

/**
 * Start the live DNS collector
 * @param {function} onQuery - callback(queryObject) for each captured DNS query
 * @returns {object} with stop() method
 */
function startLiveCollector(onQuery) {
  const proxy = dgram.createSocket('udp4');

  // Track pending upstream requests to relay responses back
  const pending = new Map(); // transactionId → { clientAddr, clientPort, timestamp }

  // Upstream forwarder socket
  const upstream = dgram.createSocket('udp4');

  // ── Receive response from upstream DNS (8.8.8.8) ──
  upstream.on('message', (response, rinfo) => {
    if (response.length < 2) return;

    const txId = response.readUInt16BE(0);
    const client = pending.get(txId);
    if (client) {
      // Forward the response back to the original client
      proxy.send(response, 0, response.length, client.clientPort, client.clientAddr);
      pending.delete(txId);
    }
  });

  upstream.on('error', (err) => {
    console.error('[LiveDNS] Upstream socket error:', err.message);
  });

  // ── Receive DNS query from local machine ──
  let queryCount = 0;
  proxy.on('message', (packet, rinfo) => {
    queryCount++;
    console.log(`[LiveDNS] 📥 Packet #${queryCount} received from ${rinfo.address}:${rinfo.port} (${packet.length} bytes)`);

    if (packet.length < 12) {
      console.log('[LiveDNS] ⚠️  Packet too small, skipping');
      return;
    }

    // Parse the question to extract domain + type
    const question = parseDnsQuestion(packet);

    if (question) {
      console.log(`[LiveDNS] ✅ Captured: ${question.domain} [${question.queryType}] from ${rinfo.address}`);

      // Feed into our threat processing pipeline
      const queryObj = {
        domain: question.domain,
        queryType: question.queryType,
        clientIp: rinfo.address,
        responseIps: [],
        responseCode: 'NOERROR',
        ttl: 0,
        timestamp: new Date(),
        collectorId: 'Live-DNS',
      };
      onQuery(queryObj);
    } else {
      console.log('[LiveDNS] ⚠️  Could not parse DNS question from packet');
    }

    // Forward the raw packet to upstream DNS so the internet still works
    const txId = packet.readUInt16BE(0);
    pending.set(txId, {
      clientAddr: rinfo.address,
      clientPort: rinfo.port,
      timestamp: Date.now(),
    });

    upstream.send(packet, 0, packet.length, UPSTREAM_PORT, UPSTREAM_DNS);
    console.log(`[LiveDNS] ➡️  Forwarded to ${UPSTREAM_DNS}:${UPSTREAM_PORT}`);
  });

  proxy.on('error', (err) => {
    if (err.code === 'EACCES' || err.code === 'EADDRINUSE') {
      console.error('');
      console.error('╔══════════════════════════════════════════════════════════════╗');
      console.error('║   ❌  LIVE DNS CAPTURE FAILED                               ║');
      console.error('║                                                              ║');
      if (err.code === 'EACCES') {
        console.error('║   Port 53 requires Administrator privileges.                ║');
        console.error('║   Please restart with: "Run as Administrator"               ║');
      } else {
        console.error('║   Port 53 is already in use by another DNS service.         ║');
        console.error('║   Stop the other service or switch to MODE=demo             ║');
      }
      console.error('║                                                              ║');
      console.error('║   Falling back to DEMO mode...                               ║');
      console.error('╚══════════════════════════════════════════════════════════════╝');
      console.error('');

      // Signal that live mode failed so server can fallback
      if (proxy._fallbackCallback) proxy._fallbackCallback();
    } else {
      console.error('[LiveDNS] Socket error:', err.message);
    }
  });

  proxy.bind(LISTEN_PORT, '0.0.0.0', () => {
    console.log('');
    console.log('╔══════════════════════════════════════════════════════════════╗');
    console.log('║   ✅  LIVE DNS CAPTURE ACTIVE                               ║');
    console.log(`║   Listening on:  UDP port ${LISTEN_PORT} (all interfaces)              ║`);
    console.log(`║   Upstream DNS:  ${UPSTREAM_DNS}:${UPSTREAM_PORT}                              ║`);
    console.log('║                                                              ║');
    console.log('║   ⚡ Set your PC DNS to: 127.0.0.1                           ║');
    console.log('║      Settings → Network → DNS → Manual → 127.0.0.1          ║');
    console.log('║                                                              ║');
    console.log('║   All your DNS queries will now appear on the dashboard.     ║');
    console.log('╚══════════════════════════════════════════════════════════════╝');
    console.log('');
  });

  // Cleanup stale pending entries every 30 seconds
  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [txId, data] of pending.entries()) {
      if (now - data.timestamp > 10000) pending.delete(txId);
    }
  }, 30000);

  return {
    stop: () => {
      clearInterval(cleanupTimer);
      proxy.close();
      upstream.close();
      console.log('[LiveDNS] Collector stopped');
    },
    onFallback: (cb) => { proxy._fallbackCallback = cb; },
  };
}

module.exports = { startLiveCollector };
