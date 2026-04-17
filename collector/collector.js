/**
 * Distributed DNS Collector Node
 * 
 * Simulates a distributed sensor that captures DNS traffic at a remote
 * network location and pushes it to the central monitoring server.
 * 
 * Usage:
 *   node collector/collector.js --name "Collector-A" --port 3000
 *   node collector/collector.js --name "Collector-B" --server http://192.168.1.10:3000
 *   node collector/collector.js --name "Collector-C" --interval 2000
 * 
 * Each collector identifies itself by name and sends DNS query data
 * to the central server via REST API (POST /api/collect).
 */

const axios = require('axios');

// ============================================================
// Configuration via command-line arguments
// ============================================================

const args = process.argv.slice(2);
function getArg(flag, defaultVal) {
  const idx = args.indexOf(flag);
  return idx !== -1 && args[idx + 1] ? args[idx + 1] : defaultVal;
}

const CONFIG = {
  name: getArg('--name', 'Collector-A'),
  server: getArg('--server', 'http://localhost:3000'),
  interval: parseInt(getArg('--interval', '2000')),
  maliciousRatio: parseFloat(getArg('--malicious-ratio', '0.15')),
};

// ============================================================
// Domain Pools
// ============================================================

const BENIGN_DOMAINS = [
  'google.com', 'www.google.com', 'mail.google.com',
  'facebook.com', 'instagram.com', 'youtube.com',
  'github.com', 'api.github.com',
  'amazon.com', 'aws.amazon.com',
  'microsoft.com', 'outlook.office365.com',
  'apple.com', 'netflix.com', 'reddit.com',
  'linkedin.com', 'wikipedia.org',
  'stackoverflow.com', 'cloudflare.com',
  'zoom.us', 'slack.com', 'dropbox.com',
  'spotify.com', 'discord.com',
  'npmjs.com', 'docker.com',
];

const MALICIOUS_DOMAINS = [
  'evil-malware.xyz', 'phishing-bank.tk', 'cryptominer.top',
  'botnet-controller.cc', 'ransomware-pay.su', 'data-exfil.pw',
  'keylogger-drop.club', 'trojan-update.work', 'exploit-kit.buzz',
  'fake-antivirus.gq', 'rat-controller.top', 'spy-implant.download',
  'credential-harvest.ga', 'zero-day-drop.cf', 'backdoor-shell.xyz',
];

const QUERY_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS'];
const QUERY_TYPE_WEIGHTS = [50, 15, 10, 8, 12, 5];

// ============================================================
// DNS query generation
// ============================================================

function generateDGADomain() {
  const tlds = ['.xyz', '.top', '.cc', '.tk', '.ml', '.pw', '.club', '.buzz'];
  const length = 8 + Math.floor(Math.random() * 12);
  const chars = 'abcdefghijklmnopqrstuvwxyz0123456789';
  let domain = '';
  for (let i = 0; i < length; i++) {
    domain += chars[Math.floor(Math.random() * chars.length)];
  }
  return domain + tlds[Math.floor(Math.random() * tlds.length)];
}

function generateTunnelingDomain() {
  const bases = ['update-server.com', 'cdn-service.net', 'api-endpoint.org'];
  const base = bases[Math.floor(Math.random() * bases.length)];
  const hexChars = '0123456789abcdef';
  const subLen = 25 + Math.floor(Math.random() * 30);
  let sub = '';
  for (let i = 0; i < subLen; i++) {
    sub += hexChars[Math.floor(Math.random() * hexChars.length)];
  }
  return `${sub}.${base}`;
}

function weightedRandom(weights) {
  const total = weights.reduce((a, b) => a + b, 0);
  let r = Math.random() * total;
  for (let i = 0; i < weights.length; i++) {
    r -= weights[i];
    if (r <= 0) return i;
  }
  return weights.length - 1;
}

function randomIp() {
  return `${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`;
}

function generateQuery() {
  const isMalicious = Math.random() < CONFIG.maliciousRatio;
  let domain, queryType;

  if (isMalicious) {
    const malType = Math.random();
    if (malType < 0.4) {
      domain = MALICIOUS_DOMAINS[Math.floor(Math.random() * MALICIOUS_DOMAINS.length)];
    } else if (malType < 0.75) {
      domain = generateDGADomain();
    } else {
      domain = generateTunnelingDomain();
    }
    queryType = malType > 0.75 && Math.random() < 0.6 ? 'TXT' : QUERY_TYPES[weightedRandom(QUERY_TYPE_WEIGHTS)];
  } else {
    domain = BENIGN_DOMAINS[Math.floor(Math.random() * BENIGN_DOMAINS.length)];
    queryType = QUERY_TYPES[weightedRandom(QUERY_TYPE_WEIGHTS)];
  }

  return {
    domain,
    queryType,
    clientIp: randomIp(),
    responseIps: [randomIp()],
    responseCode: isMalicious && Math.random() < 0.3 ? 'NXDOMAIN' : 'NOERROR',
    ttl: [60, 120, 300, 600, 3600][Math.floor(Math.random() * 5)],
    timestamp: new Date().toISOString(),
    collectorId: CONFIG.name,
  };
}

// ============================================================
// Data Transmission
// ============================================================

let sentCount = 0;
let errorCount = 0;

async function sendQuery(query) {
  try {
    await axios.post(`${CONFIG.server}/api/collect`, query, {
      timeout: 5000,
      headers: {
        'X-Collector-ID': CONFIG.name,
        'Content-Type': 'application/json',
      },
    });
    sentCount++;
  } catch (error) {
    errorCount++;
    if (errorCount === 1 || errorCount % 10 === 0) {
      console.error(`[${CONFIG.name}] Send failed (${errorCount} errors): ${error.message}`);
    }
  }
}

// ============================================================
// Main Loop
// ============================================================

function printStatus() {
  const uptime = Math.floor(process.uptime());
  console.log(
    `[${CONFIG.name}] Uptime: ${uptime}s | Sent: ${sentCount} | Errors: ${errorCount} | Rate: ${Math.round(60000 / CONFIG.interval)}/min`
  );
}

function start() {
  console.log('');
  console.log('╔══════════════════════════════════════════════════════╗');
  console.log(`║   DNS Collector Node: ${CONFIG.name.padEnd(32)}║`);
  console.log(`║   Central Server:    ${CONFIG.server.padEnd(32)}║`);
  console.log(`║   Interval:          ${(CONFIG.interval + 'ms').padEnd(32)}║`);
  console.log(`║   Malicious Ratio:   ${((CONFIG.maliciousRatio * 100).toFixed(0) + '%').padEnd(32)}║`);
  console.log('╚══════════════════════════════════════════════════════╝');
  console.log('');

  // Generate and send queries at configured interval
  setInterval(async () => {
    const query = generateQuery();
    await sendQuery(query);
  }, CONFIG.interval);

  // Print status every 15 seconds
  setInterval(printStatus, 15000);
}

start();
