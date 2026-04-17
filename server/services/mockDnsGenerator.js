/**
 * Mock DNS Traffic Generator
 * 
 * Generates realistic DNS queries for demonstration and testing.
 * Mixes benign domains (~85%) with malicious patterns (~15%):
 *   - Known blocklisted domains
 *   - DGA-like random domains
 *   - Tunneling-like long subdomains
 *   - Fast-flux simulated responses
 */

const { SEED_BLOCKLIST } = require('./threatFeedSync');

// ============================================================
// Domain Pools
// ============================================================

const BENIGN_DOMAINS = [
  'google.com', 'www.google.com', 'mail.google.com', 'drive.google.com',
  'facebook.com', 'www.facebook.com', 'instagram.com',
  'youtube.com', 'www.youtube.com',
  'twitter.com', 'x.com',
  'github.com', 'api.github.com', 'raw.githubusercontent.com',
  'amazon.com', 'aws.amazon.com', 's3.amazonaws.com',
  'microsoft.com', 'login.microsoftonline.com', 'outlook.office365.com',
  'apple.com', 'icloud.com',
  'netflix.com', 'www.netflix.com',
  'reddit.com', 'old.reddit.com',
  'linkedin.com', 'www.linkedin.com',
  'wikipedia.org', 'en.wikipedia.org',
  'stackoverflow.com',
  'cloudflare.com', 'cdn.cloudflare.com',
  'zoom.us', 'meet.google.com',
  'slack.com', 'app.slack.com',
  'dropbox.com', 'www.dropbox.com',
  'spotify.com', 'open.spotify.com',
  'twitch.tv', 'www.twitch.tv',
  'discord.com', 'cdn.discordapp.com',
  'whatsapp.com', 'web.whatsapp.com',
  'medium.com', 'dev.to',
  'npmjs.com', 'registry.npmjs.org',
  'docker.com', 'hub.docker.com',
  'ubuntu.com', 'packages.ubuntu.com',
];

// Random client IP pools (private + public-looking ranges)
const CLIENT_IP_POOLS = [
  // Internal network simulation
  () => `192.168.1.${Math.floor(Math.random() * 254) + 1}`,
  () => `10.0.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`,
  // "External" IPs for geo-diversity
  () => `${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`,
];

const QUERY_TYPES = ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS'];
const QUERY_TYPE_WEIGHTS = [50, 15, 10, 8, 12, 5]; // A records most common

// ============================================================
// DGA-like Domain Generation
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
  // Generate a long hex-like subdomain (simulates encoded data)
  const hexChars = '0123456789abcdef';
  const subLen = 25 + Math.floor(Math.random() * 30);
  let sub = '';
  for (let i = 0; i < subLen; i++) {
    sub += hexChars[Math.floor(Math.random() * hexChars.length)];
  }
  return `${sub}.${base}`;
}

function generateFastFluxIps() {
  const count = 3 + Math.floor(Math.random() * 6);
  const ips = [];
  for (let i = 0; i < count; i++) {
    ips.push(`${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`);
  }
  return ips;
}

// ============================================================
// Query Generator
// ============================================================

function weightedRandom(weights) {
  const total = weights.reduce((a, b) => a + b, 0);
  let r = Math.random() * total;
  for (let i = 0; i < weights.length; i++) {
    r -= weights[i];
    if (r <= 0) return i;
  }
  return weights.length - 1;
}

/**
 * Generate a single mock DNS query
 * @param {number} maliciousRatio - Probability of generating a malicious query (0-1)
 * @returns {object} Mock DNS query
 */
function generateQuery(maliciousRatio = 0.15) {
  const isMalicious = Math.random() < maliciousRatio;
  const clientIpGen = CLIENT_IP_POOLS[Math.floor(Math.random() * CLIENT_IP_POOLS.length)];
  const clientIp = clientIpGen();

  let domain, queryType, responseIps, responseCode;

  if (isMalicious) {
    // Randomly choose malicious type
    const malType = Math.random();

    if (malType < 0.35) {
      // Known blocklisted domain
      const blocklisted = SEED_BLOCKLIST.domains;
      domain = blocklisted[Math.floor(Math.random() * blocklisted.length)].indicator;
      queryType = QUERY_TYPES[weightedRandom(QUERY_TYPE_WEIGHTS)];
      responseIps = [`${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`];
      responseCode = 'NOERROR';
    } else if (malType < 0.60) {
      // DGA domain
      domain = generateDGADomain();
      queryType = 'A';
      responseIps = [`${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`];
      responseCode = Math.random() < 0.4 ? 'NXDOMAIN' : 'NOERROR';
    } else if (malType < 0.80) {
      // DNS tunneling
      domain = generateTunnelingDomain();
      queryType = Math.random() < 0.6 ? 'TXT' : 'A';
      responseIps = [];
      responseCode = 'NOERROR';
    } else {
      // Fast-flux
      const fluxDomains = ['fast-flux-net.racing', 'botnet-controller.cc', 'dga-seed-alpha.win'];
      domain = fluxDomains[Math.floor(Math.random() * fluxDomains.length)];
      queryType = 'A';
      responseIps = generateFastFluxIps();
      responseCode = 'NOERROR';
    }
  } else {
    // Benign query
    domain = BENIGN_DOMAINS[Math.floor(Math.random() * BENIGN_DOMAINS.length)];
    queryType = QUERY_TYPES[weightedRandom(QUERY_TYPE_WEIGHTS)];
    responseIps = [`${Math.floor(Math.random() * 200) + 20}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 254) + 1}`];
    responseCode = 'NOERROR';
  }

  return {
    domain,
    queryType,
    clientIp,
    responseIps,
    responseCode,
    ttl: [60, 120, 300, 600, 3600, 86400][Math.floor(Math.random() * 6)],
    timestamp: new Date(),
  };
}

/**
 * Start the mock DNS generator
 * @param {function} onQuery - Callback for each generated query
 * @param {object} options
 * @param {number} options.intervalMs - Milliseconds between queries
 * @param {number} options.maliciousRatio - Probability of malicious query
 * @returns {object} Timer handle with stop() method
 */
function startGenerator(onQuery, options = {}) {
  const intervalMs = options.intervalMs || parseInt(process.env.MOCK_DNS_INTERVAL_MS) || 1500;
  const maliciousRatio = options.maliciousRatio || parseFloat(process.env.MOCK_MALICIOUS_RATIO) || 0.15;

  console.log(`[MockDNS] Generator started — interval: ${intervalMs}ms, malicious ratio: ${(maliciousRatio * 100).toFixed(0)}%`);

  const timer = setInterval(() => {
    const query = generateQuery(maliciousRatio);
    onQuery(query);
  }, intervalMs);

  return {
    stop: () => {
      clearInterval(timer);
      console.log('[MockDNS] Generator stopped');
    },
  };
}

module.exports = { generateQuery, startGenerator };
