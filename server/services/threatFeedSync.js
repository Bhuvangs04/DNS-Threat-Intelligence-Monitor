/**
 * Threat Feed Service — Seed Blocklist Only
 * 
 * Maintains a local blocklist of known malicious domains and IPs.
 * No external API calls required — works entirely offline.
 */

const ThreatIndicator = require('../models/ThreatIndicator');

// ============================================================
// Seed Blocklist
// ============================================================
const SEED_BLOCKLIST = {
  domains: [
    { indicator: 'evil-malware.xyz', tags: ['malware', 'c2'], description: 'Known malware C2 server' },
    { indicator: 'phishing-bank.tk', tags: ['phishing', 'financial'], description: 'Banking phishing campaign' },
    { indicator: 'cryptominer.top', tags: ['cryptomining', 'malware'], description: 'Crypto mining malware' },
    { indicator: 'botnet-controller.cc', tags: ['botnet', 'c2'], description: 'Botnet C2 infrastructure' },
    { indicator: 'ransomware-pay.su', tags: ['ransomware', 'c2'], description: 'Ransomware payment portal' },
    { indicator: 'data-exfil.pw', tags: ['exfiltration', 'apt'], description: 'Data exfiltration endpoint' },
    { indicator: 'keylogger-drop.club', tags: ['keylogger', 'malware'], description: 'Keylogger payload host' },
    { indicator: 'spam-relay.bid', tags: ['spam', 'relay'], description: 'Spam relay server' },
    { indicator: 'trojan-update.work', tags: ['trojan', 'malware'], description: 'Trojan update server' },
    { indicator: 'exploit-kit.buzz', tags: ['exploit', 'drive-by'], description: 'Exploit kit hosting' },
    { indicator: 'fake-antivirus.gq', tags: ['scareware', 'pup'], description: 'Fake antivirus scareware' },
    { indicator: 'malvertising.click', tags: ['malvertising', 'redirect'], description: 'Malvertising redirect' },
    { indicator: 'ddos-for-hire.ml', tags: ['ddos', 'booter'], description: 'DDoS-for-hire service' },
    { indicator: 'credential-harvest.ga', tags: ['phishing', 'credentials'], description: 'Credential harvesting' },
    { indicator: 'zero-day-drop.cf', tags: ['exploit', 'zero-day'], description: 'Zero-day exploit host' },
    { indicator: 'backdoor-shell.xyz', tags: ['backdoor', 'webshell'], description: 'Web shell backdoor' },
    { indicator: 'rat-controller.top', tags: ['rat', 'c2'], description: 'RAT controller' },
    { indicator: 'worm-spreader.info', tags: ['worm', 'propagation'], description: 'Worm propagation server' },
    { indicator: 'adware-install.stream', tags: ['adware', 'pup'], description: 'Adware installer' },
    { indicator: 'spy-implant.download', tags: ['spyware', 'apt'], description: 'Spyware implant delivery' },
    { indicator: 'darkweb-market.onion.ws', tags: ['darkweb', 'market'], description: 'Dark web marketplace proxy' },
    { indicator: 'fast-flux-net.racing', tags: ['fast-flux', 'evasion'], description: 'Fast-flux hosting' },
    { indicator: 'dga-seed-alpha.win', tags: ['dga', 'botnet'], description: 'DGA seeded botnet domain' },
    { indicator: 'cryptojack.link', tags: ['cryptojacking', 'browser'], description: 'Cryptojacking script host' },
    { indicator: 'supply-chain-attack.cc', tags: ['supply-chain', 'apt'], description: 'Supply chain attack server' },
  ],
  ips: [
    { indicator: '185.220.101.1', tags: ['tor-exit', 'anonymizer'], description: 'Known Tor exit node' },
    { indicator: '91.219.236.222', tags: ['c2', 'malware'], description: 'Malware C2 IP' },
    { indicator: '45.33.32.156', tags: ['scanner', 'recon'], description: 'Vulnerability scanner' },
    { indicator: '198.51.100.42', tags: ['botnet', 'c2'], description: 'Botnet controller IP' },
    { indicator: '203.0.113.66', tags: ['spam', 'phishing'], description: 'Phishing infrastructure IP' },
    { indicator: '192.0.2.100', tags: ['proxy', 'suspicious'], description: 'Suspicious proxy server' },
    { indicator: '23.227.38.32', tags: ['exploit', 'hosting'], description: 'Exploit hosting IP' },
    { indicator: '104.244.72.115', tags: ['bulletproof', 'hosting'], description: 'Bulletproof hosting' },
  ],
};

// In-memory set for fast lookups
const blockedDomains = new Set(SEED_BLOCKLIST.domains.map(d => d.indicator));
const blockedIps = new Set(SEED_BLOCKLIST.ips.map(d => d.indicator));

/**
 * Load seed blocklist into MongoDB
 */
async function loadSeedBlocklist() {
  console.log('[ThreatFeed] Loading seed blocklist...');
  let count = 0;

  const expiresAt = new Date(Date.now() + 365 * 24 * 60 * 60 * 1000);

  for (const item of SEED_BLOCKLIST.domains) {
    try {
      await ThreatIndicator.findOneAndUpdate(
        { indicator: item.indicator, source: 'seed' },
        { ...item, type: 'domain', source: 'seed', confidence: 90, lastSeen: new Date(), expiresAt },
        { upsert: true, new: true }
      );
      count++;
    } catch (err) { /* skip duplicates */ }
  }

  for (const item of SEED_BLOCKLIST.ips) {
    try {
      await ThreatIndicator.findOneAndUpdate(
        { indicator: item.indicator, source: 'seed' },
        { ...item, type: 'ip', source: 'seed', confidence: 90, lastSeen: new Date(), expiresAt },
        { upsert: true, new: true }
      );
      count++;
    } catch (err) { /* skip duplicates */ }
  }

  console.log(`[ThreatFeed] Loaded ${count} seed indicators`);
}

/**
 * Check if a domain is in the blocklist (fast in-memory check)
 * @param {string} domain
 * @returns {boolean}
 */
function isBlacklisted(domain) {
  return blockedDomains.has(domain);
}

/**
 * Check if an IP is in the blocklist
 * @param {string} ip
 * @returns {boolean}
 */
function isIpBlacklisted(ip) {
  return blockedIps.has(ip);
}

module.exports = {
  loadSeedBlocklist,
  isBlacklisted,
  isIpBlacklisted,
  SEED_BLOCKLIST,
};
