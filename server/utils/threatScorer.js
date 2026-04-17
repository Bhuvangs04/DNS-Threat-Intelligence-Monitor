/**
 * Threat Scorer — simplified scoring logic
 * 
 * Rules:
 *   - In blocklist → malicious (score 80)
 *   - High entropy / DGA detected → suspicious (score 55)
 *   - DNS tunneling detected → suspicious (score 50)
 *   - Suspicious TLD only → low (score 15)
 *   - Clean → 0
 */

const SUSPICIOUS_TLDS = [
  '.xyz', '.top', '.club', '.work', '.buzz', '.click', '.link',
  '.info', '.tk', '.ml', '.ga', '.cf', '.gq', '.pw', '.cc',
  '.su', '.bid', '.win', '.stream', '.download', '.racing',
];

/**
 * Calculate threat score
 * @param {object} params
 * @param {string} params.domain
 * @param {boolean} params.isBlacklisted - matched against seed blocklist
 * @param {object} params.detections - { isDGA, isTunneling, entropy }
 * @returns {{ score: number, severity: string, reasons: string[] }}
 */
function calculateThreatScore({ domain, isBlacklisted = false, detections = {} }) {
  let score = 0;
  const reasons = [];

  // Rule 1: In blocklist → malicious
  if (isBlacklisted) {
    score = 80;
    reasons.push('Matched seed blocklist');
  }

  // Rule 2: DGA/high entropy → suspicious
  if (detections.isDGA) {
    score = Math.max(score, 55);
    reasons.push('Domain Generation Algorithm (DGA) pattern detected');
  }

  // Rule 3: DNS tunneling → suspicious
  if (detections.isTunneling) {
    score = Math.max(score, 50);
    reasons.push('Potential DNS tunneling activity detected');
  }

  // Rule 4: Suspicious TLD boost
  const tld = '.' + domain.split('.').pop().toLowerCase();
  if (SUSPICIOUS_TLDS.includes(tld) && score === 0) {
    score = 15;
    reasons.push(`Suspicious TLD: ${tld}`);
  }

  // Add entropy info if notable
  if (detections.entropy && detections.entropy > 3.5 && !detections.isDGA) {
    reasons.push(`Elevated entropy: ${detections.entropy.toFixed(2)}`);
  }

  score = Math.min(score, 100);

  return {
    score,
    severity: getSeverity(score),
    reasons,
  };
}

/**
 * Map score to severity level
 */
function getSeverity(score) {
  if (score >= 80) return 'critical';
  if (score >= 60) return 'high';
  if (score >= 35) return 'medium';
  if (score > 0) return 'low';
  return 'none';
}

module.exports = { calculateThreatScore, getSeverity, SUSPICIOUS_TLDS };
