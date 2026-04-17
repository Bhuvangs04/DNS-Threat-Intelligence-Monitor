const mongoose = require('mongoose');

const dnsQuerySchema = new mongoose.Schema({
  domain: { type: String, required: true, index: true },
  queryType: { type: String, enum: ['A', 'AAAA', 'MX', 'TXT', 'CNAME', 'NS', 'SOA', 'PTR', 'SRV'], default: 'A' },
  clientIp: { type: String, required: true },
  responseIps: [String],
  ttl: { type: Number, default: 300 },
  responseCode: { type: String, enum: ['NOERROR', 'NXDOMAIN', 'SERVFAIL', 'REFUSED'], default: 'NOERROR' },
  enrichment: {
    country: String,
    countryCode: String,
    city: String,
    lat: Number,
    lng: Number,
    org: String,
  },
  threatScore: { type: Number, default: 0, min: 0, max: 100 },
  isMalicious: { type: Boolean, default: false },
  detectionReasons: [String],
  feedMatches: [String],
  timestamp: { type: Date, default: Date.now },
}, {
  timestamps: true,
});

// TTL index — auto-delete queries older than 7 days
dnsQuerySchema.index({ timestamp: 1 }, { expireAfterSeconds: 7 * 24 * 60 * 60 });

// Compound index for efficient filtering
dnsQuerySchema.index({ isMalicious: 1, timestamp: -1 });

module.exports = mongoose.model('DnsQuery', dnsQuerySchema);
