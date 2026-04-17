const mongoose = require('mongoose');

const alertSchema = new mongoose.Schema({
  domain: { type: String, required: true },
  severity: { type: String, enum: ['critical', 'high', 'medium', 'low'], required: true, index: true },
  type: { type: String, enum: ['dga', 'tunneling', 'fast-flux', 'blocklist', 'anomaly'], required: true },
  description: { type: String, required: true },
  detectionReasons: [String],
  relatedQuery: { type: mongoose.Schema.Types.ObjectId, ref: 'DnsQuery' },
  clientIp: String,
  enrichment: {
    country: String,
    countryCode: String,
    lat: Number,
    lng: Number,
  },
  acknowledged: { type: Boolean, default: false },
  createdAt: { type: Date, default: Date.now },
}, {
  timestamps: true,
});

// TTL index — auto-delete alerts older than 30 days
alertSchema.index({ createdAt: 1 }, { expireAfterSeconds: 30 * 24 * 60 * 60 });

module.exports = mongoose.model('Alert', alertSchema);
