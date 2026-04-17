const mongoose = require('mongoose');

const threatIndicatorSchema = new mongoose.Schema({
  indicator: { type: String, required: true, index: true },
  type: { type: String, enum: ['domain', 'ip', 'url'], required: true },
  source: { type: String, enum: ['abuseipdb', 'otx', 'urlhaus', 'seed'], required: true },
  confidence: { type: Number, default: 50, min: 0, max: 100 },
  tags: [String],
  description: String,
  lastSeen: { type: Date, default: Date.now },
  expiresAt: { type: Date },
}, {
  timestamps: true,
});

// Compound unique index — one entry per indicator+source
threatIndicatorSchema.index({ indicator: 1, source: 1 }, { unique: true });

// TTL index — auto-expire old indicators
threatIndicatorSchema.index({ expiresAt: 1 }, { expireAfterSeconds: 0 });

module.exports = mongoose.model('ThreatIndicator', threatIndicatorSchema);
