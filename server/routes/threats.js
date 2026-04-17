const express = require('express');
const router = express.Router();
const DnsQuery = require('../models/DnsQuery');
const ThreatIndicator = require('../models/ThreatIndicator');

/**
 * GET /api/threats
 * Paginated malicious queries with filters
 */
router.get('/', async (req, res) => {
  try {
    const { page = 1, limit = 50, severity, type, domain } = req.query;

    const filter = { isMalicious: true };
    if (severity) filter['threatScore'] = getSeverityRange(severity);
    if (domain) filter.domain = { $regex: domain, $options: 'i' };

    const skip = (parseInt(page) - 1) * parseInt(limit);

    const [threats, total] = await Promise.all([
      DnsQuery.find(filter)
        .sort({ timestamp: -1 })
        .skip(skip)
        .limit(parseInt(limit))
        .lean(),
      DnsQuery.countDocuments(filter),
    ]);

    res.json({
      success: true,
      data: threats,
      pagination: {
        page: parseInt(page),
        limit: parseInt(limit),
        total,
        pages: Math.ceil(total / parseInt(limit)),
      },
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

/**
 * GET /api/threats/top
 * Top 10 most queried malicious domains
 */
router.get('/top', async (req, res) => {
  try {
    const topThreats = await DnsQuery.aggregate([
      { $match: { isMalicious: true } },
      {
        $group: {
          _id: '$domain',
          count: { $sum: 1 },
          maxScore: { $max: '$threatScore' },
          lastSeen: { $max: '$timestamp' },
          detectionReasons: { $first: '$detectionReasons' },
          feedMatches: { $first: '$feedMatches' },
        },
      },
      { $sort: { count: -1 } },
      { $limit: 10 },
      {
        $project: {
          domain: '$_id',
          count: 1,
          maxScore: 1,
          lastSeen: 1,
          detectionReasons: 1,
          feedMatches: 1,
          _id: 0,
        },
      },
    ]);

    res.json({ success: true, data: topThreats });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

/**
 * GET /api/threats/indicators
 * All cached threat indicators
 */
router.get('/indicators', async (req, res) => {
  try {
    const { source, type } = req.query;
    const filter = {};
    if (source) filter.source = source;
    if (type) filter.type = type;

    const indicators = await ThreatIndicator.find(filter)
      .sort({ confidence: -1 })
      .limit(200)
      .lean();

    res.json({ success: true, data: indicators, total: indicators.length });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

/**
 * GET /api/threats/:id
 * Single threat detail
 */
router.get('/:id', async (req, res) => {
  try {
    const threat = await DnsQuery.findById(req.params.id).lean();
    if (!threat) {
      return res.status(404).json({ success: false, error: 'Threat not found' });
    }

    // Also fetch related indicators
    const indicators = await ThreatIndicator.find({
      indicator: threat.domain,
    }).lean();

    res.json({
      success: true,
      data: {
        ...threat,
        indicators,
      },
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

function getSeverityRange(severity) {
  switch (severity) {
    case 'critical': return { $gte: 80 };
    case 'high': return { $gte: 60, $lt: 80 };
    case 'medium': return { $gte: 35, $lt: 60 };
    case 'low': return { $gt: 0, $lt: 35 };
    default: return { $gt: 0 };
  }
}

module.exports = router;
