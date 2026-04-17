const express = require('express');
const router = express.Router();
const DnsQuery = require('../models/DnsQuery');
const Alert = require('../models/Alert');

/**
 * GET /api/stats
 * Aggregated dashboard statistics
 */
router.get('/', async (req, res) => {
  try {
    const now = new Date();
    const oneHourAgo = new Date(now - 60 * 60 * 1000);
    const oneDayAgo = new Date(now - 24 * 60 * 60 * 1000);

    const [
      totalQueries,
      totalThreats,
      recentQueries,
      recentThreats,
      severityCounts,
      queryTypeCounts,
      countryCounts,
    ] = await Promise.all([
      DnsQuery.countDocuments(),
      DnsQuery.countDocuments({ isMalicious: true }),
      DnsQuery.countDocuments({ timestamp: { $gte: oneHourAgo } }),
      DnsQuery.countDocuments({ isMalicious: true, timestamp: { $gte: oneHourAgo } }),
      Alert.aggregate([
        { $match: { createdAt: { $gte: oneDayAgo } } },
        { $group: { _id: '$severity', count: { $sum: 1 } } },
      ]),
      DnsQuery.aggregate([
        { $match: { timestamp: { $gte: oneDayAgo } } },
        { $group: { _id: '$queryType', count: { $sum: 1 } } },
        { $sort: { count: -1 } },
      ]),
      DnsQuery.aggregate([
        { $match: { isMalicious: true, timestamp: { $gte: oneDayAgo } } },
        { $group: { _id: '$enrichment.countryCode', country: { $first: '$enrichment.country' }, count: { $sum: 1 } } },
        { $sort: { count: -1 } },
        { $limit: 15 },
      ]),
    ]);

    const threatRate = recentQueries > 0 ? ((recentThreats / recentQueries) * 100).toFixed(1) : 0;

    res.json({
      success: true,
      data: {
        totalQueries,
        totalThreats,
        recentQueries,
        recentThreats,
        threatRate: parseFloat(threatRate),
        activeAlerts: await Alert.countDocuments({ acknowledged: false }),
        severity: severityCounts.reduce((acc, s) => {
          acc[s._id] = s.count;
          return acc;
        }, { critical: 0, high: 0, medium: 0, low: 0 }),
        queryTypes: queryTypeCounts.map(q => ({ type: q._id, count: q.count })),
        topCountries: countryCounts.map(c => ({
          code: c._id,
          country: c.country,
          count: c.count,
        })),
      },
    });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

/**
 * GET /api/stats/timeline
 * Time-series data for charts — last 2 hours in 5-minute buckets
 */
router.get('/timeline', async (req, res) => {
  try {
    const now = new Date();
    const twoHoursAgo = new Date(now - 2 * 60 * 60 * 1000);

    const timeline = await DnsQuery.aggregate([
      { $match: { timestamp: { $gte: twoHoursAgo } } },
      {
        $group: {
          _id: {
            $dateTrunc: {
              date: '$timestamp',
              unit: 'minute',
              binSize: 5,
            },
          },
          totalQueries: { $sum: 1 },
          threats: {
            $sum: { $cond: ['$isMalicious', 1, 0] },
          },
          avgScore: {
            $avg: {
              $cond: ['$isMalicious', '$threatScore', null],
            },
          },
        },
      },
      { $sort: { _id: 1 } },
      {
        $project: {
          time: '$_id',
          totalQueries: 1,
          threats: 1,
          avgScore: { $round: ['$avgScore', 1] },
          _id: 0,
        },
      },
    ]);

    res.json({ success: true, data: timeline });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

module.exports = router;
