const express = require('express');
const router = express.Router();
const DnsQuery = require('../models/DnsQuery');

/**
 * GET /api/queries
 * Paginated DNS query log with optional filters
 */
router.get('/', async (req, res) => {
  try {
    const {
      page = 1,
      limit = 50,
      malicious,
      queryType,
      domain,
      startDate,
      endDate,
    } = req.query;

    const filter = {};

    if (malicious !== undefined) {
      filter.isMalicious = malicious === 'true';
    }
    if (queryType) {
      filter.queryType = queryType.toUpperCase();
    }
    if (domain) {
      filter.domain = { $regex: domain, $options: 'i' };
    }
    if (startDate || endDate) {
      filter.timestamp = {};
      if (startDate) filter.timestamp.$gte = new Date(startDate);
      if (endDate) filter.timestamp.$lte = new Date(endDate);
    }

    const skip = (parseInt(page) - 1) * parseInt(limit);

    const [queries, total] = await Promise.all([
      DnsQuery.find(filter)
        .sort({ timestamp: -1 })
        .skip(skip)
        .limit(parseInt(limit))
        .lean(),
      DnsQuery.countDocuments(filter),
    ]);

    res.json({
      success: true,
      data: queries,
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
 * GET /api/queries/:id
 * Single query detail
 */
router.get('/:id', async (req, res) => {
  try {
    const query = await DnsQuery.findById(req.params.id).lean();
    if (!query) {
      return res.status(404).json({ success: false, error: 'Query not found' });
    }
    res.json({ success: true, data: query });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

module.exports = router;
