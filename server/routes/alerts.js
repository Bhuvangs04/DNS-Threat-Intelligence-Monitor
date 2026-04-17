const express = require('express');
const router = express.Router();
const Alert = require('../models/Alert');

/**
 * GET /api/alerts
 * Paginated alert history with filters
 */
router.get('/', async (req, res) => {
  try {
    const { page = 1, limit = 50, severity, type, acknowledged } = req.query;

    const filter = {};
    if (severity) filter.severity = severity;
    if (type) filter.type = type;
    if (acknowledged !== undefined) filter.acknowledged = acknowledged === 'true';

    const skip = (parseInt(page) - 1) * parseInt(limit);

    const [alerts, total] = await Promise.all([
      Alert.find(filter)
        .sort({ createdAt: -1 })
        .skip(skip)
        .limit(parseInt(limit))
        .lean(),
      Alert.countDocuments(filter),
    ]);

    res.json({
      success: true,
      data: alerts,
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
 * PATCH /api/alerts/:id/acknowledge
 * Mark an alert as acknowledged
 */
router.patch('/:id/acknowledge', async (req, res) => {
  try {
    const alert = await Alert.findByIdAndUpdate(
      req.params.id,
      { acknowledged: true },
      { new: true }
    );
    if (!alert) {
      return res.status(404).json({ success: false, error: 'Alert not found' });
    }
    res.json({ success: true, data: alert });
  } catch (error) {
    res.status(500).json({ success: false, error: error.message });
  }
});

module.exports = router;
