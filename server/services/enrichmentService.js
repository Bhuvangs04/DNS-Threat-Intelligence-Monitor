/**
 * Enrichment Service — GeoIP lookup only
 */
const { lookupIp } = require('../utils/geoip');

/**
 * Enrich a DNS query with geographic data
 * @param {object} query - Raw DNS query object
 * @returns {object} Enriched query
 */
function enrichQuery(query) {
  const geo = lookupIp(query.clientIp);

  return {
    ...query,
    enrichment: {
      country: geo.country,
      countryCode: geo.countryCode,
      city: geo.city,
      lat: geo.lat,
      lng: geo.lng,
    },
  };
}

module.exports = { enrichQuery };
