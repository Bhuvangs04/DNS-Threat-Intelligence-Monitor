/**
 * GeoIP Utility — resolves IP addresses to geographic locations
 * Uses geoip-lite which bundles MaxMind's GeoLite2 data (no API key needed)
 */
const geoip = require('geoip-lite');

/**
 * Look up geographic data for an IP address
 * @param {string} ip - IPv4 or IPv6 address
 * @returns {object} location data or defaults
 */
function lookupIp(ip) {
  const geo = geoip.lookup(ip);
  if (geo) {
    return {
      country: getCountryName(geo.country),
      countryCode: geo.country,
      city: geo.city || 'Unknown',
      lat: geo.ll ? geo.ll[0] : 0,
      lng: geo.ll ? geo.ll[1] : 0,
      org: geo.org || '',
      timezone: geo.timezone || '',
    };
  }
  // Fallback for private/unresolvable IPs — assign random plausible location
  return getRandomLocation();
}

/**
 * Get a random plausible location (for mock/private IPs)
 */
function getRandomLocation() {
  const locations = [
    { country: 'United States', countryCode: 'US', city: 'New York', lat: 40.7128, lng: -74.006 },
    { country: 'United Kingdom', countryCode: 'GB', city: 'London', lat: 51.5074, lng: -0.1278 },
    { country: 'Germany', countryCode: 'DE', city: 'Berlin', lat: 52.52, lng: 13.405 },
    { country: 'Russia', countryCode: 'RU', city: 'Moscow', lat: 55.7558, lng: 37.6173 },
    { country: 'China', countryCode: 'CN', city: 'Beijing', lat: 39.9042, lng: 116.4074 },
    { country: 'Brazil', countryCode: 'BR', city: 'São Paulo', lat: -23.5505, lng: -46.6333 },
    { country: 'India', countryCode: 'IN', city: 'Mumbai', lat: 19.076, lng: 72.8777 },
    { country: 'Japan', countryCode: 'JP', city: 'Tokyo', lat: 35.6762, lng: 139.6503 },
    { country: 'Australia', countryCode: 'AU', city: 'Sydney', lat: -33.8688, lng: 151.2093 },
    { country: 'Nigeria', countryCode: 'NG', city: 'Lagos', lat: 6.5244, lng: 3.3792 },
    { country: 'South Korea', countryCode: 'KR', city: 'Seoul', lat: 37.5665, lng: 126.978 },
    { country: 'France', countryCode: 'FR', city: 'Paris', lat: 48.8566, lng: 2.3522 },
    { country: 'Canada', countryCode: 'CA', city: 'Toronto', lat: 43.6532, lng: -79.3832 },
    { country: 'Iran', countryCode: 'IR', city: 'Tehran', lat: 35.6892, lng: 51.389 },
    { country: 'Ukraine', countryCode: 'UA', city: 'Kyiv', lat: 50.4501, lng: 30.5234 },
  ];
  return locations[Math.floor(Math.random() * locations.length)];
}

/**
 * ISO country code to name (subset for display)
 */
function getCountryName(code) {
  const names = {
    US: 'United States', GB: 'United Kingdom', DE: 'Germany', FR: 'France',
    RU: 'Russia', CN: 'China', JP: 'Japan', BR: 'Brazil', IN: 'India',
    AU: 'Australia', CA: 'Canada', KR: 'South Korea', NG: 'Nigeria',
    IR: 'Iran', UA: 'Ukraine', NL: 'Netherlands', SG: 'Singapore',
    SE: 'Sweden', NO: 'Norway', FI: 'Finland', PL: 'Poland', IT: 'Italy',
    ES: 'Spain', MX: 'Mexico', AR: 'Argentina', ZA: 'South Africa',
  };
  return names[code] || code;
}

module.exports = { lookupIp, getRandomLocation };
