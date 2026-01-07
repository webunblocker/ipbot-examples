/**
 * IPBot API JavaScript Example
 * https://ipbot.com/docs
 *
 * Works in Node.js 18+ and modern browsers
 */

const BASE_URL = 'https://api.ipbot.com';

/**
 * @typedef {Object} Location
 * @property {string} country
 * @property {string} country_code
 * @property {string} region
 * @property {string} city
 * @property {string} postal
 * @property {number} latitude
 * @property {number} longitude
 * @property {string} timezone
 */

/**
 * @typedef {Object} Network
 * @property {string} asn
 * @property {string} org
 * @property {string} radar
 */

/**
 * @typedef {Object} Security
 * @property {number} risk_score
 * @property {string[]} risk_reasons
 * @property {string} usage_type
 * @property {boolean} is_datacenter
 * @property {boolean} is_proxy
 * @property {string} threat_level
 * @property {string[]} threat_lists
 */

/**
 * @typedef {Object} IPInfo
 * @property {string} ip
 * @property {Location} location
 * @property {Network} network
 * @property {Security} security
 */

/**
 * Lookup IP information
 * @param {string} [ip] - IP address to lookup. Auto-detects if omitted.
 * @returns {Promise<IPInfo>}
 * @throws {Error} On invalid IP or network error
 */
async function lookupIP(ip) {
  const url = ip ? `${BASE_URL}/${ip}` : BASE_URL;

  const response = await fetch(url, {
    headers: { 'Accept': 'application/json' }
  });

  const data = await response.json();

  if (!response.ok) {
    throw new Error(data.error || `HTTP ${response.status}`);
  }

  return data;
}

/**
 * Check if IP exceeds risk threshold
 * @param {IPInfo} info
 * @param {number} [threshold=50]
 * @returns {boolean}
 */
function isHighRisk(info, threshold = 50) {
  return info.security.risk_score >= threshold;
}

/**
 * Check if IP is from datacenter or proxy
 * @param {IPInfo} info
 * @returns {boolean}
 */
function isDatacenterOrProxy(info) {
  return info.security.is_datacenter || info.security.is_proxy;
}

/**
 * Format location as string
 * @param {IPInfo} info
 * @returns {string}
 */
function formatLocation(info) {
  const { city, region, country } = info.location;
  return [city, region, country].filter(Boolean).join(', ');
}

// Example usage (Node.js)
async function main() {
  try {
    // Auto-detect caller IP
    console.log('=== Your IP ===');
    const myIP = await lookupIP();
    console.log(`IP: ${myIP.ip}`);
    console.log(`Location: ${formatLocation(myIP)}`);
    console.log(`ISP: ${myIP.network.org}`);
    console.log(`Risk Score: ${myIP.security.risk_score}`);
    console.log();

    // Lookup specific IP
    console.log('=== Google DNS (8.8.8.8) ===');
    const googleDNS = await lookupIP('8.8.8.8');
    console.log(`Location: ${formatLocation(googleDNS)}`);
    console.log(`ASN: ${googleDNS.network.asn} (${googleDNS.network.org})`);
    console.log(`Is Datacenter: ${googleDNS.security.is_datacenter}`);
    console.log();

    // Risk assessment
    console.log('=== Risk Check ===');
    if (isHighRisk(googleDNS)) {
      console.log(`High risk! Reasons: ${googleDNS.security.risk_reasons.join(', ')}`);
    } else {
      console.log('Low risk');
    }

    // Error handling
    console.log('\n=== Error Handling ===');
    try {
      await lookupIP('invalid-ip');
    } catch (e) {
      console.log(`Expected error: ${e.message}`);
    }

  } catch (error) {
    console.error('Error:', error.message);
  }
}

// Run if executed directly (Node.js)
if (typeof require !== 'undefined' && require.main === module) {
  main();
}

// Export for module usage
if (typeof module !== 'undefined') {
  module.exports = { lookupIP, isHighRisk, isDatacenterOrProxy, formatLocation };
}
