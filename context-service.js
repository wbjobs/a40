const net = require('net');
const crypto = require('crypto');

const IP_GEO_MAP = {
  '127.0.0.1': { country: 'CN', region: 'CN-BJ', city: 'Beijing', timezone: 'Asia/Shanghai' },
  '::1': { country: 'CN', region: 'CN-BJ', city: 'Beijing', timezone: 'Asia/Shanghai' },
  '10.0.0.1': { country: 'CN', region: 'CN-SH', city: 'Shanghai', timezone: 'Asia/Shanghai' },
  '10.0.0.2': { country: 'CN', region: 'CN-GZ', city: 'Guangzhou', timezone: 'Asia/Shanghai' },
  '10.0.1.1': { country: 'US', region: 'US-CA', city: 'San Francisco', timezone: 'America/Los_Angeles' },
  '10.0.1.2': { country: 'US', region: 'US-NY', city: 'New York', timezone: 'America/New_York' },
  '10.0.2.1': { country: 'JP', region: 'JP-13', city: 'Tokyo', timezone: 'Asia/Tokyo' },
  '172.16.0.1': { country: 'DE', region: 'DE-BE', city: 'Berlin', timezone: 'Europe/Berlin' },
  '172.16.0.2': { country: 'GB', region: 'GB-ENG', city: 'London', timezone: 'Europe/London' },
  '192.168.1.1': { country: 'CN', region: 'CN-SZ', city: 'Shenzhen', timezone: 'Asia/Shanghai' },
  '8.8.8.8': { country: 'US', region: 'US-CA', city: 'Mountain View', timezone: 'America/Los_Angeles' },
  '1.1.1.1': { country: 'US', region: 'US-CA', city: 'San Francisco', timezone: 'America/Los_Angeles' },
};

const CIDR_RANGES = [
  { cidr: '10.0.0.0/8', country: 'CN', region: 'CN-BJ', city: 'Beijing (Intranet)', timezone: 'Asia/Shanghai' },
  { cidr: '192.168.0.0/16', country: 'CN', region: 'CN-BJ', city: 'Beijing (LAN)', timezone: 'Asia/Shanghai' },
  { cidr: '172.16.0.0/12', country: 'US', region: 'US-CA', city: 'SF (Corp VPN)', timezone: 'America/Los_Angeles' },
];

function ipToLong(ip) {
  if (net.isIP(ip) !== 4) return null;
  return ip.split('.').reduce((acc, octet, i) => acc + (parseInt(octet) << (24 - i * 8)), 0) >>> 0;
}

function cidrToRange(cidr) {
  const [ip, prefixStr] = cidr.split('/');
  const prefix = parseInt(prefixStr, 10);
  const mask = prefix === 0 ? 0 : (0xFFFFFFFF << (32 - prefix)) >>> 0;
  const ipLong = ipToLong(ip);
  if (ipLong === null) return null;
  return { start: ipLong & mask, end: (ipLong & mask) | (~mask >>> 0) };
}

function ipInCidr(ip, cidr) {
  const ipLong = ipToLong(ip);
  const range = cidrToRange(cidr);
  if (ipLong === null || range === null) return false;
  return ipLong >= range.start && ipLong <= range.end;
}

function normalizeIp(ip) {
  if (ip && ip.startsWith('::ffff:')) return ip.substring(7);
  return ip;
}

function resolveGeolocation(ip) {
  const normalized = normalizeIp(ip);

  if (IP_GEO_MAP[normalized]) return IP_GEO_MAP[normalized];
  if (IP_GEO_MAP[ip]) return IP_GEO_MAP[ip];

  for (const entry of CIDR_RANGES) {
    if (ipInCidr(normalized, entry.cidr)) {
      return { ...entry, cidr: entry.cidr };
    }
  }

  return {
    country: 'UNKNOWN',
    region: 'UNKNOWN',
    city: 'Unknown',
    timezone: 'UTC',
    source: 'fallback',
  };
}

function getCurrentHourMinute(date) {
  const hh = String(date.getHours()).padStart(2, '0');
  const mm = String(date.getMinutes()).padStart(2, '0');
  return `${hh}:${mm}`;
}

function getDayOfWeek(date) {
  return ['Sun', 'Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat'][date.getDay()];
}

function isWeekday(date) {
  const d = date.getDay();
  return d >= 1 && d <= 5;
}

function getClientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (forwarded) {
    return normalizeIp(forwarded.split(',')[0].trim());
  }
  return normalizeIp(req.socket.remoteAddress || req.ip || '127.0.0.1');
}

function getUserAgentInfo(ua) {
  const info = { ua: ua || '' };
  if (!ua) return info;
  info.isMobile = /mobile|android|iphone|ipad/i.test(ua);
  info.isBot = /bot|crawl|spider/i.test(ua);
  if (/Chrome\/(\d+)/.test(ua)) info.browser = 'Chrome';
  else if (/Firefox\/(\d+)/.test(ua)) info.browser = 'Firefox';
  else if (/Safari\/(\d+)/.test(ua)) info.browser = 'Safari';
  else if (/Edg\/(\d+)/.test(ua)) info.browser = 'Edge';
  return info;
}

class ContextService {
  constructor() {
    this.simulatedLatencyMs = 30;
    this.callCount = 0;
  }

  _sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
  }

  async getRequestContext(req, options = {}) {
    this.callCount++;
    await this._sleep(this.simulatedLatencyMs);

    const clientIp = getClientIp(req);
    const geo = resolveGeolocation(clientIp);

    const now = options.now || new Date();
    const hourMinute = getCurrentHourMinute(now);
    const dayOfWeek = getDayOfWeek(now);

    const ua = getUserAgentInfo(req.headers['user-agent']);

    const riskScore = this._computeRiskScore(geo, ua, now);

    return {
      timestamp: now.toISOString(),
      unix: Math.floor(now.getTime() / 1000),
      client: {
        ip: clientIp,
        userAgent: ua,
        forwarded: !!req.headers['x-forwarded-for'],
      },
      geolocation: {
        country: geo.country,
        region: geo.region,
        city: geo.city,
        timezone: geo.timezone,
      },
      time: {
        hour24: now.getHours(),
        minute: now.getMinutes(),
        hhmm: hourMinute,
        dayOfWeek,
        weekday: isWeekday(now),
        hourUTC: now.getUTCHours(),
      },
      device: {
        isMobile: ua.isMobile,
        isBot: ua.isBot,
        browser: ua.browser || 'Unknown',
      },
      risk: {
        level: riskScore,
        isHighRisk: riskScore >= 7,
      },
      contextId: crypto.randomUUID(),
    };
  }

  _computeRiskScore(geo, ua, now) {
    let score = 1;
    if (geo.country === 'UNKNOWN') score += 3;
    if (ua.isBot) score += 5;
    const hour = now.getHours();
    if (hour < 6 || hour >= 23) score += 2;
    if (ua.isMobile) score += 1;
    return Math.min(score, 10);
  }

  getSupportedAttributes() {
    return {
      scalar: ['geolocation', 'country', 'city', 'time', 'hour24', 'weekday', 'dayOfWeek',
               'client_ip', 'browser', 'is_mobile', 'is_bot', 'risk_level'],
      operators: ['$eq', '$ne', '$gt', '$gte', '$lt', '$lte', '$in', '$nin',
                  '$cidr', '$regex', '$timeRange', '$not', '$and', '$or'],
    };
  }

  getStats() {
    return { callCount: this.callCount, simulatedLatencyMs: this.simulatedLatencyMs };
  }
}

module.exports = {
  ContextService,
  resolveGeolocation,
  ipInCidr,
  normalizeIp,
  getClientIp,
  getCurrentHourMinute,
};
