'use strict';

// GET /api/scan?url=example.com
// Works as a Vercel serverless function and inside the local server (server.js).

const { scan } = require('../lib/scan');

const WINDOW_MS = 60 * 1000;
const MAX_SCANS_PER_WINDOW = 8;
const recent = new Map();

// Best-effort rate limit per client IP. On serverless hosting each instance
// keeps its own memory, so pair this with the host's own limits in production.
function rateLimited(ip, now = Date.now()) {
  const times = (recent.get(ip) || []).filter((t) => now - t < WINDOW_MS);
  if (times.length >= MAX_SCANS_PER_WINDOW) {
    recent.set(ip, times);
    return true;
  }
  times.push(now);
  recent.set(ip, times);
  if (recent.size > 5000) recent.clear();
  return false;
}

function clientIp(req) {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded) return forwarded.split(',')[0].trim();
  return (req.socket && req.socket.remoteAddress) || 'unknown';
}

function send(res, status, body) {
  res.statusCode = status;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.end(JSON.stringify(body));
}

const STATUS_FOR = {
  BAD_URL: 400,
  BAD_PORT: 400,
  BLOCKED_ADDRESS: 400,
  DNS_FAILED: 422,
  TIMEOUT: 504,
};

module.exports = async function handler(req, res) {
  if (req.method !== 'GET') {
    res.setHeader('Allow', 'GET');
    return send(res, 405, { error: { code: 'METHOD_NOT_ALLOWED', message: 'Use GET.' } });
  }
  const params = new URL(req.url, 'http://localhost').searchParams;
  const target = params.get('url');
  if (!target) {
    return send(res, 400, { error: { code: 'BAD_URL', message: 'Enter a website address, for example yourwebsite.com.' } });
  }
  if (rateLimited(clientIp(req))) {
    res.setHeader('Retry-After', '60');
    return send(res, 429, { error: { code: 'RATE_LIMITED', message: 'That\'s a lot of checks in a short time. Wait a minute and try again.' } });
  }
  try {
    const report = await scan(target);
    return send(res, 200, report);
  } catch (err) {
    const code = (err && err.code) || 'SCAN_FAILED';
    const message = err && err.code ? err.message : 'The check couldn\'t be completed. Try again in a moment.';
    return send(res, STATUS_FOR[code] || 502, { error: { code, message } });
  }
};

module.exports.rateLimited = rateLimited;
