'use strict';

const net = require('net');
const { request, fetchFollowingRedirects, ScanError, privateTargetsAllowed } = require('./fetch');
const { analyze } = require('./checks');

const SECURITY_HEADERS = new Set([
  'strict-transport-security',
  'content-security-policy',
  'content-security-policy-report-only',
  'x-frame-options',
  'x-content-type-options',
  'referrer-policy',
  'permissions-policy',
  'set-cookie',
]);
const LEAK_HEADERS = new Set(['server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator']);

// Accepts "example.com", "https://example.com/page", etc. and returns the
// HTTPS and HTTP addresses to check.
function normalizeTarget(input) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new ScanError('BAD_URL', 'Enter a website address, for example yourwebsite.com.');
  }
  const trimmed = input.trim();
  if (trimmed.length > 2048) throw new ScanError('BAD_URL', 'That address is too long.');
  const withScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(trimmed) ? trimmed : `https://${trimmed}`;

  let url;
  try {
    url = new URL(withScheme);
  } catch {
    throw new ScanError('BAD_URL', 'That is not a valid web address.');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScanError('BAD_URL', 'Only http and https addresses can be checked.');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  const looksLikeDomain = /^[a-z0-9-]+(\.[a-z0-9-]+)+\.?$/i.test(host);
  if (!looksLikeDomain && !net.isIP(host) && !(privateTargetsAllowed() && host === 'localhost')) {
    throw new ScanError('BAD_URL', 'Enter a full domain name, for example yourwebsite.com.');
  }
  url.hash = '';
  const path = `${url.pathname}${url.search}`;
  const portSuffix = url.port ? `:${url.port}` : '';
  return {
    host: url.hostname,
    httpsUrl: `https://${url.hostname}${portSuffix}${path}`,
    httpUrl: `http://${url.hostname}${portSuffix}${path}`,
    preferHttp: url.protocol === 'http:',
  };
}

function headerList(rawHeaders) {
  const list = [];
  for (let i = 0; i + 1 < rawHeaders.length; i += 2) {
    const name = rawHeaders[i];
    const lower = name.toLowerCase();
    list.push({
      name,
      value: rawHeaders[i + 1],
      kind: SECURITY_HEADERS.has(lower) ? 'security' : LEAK_HEADERS.has(lower) ? 'leak' : 'other',
    });
  }
  return list;
}

// options.httpUrl lets tests point the plain-HTTP check at a different port.
async function scan(input, options = {}) {
  const target = normalizeTarget(input);
  const httpUrl = options.httpUrl || target.httpUrl;

  const [httpsAttempt, httpAttempt] = await Promise.allSettled([
    fetchFollowingRedirects(target.httpsUrl),
    request(httpUrl, { readBody: false }),
  ]);

  let main;
  if (httpsAttempt.status === 'fulfilled') {
    main = httpsAttempt.value;
  } else {
    const err = httpsAttempt.reason;
    if (['BLOCKED_ADDRESS', 'DNS_FAILED', 'BAD_URL', 'BAD_PORT'].includes(err && err.code)) throw err;
    try {
      main = await fetchFollowingRedirects(httpUrl);
    } catch (httpErr) {
      throw httpErr instanceof ScanError ? httpErr : err;
    }
  }

  const httpProbe = httpAttempt.status === 'fulfilled' ? { res: httpAttempt.value } : { error: httpAttempt.reason };
  const result = analyze({ main, httpProbe });
  const finalHost = new URL(main.url).hostname;

  return {
    target: target.host,
    finalUrl: main.url,
    finalHost,
    scannedAt: new Date().toISOString(),
    status: main.status,
    ip: main.remoteAddress,
    server: main.headers.server || null,
    redirects: main.chain,
    tls: main.tls
      ? {
          protocol: main.tls.protocol,
          trusted: main.tls.authorized,
          issuer: main.tls.certificate ? main.tls.certificate.issuer : null,
          validTo: main.tls.certificate ? main.tls.certificate.validTo : null,
        }
      : null,
    headers: headerList(main.rawHeaders || []),
    ...result,
  };
}

module.exports = { scan, normalizeTarget };
