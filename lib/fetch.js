'use strict';

// Makes one ordinary GET request, the same as a browser opening the page,
// with guards so the scanner itself can't be abused:
//   - only http and https, only ports 80 and 443
//   - every DNS answer is checked, and private or reserved addresses are refused
//     (the check runs inside the connection's own lookup, so DNS rebinding
//     can't swap in an internal address afterwards)
//   - redirects are followed one hop at a time, and each hop is checked again
//   - short timeouts and a cap on how much of the page is read

const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const { isReservedAddress } = require('./ip');

const TIMEOUT_MS = 8000;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_REDIRECTS = 5;
const USER_AGENT = 'Headcheck/1.0 (passive security header check; +https://github.com/zain75/headcheck)';

class ScanError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// For local development and tests only. Never set this on a public deployment.
function privateTargetsAllowed() {
  return process.env.ALLOW_PRIVATE_TARGETS === '1';
}

function blockedError(host) {
  return new ScanError(
    'BLOCKED_ADDRESS',
    `${host} points to a private or reserved network address, so Headcheck won't connect to it.`
  );
}

function safeLookup(hostname, options, callback) {
  if (typeof options === 'function') {
    callback = options;
    options = {};
  }
  dns.lookup(hostname, { all: true, verbatim: true }, (err, addresses) => {
    if (err) {
      return callback(new ScanError('DNS_FAILED', `No website was found at ${hostname}. Check the spelling of the address.`));
    }
    if (!addresses || addresses.length === 0) {
      return callback(new ScanError('DNS_FAILED', `No website was found at ${hostname}.`));
    }
    if (!privateTargetsAllowed() && addresses.some((a) => isReservedAddress(a.address))) {
      return callback(blockedError(hostname));
    }
    if (options && options.all) return callback(null, addresses);
    return callback(null, addresses[0].address, addresses[0].family);
  });
}

function friendlyNetworkError(err, host) {
  if (err instanceof ScanError) return err;
  const code = err && err.code;
  if (code === 'ECONNREFUSED') return new ScanError('CONNECTION_REFUSED', `${host} refused the connection.`);
  if (code === 'ECONNRESET' || code === 'EPIPE') return new ScanError('CONNECTION_RESET', `${host} closed the connection before answering.`);
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT') return new ScanError('TIMEOUT', `${host} took too long to respond.`);
  if (code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return new ScanError('UNREACHABLE', `${host} can't be reached from the internet.`);
  if (code && code.startsWith('ERR_SSL')) return new ScanError('TLS_FAILED', `${host} didn't complete a secure (HTTPS) connection.`);
  return new ScanError('REQUEST_FAILED', `The request to ${host} failed.`);
}

function checkUrlAllowed(url) {
  if (url.protocol !== 'http:' && url.protocol !== 'https:') {
    throw new ScanError('BAD_URL', 'Only http and https addresses can be checked.');
  }
  if (url.username || url.password) {
    throw new ScanError('BAD_URL', 'Addresses with a username or password in them are not accepted.');
  }
  if (!privateTargetsAllowed() && url.port && url.port !== '80' && url.port !== '443') {
    throw new ScanError('BAD_PORT', 'Only websites on the standard ports (80 and 443) can be checked.');
  }
  const host = url.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(host) && !privateTargetsAllowed() && isReservedAddress(host)) {
    throw blockedError(host);
  }
  return host;
}

function readTlsDetails(socket) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null;
  const cert = socket.getPeerCertificate();
  const hasCert = cert && Object.keys(cert).length > 0;
  return {
    protocol: socket.getProtocol ? socket.getProtocol() : null,
    authorized: Boolean(socket.authorized),
    authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
    certificate: hasCert
      ? {
          subject: cert.subject ? cert.subject.CN || null : null,
          issuer: cert.issuer ? cert.issuer.O || cert.issuer.CN || null : null,
          validFrom: cert.valid_from || null,
          validTo: cert.valid_to || null,
        }
      : null,
  };
}

function request(urlString, { readBody = true } = {}) {
  return new Promise((resolve, reject) => {
    let url;
    let host;
    try {
      url = new URL(urlString);
      host = checkUrlAllowed(url);
    } catch (err) {
      return reject(err instanceof ScanError ? err : new ScanError('BAD_URL', 'That is not a valid web address.'));
    }

    const isHttps = url.protocol === 'https:';
    const transport = isHttps ? https : http;
    const options = {
      method: 'GET',
      agent: false,
      lookup: safeLookup,
      timeout: TIMEOUT_MS,
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8',
        'Accept-Encoding': 'identity',
      },
    };
    if (isHttps) {
      // Certificate problems are reported in the results instead of aborting the scan.
      options.rejectUnauthorized = false;
      if (!net.isIP(host)) options.servername = host;
    }

    let settled = false;
    const done = (fn, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(overall);
      fn(value);
    };

    const req = transport.request(url, options, (res) => {
      const tls = isHttps ? readTlsDetails(res.socket) : null;
      const remoteAddress = res.socket ? res.socket.remoteAddress || null : null;
      const chunks = [];
      let size = 0;

      const finish = () =>
        done(resolve, {
          url: url.href,
          status: res.statusCode,
          headers: res.headers,
          rawHeaders: res.rawHeaders,
          body: Buffer.concat(chunks).toString('utf8'),
          tls,
          remoteAddress,
        });

      if (!readBody) {
        res.destroy();
        return finish();
      }
      res.on('data', (chunk) => {
        size += chunk.length;
        if (size <= MAX_BODY_BYTES) {
          chunks.push(chunk);
        } else {
          res.destroy();
          finish();
        }
      });
      res.on('end', finish);
      res.on('error', () => finish());
    });

    // A hard ceiling on the whole request, on top of the socket idle timeout.
    const overall = setTimeout(() => {
      req.destroy(new ScanError('TIMEOUT', `${host} took too long to respond.`));
    }, TIMEOUT_MS + 2000);

    req.on('timeout', () => req.destroy(new ScanError('TIMEOUT', `${host} took too long to respond.`)));
    req.on('error', (err) => done(reject, friendlyNetworkError(err, host)));
    req.end();
  });
}

const REDIRECT_CODES = new Set([301, 302, 303, 307, 308]);

async function fetchFollowingRedirects(startUrl) {
  const chain = [];
  let current = startUrl;
  for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
    const res = await request(current);
    chain.push({ url: current, status: res.status });
    const location = res.headers.location;
    if (REDIRECT_CODES.has(res.status) && location) {
      let next;
      try {
        next = new URL(location, current).href;
      } catch {
        throw new ScanError('BAD_REDIRECT', 'The website redirected to an invalid address.');
      }
      current = next;
      continue;
    }
    return { ...res, chain };
  }
  throw new ScanError('TOO_MANY_REDIRECTS', 'The website redirected too many times.');
}

module.exports = { request, fetchFollowingRedirects, ScanError, privateTargetsAllowed };
