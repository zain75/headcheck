'use strict';

// Turns a fetched response into graded findings. Pure functions, no network:
// easy to unit test.

const { FIXES } = require('./fixes');

const PASS = 'pass';
const WARN = 'warn';
const FAIL = 'fail';
const INFO = 'info';

function finding(id, { status, title, summary, why, points, max, details }) {
  return { id, status, title, summary, why, points, max, details: details || null, fixes: status === PASS || status === INFO ? null : FIXES[id] || null };
}

function header(headers, name) {
  const value = headers[name.toLowerCase()];
  if (Array.isArray(value)) return value.join(', ');
  return value === undefined ? null : String(value);
}

// ---------- HTTPS and certificate ----------

function checkHttpsAvailable(main) {
  const https = main.url.startsWith('https://');
  return finding('https_available', {
    status: https ? PASS : FAIL,
    title: 'HTTPS connection',
    summary: https
      ? 'The site loads over an encrypted HTTPS connection.'
      : 'The site loads over plain HTTP, so anything visitors send can be read or changed on the way.',
    why: 'HTTPS encrypts traffic between the visitor and the site. Without it, passwords, form data and payment details travel in the clear, and browsers label the site "Not secure".',
    points: https ? 10 : 0,
    max: 10,
  });
}

function checkHttpRedirect(httpProbe) {
  const max = 5;
  const why = 'People often type an address without https://. The plain-HTTP version should send them straight to HTTPS, so nobody ends up on the unencrypted site.';
  if (!httpProbe || httpProbe.error) {
    const code = httpProbe && httpProbe.error && httpProbe.error.code;
    if (code === 'CONNECTION_REFUSED') {
      return finding('http_redirect', { status: PASS, title: 'Redirect from HTTP to HTTPS', summary: 'The site doesn\'t serve plain HTTP at all, so visitors can\'t land on an unencrypted version.', why, points: max, max });
    }
    return finding('http_redirect', { status: INFO, title: 'Redirect from HTTP to HTTPS', summary: 'The plain-HTTP version of the site couldn\'t be checked.', why, points: max, max });
  }
  const res = httpProbe.res;
  const location = res.headers.location || '';
  if ([301, 302, 303, 307, 308].includes(res.status) && /^https:\/\//i.test(location)) {
    const permanent = res.status === 301 || res.status === 308;
    return finding('http_redirect', {
      status: PASS,
      title: 'Redirect from HTTP to HTTPS',
      summary: permanent
        ? `Plain-HTTP visitors are sent to HTTPS with a permanent (${res.status}) redirect.`
        : `Plain-HTTP visitors are sent to HTTPS (${res.status} redirect). A permanent 301 redirect is slightly better for search engines.`,
      why,
      points: max,
      max,
    });
  }
  if ([301, 302, 303, 307, 308].includes(res.status)) {
    return finding('http_redirect', {
      status: WARN,
      title: 'Redirect from HTTP to HTTPS',
      summary: 'Plain-HTTP visitors are redirected, but not straight to an HTTPS address.',
      why,
      points: 2,
      max,
    });
  }
  return finding('http_redirect', {
    status: FAIL,
    title: 'Redirect from HTTP to HTTPS',
    summary: 'The plain-HTTP version of the site loads without redirecting to HTTPS.',
    why,
    points: 0,
    max,
  });
}

function checkTlsVersion(tls) {
  const max = 5;
  const why = 'Old TLS versions (1.0 and 1.1) have known weaknesses and are no longer supported by modern browsers. TLS 1.2 is the minimum today, and TLS 1.3 is faster and safer.';
  if (!tls || !tls.protocol) {
    return finding('tls_version', { status: FAIL, title: 'TLS version', summary: 'No secure connection was made, so no TLS version could be checked.', why, points: 0, max });
  }
  if (tls.protocol === 'TLSv1.3') {
    return finding('tls_version', { status: PASS, title: 'TLS version', summary: 'The connection used TLS 1.3, the current standard.', why, points: max, max });
  }
  if (tls.protocol === 'TLSv1.2') {
    return finding('tls_version', { status: PASS, title: 'TLS version', summary: 'The connection used TLS 1.2, which is secure. TLS 1.3 would be faster.', why, points: max, max });
  }
  return finding('tls_version', { status: FAIL, title: 'TLS version', summary: `The connection used ${tls.protocol}, which is outdated and insecure.`, why, points: 0, max });
}

const CERT_ERRORS = {
  CERT_HAS_EXPIRED: 'The certificate has expired. Visitors see a full-page browser warning.',
  DEPTH_ZERO_SELF_SIGNED_CERT: 'The certificate is self-signed, so browsers don\'t trust it.',
  SELF_SIGNED_CERT_IN_CHAIN: 'The certificate chain includes a self-signed certificate that browsers don\'t trust.',
  ERR_TLS_CERT_ALTNAME_INVALID: 'The certificate was issued for a different address than this one.',
  UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'Browsers can\'t verify this certificate: the server isn\'t sending the full certificate chain, or the certificate comes from an authority browsers don\'t trust.',
  UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'Browsers can\'t verify this certificate: the server isn\'t sending the full certificate chain, or the certificate comes from an authority browsers don\'t trust.',
  CERT_NOT_YET_VALID: 'The certificate isn\'t valid yet. Check the server\'s clock and the certificate dates.',
};

function daysUntil(dateString, now) {
  const t = Date.parse(dateString);
  if (Number.isNaN(t)) return null;
  return Math.floor((t - now) / 86400000);
}

function checkCertificate(tls, now) {
  const max = 10;
  const why = 'The certificate proves to visitors that they are really talking to this website. If it is expired, mismatched or untrusted, browsers block the page with a warning most people won\'t click through.';
  if (!tls) {
    return finding('certificate', { status: FAIL, title: 'SSL certificate', summary: 'There is no SSL certificate, because the site isn\'t served over HTTPS.', why, points: 0, max });
  }
  if (!tls.authorized) {
    return finding('certificate', {
      status: FAIL,
      title: 'SSL certificate',
      summary: CERT_ERRORS[tls.authorizationError] || `Browsers won't trust this certificate (${tls.authorizationError || 'unknown reason'}).`,
      why,
      points: 0,
      max,
    });
  }
  const days = tls.certificate ? daysUntil(tls.certificate.validTo, now) : null;
  const issuer = tls.certificate && tls.certificate.issuer ? ` Issued by ${tls.certificate.issuer}.` : '';
  if (days !== null && days < 14) {
    return finding('certificate', {
      status: WARN,
      title: 'SSL certificate',
      summary: `The certificate is valid but expires in ${days} day${days === 1 ? '' : 's'}. Make sure it renews automatically.${issuer}`,
      why,
      points: 6,
      max,
    });
  }
  return finding('certificate', {
    status: PASS,
    title: 'SSL certificate',
    summary: `The certificate is trusted${days !== null ? ` and valid for another ${days} days` : ''}.${issuer}`,
    why,
    points: max,
    max,
  });
}

// ---------- Security headers ----------

function checkHsts(headers, isHttps) {
  const max = 10;
  const why = 'HSTS tells browsers to always use HTTPS for this site, even if someone types http:// or clicks an old link. It closes the gap an attacker on public Wi-Fi could use to downgrade the connection.';
  if (!isHttps) {
    return finding('hsts', { status: FAIL, title: 'Strict-Transport-Security (HSTS)', summary: 'HSTS only works over HTTPS. Set up HTTPS first.', why, points: 0, max });
  }
  const value = header(headers, 'strict-transport-security');
  if (!value) {
    return finding('hsts', { status: FAIL, title: 'Strict-Transport-Security (HSTS)', summary: 'The header is missing, so browsers may still try plain HTTP first.', why, points: 0, max });
  }
  const match = /max-age\s*=\s*"?(\d+)"?/i.exec(value);
  const maxAge = match ? Number(match[1]) : 0;
  const sub = /includesubdomains/i.test(value);
  const extras = sub ? ' Subdomains are covered too.' : ' Adding includeSubDomains would protect subdomains as well.';
  if (maxAge >= 31536000) {
    return finding('hsts', { status: PASS, title: 'Strict-Transport-Security (HSTS)', summary: `Browsers are told to use HTTPS only, for ${Math.round(maxAge / 86400)} days.${extras}`, why, points: max, max, details: value });
  }
  if (maxAge >= 15552000) {
    return finding('hsts', { status: WARN, title: 'Strict-Transport-Security (HSTS)', summary: `HSTS is on, but for ${Math.round(maxAge / 86400)} days. One year (31536000 seconds) is recommended.`, why, points: 7, max, details: value });
  }
  if (maxAge > 0) {
    return finding('hsts', { status: WARN, title: 'Strict-Transport-Security (HSTS)', summary: `HSTS is on, but only for ${Math.max(1, Math.round(maxAge / 86400))} day(s). One year is recommended.`, why, points: 4, max, details: value });
  }
  return finding('hsts', { status: FAIL, title: 'Strict-Transport-Security (HSTS)', summary: 'The header is present but max-age is 0, which turns HSTS off.', why, points: 0, max, details: value });
}

function parseCsp(value) {
  const directives = {};
  for (const part of value.split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length === 0) continue;
    const name = tokens[0].toLowerCase();
    if (!(name in directives)) directives[name] = tokens.slice(1).map((t) => t.toLowerCase());
  }
  return directives;
}

function cspWeaknesses(directives) {
  const problems = [];
  const scripts = directives['script-src'] || directives['default-src'];
  if (!scripts) {
    problems.push('it doesn\'t restrict where scripts can load from (no script-src or default-src)');
    return problems;
  }
  const hasNonceOrHash = scripts.some((s) => s.startsWith("'nonce-") || s.startsWith("'sha256-") || s.startsWith("'sha384-") || s.startsWith("'sha512-"));
  if (scripts.includes("'unsafe-inline'") && !hasNonceOrHash) problems.push("it allows inline scripts ('unsafe-inline')");
  if (scripts.includes("'unsafe-eval'")) problems.push("it allows eval() ('unsafe-eval')");
  if (scripts.some((s) => s === '*' || s === 'http:' || s === 'https:' || s === 'data:')) problems.push('it allows scripts from any website');
  return problems;
}

function checkCsp(headers) {
  const max = 15;
  const why = 'A Content Security Policy tells the browser which sources of scripts, styles and images to trust. If an attacker manages to inject code into a page (cross-site scripting), a good policy stops it from running.';
  const value = header(headers, 'content-security-policy');
  const reportOnly = header(headers, 'content-security-policy-report-only');
  if (!value) {
    if (reportOnly) {
      return finding('csp', { status: WARN, title: 'Content-Security-Policy', summary: 'A policy exists in report-only mode: it logs problems but doesn\'t block anything yet.', why, points: 3, max, details: reportOnly });
    }
    return finding('csp', { status: FAIL, title: 'Content-Security-Policy', summary: 'No policy is set, so injected scripts would run freely.', why, points: 0, max });
  }
  const problems = cspWeaknesses(parseCsp(value));
  if (problems.length === 0) {
    return finding('csp', { status: PASS, title: 'Content-Security-Policy', summary: 'A policy is set and it restricts where scripts can come from.', why, points: max, max, details: value });
  }
  return finding('csp', {
    status: WARN,
    title: 'Content-Security-Policy',
    summary: `A policy is set, but ${problems.join(', and ')}.`,
    why,
    points: 8,
    max,
    details: value,
  });
}

function checkFrame(headers) {
  const max = 7;
  const why = 'If any site can show your pages inside a hidden frame, it can trick visitors into clicking buttons they can\'t see ("clickjacking"), for example to change settings or make a purchase.';
  const csp = header(headers, 'content-security-policy');
  const frameAncestors = csp ? parseCsp(csp)['frame-ancestors'] : null;
  if (frameAncestors && frameAncestors.length && !frameAncestors.includes('*')) {
    return finding('frame', { status: PASS, title: 'Clickjacking protection', summary: `Framing is controlled by the policy's frame-ancestors rule (${frameAncestors.join(' ')}).`, why, points: max, max });
  }
  const xfo = (header(headers, 'x-frame-options') || '').trim().toUpperCase();
  if (xfo === 'DENY' || xfo === 'SAMEORIGIN') {
    return finding('frame', { status: PASS, title: 'Clickjacking protection', summary: `Other sites can't put this page in a frame (X-Frame-Options: ${xfo}).`, why, points: max, max });
  }
  if (xfo.startsWith('ALLOW-FROM')) {
    return finding('frame', { status: WARN, title: 'Clickjacking protection', summary: 'X-Frame-Options uses ALLOW-FROM, which modern browsers ignore.', why, points: 3, max });
  }
  return finding('frame', { status: FAIL, title: 'Clickjacking protection', summary: 'Any website can show this page inside a frame.', why, points: 0, max });
}

function checkNosniff(headers) {
  const max = 6;
  const why = 'Without this header, a browser may guess a file\'s type and run something uploaded as an image or text file as a script.';
  const value = (header(headers, 'x-content-type-options') || '').trim().toLowerCase();
  if (value === 'nosniff') {
    return finding('nosniff', { status: PASS, title: 'X-Content-Type-Options', summary: 'Browsers are told not to guess file types (nosniff).', why, points: max, max });
  }
  return finding('nosniff', { status: FAIL, title: 'X-Content-Type-Options', summary: 'The header is missing, so browsers may guess file types.', why, points: 0, max });
}

const STRONG_REFERRER = ['no-referrer', 'same-origin', 'strict-origin', 'strict-origin-when-cross-origin'];
const MEDIUM_REFERRER = ['origin', 'origin-when-cross-origin', 'no-referrer-when-downgrade'];

function checkReferrer(headers) {
  const max = 6;
  const why = 'When a visitor clicks a link to another site, the browser can tell that site which page they came from. Full addresses can leak private details such as search terms, account pages or reset tokens.';
  const raw = header(headers, 'referrer-policy');
  if (!raw) {
    return finding('referrer', { status: WARN, title: 'Referrer-Policy', summary: 'No policy is set. Modern browsers fall back to a reasonable default, but setting it explicitly protects older ones too.', why, points: 3, max });
  }
  const tokens = raw.split(',').map((t) => t.trim().toLowerCase()).filter(Boolean);
  const policy = tokens[tokens.length - 1];
  if (STRONG_REFERRER.includes(policy)) {
    return finding('referrer', { status: PASS, title: 'Referrer-Policy', summary: `Other sites only see as much as they need (${policy}).`, why, points: max, max });
  }
  if (MEDIUM_REFERRER.includes(policy)) {
    return finding('referrer', { status: WARN, title: 'Referrer-Policy', summary: `The policy (${policy}) can still share more of the address than needed.`, why, points: 3, max });
  }
  if (policy === 'unsafe-url') {
    return finding('referrer', { status: FAIL, title: 'Referrer-Policy', summary: 'The policy is unsafe-url, which sends the full address to every site, even over HTTP.', why, points: 0, max });
  }
  return finding('referrer', { status: WARN, title: 'Referrer-Policy', summary: `The policy value (${raw}) isn't recognised by browsers.`, why, points: 2, max });
}

function checkPermissions(headers) {
  const max = 6;
  const why = 'Permissions-Policy switches off browser features the site doesn\'t use, such as the camera, microphone or location. If a third-party script is ever compromised, it can\'t ask for them.';
  if (header(headers, 'permissions-policy')) {
    return finding('permissions', { status: PASS, title: 'Permissions-Policy', summary: 'The site limits which browser features its pages can use.', why, points: max, max, details: header(headers, 'permissions-policy') });
  }
  if (header(headers, 'feature-policy')) {
    return finding('permissions', { status: WARN, title: 'Permissions-Policy', summary: 'The site uses the older Feature-Policy header. Browsers now expect Permissions-Policy.', why, points: 3, max });
  }
  return finding('permissions', { status: WARN, title: 'Permissions-Policy', summary: 'No policy is set, so every page can ask for the camera, microphone and location.', why, points: 2, max });
}

// ---------- Cookies ----------

function parseSetCookie(line) {
  const parts = line.split(';').map((p) => p.trim());
  const name = (parts[0].split('=')[0] || '').trim();
  const attrs = parts.slice(1).map((p) => p.toLowerCase());
  const sameSite = attrs.find((a) => a.startsWith('samesite='));
  return {
    name,
    secure: attrs.includes('secure'),
    httpOnly: attrs.includes('httponly'),
    sameSite: sameSite ? sameSite.split('=')[1] : null,
  };
}

function checkCookies(headers, isHttps) {
  const max = 10;
  const why = 'Cookies often hold login sessions. Secure keeps them off unencrypted connections, HttpOnly stops scripts on the page from reading them, and SameSite limits when other sites can send them along.';
  const raw = headers['set-cookie'];
  const lines = Array.isArray(raw) ? raw : raw ? [raw] : [];
  if (lines.length === 0) {
    return finding('cookies', { status: PASS, title: 'Cookie security', summary: 'The page doesn\'t set any cookies.', why, points: max, max, details: null });
  }
  const cookies = lines.map(parseSetCookie);
  const noSecure = cookies.filter((c) => !c.secure);
  const noHttpOnly = cookies.filter((c) => !c.httpOnly);
  const noSameSite = cookies.filter((c) => !c.sameSite);
  let points = max;
  if (isHttps && noSecure.length) points -= 5;
  if (noHttpOnly.length) points -= 3;
  if (noSameSite.length) points -= 2;
  points = Math.max(0, points);

  const issues = [];
  if (noSecure.length) issues.push(`${noSecure.length} without Secure`);
  if (noHttpOnly.length) issues.push(`${noHttpOnly.length} without HttpOnly`);
  if (noSameSite.length) issues.push(`${noSameSite.length} without SameSite`);
  const count = `${cookies.length} cookie${cookies.length === 1 ? '' : 's'}`;

  let status = PASS;
  if (isHttps && noSecure.length) status = FAIL;
  else if (issues.length) status = WARN;

  return finding('cookies', {
    status,
    title: 'Cookie security',
    summary: issues.length ? `The page sets ${count}: ${issues.join(', ')}.` : `The page sets ${count}, all with Secure, HttpOnly and SameSite.`,
    why,
    points,
    max,
    details: cookies,
  });
}

// ---------- Information leaks ----------

function checkServerVersion(headers) {
  const max = 4;
  const why = 'Showing the exact server software and version tells attackers which known vulnerabilities to try first. Hiding it costs nothing.';
  const server = header(headers, 'server');
  if (server && /\d/.test(server)) {
    return finding('server_version', { status: FAIL, title: 'Server version', summary: `The Server header reveals the software version (${server}).`, why, points: 0, max });
  }
  return finding('server_version', {
    status: PASS,
    title: 'Server version',
    summary: server ? `The Server header names the software (${server}) but not its version.` : 'The server doesn\'t announce its software.',
    why,
    points: max,
    max,
  });
}

function checkPoweredBy(headers) {
  const max = 3;
  const why = 'Headers like X-Powered-By advertise the language and version the site runs on (for example PHP/7.4), which helps attackers pick an exploit.';
  const leaks = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version']
    .map((name) => [name, header(headers, name)])
    .filter(([, value]) => value);
  if (leaks.length) {
    return finding('powered_by', {
      status: WARN,
      title: 'Technology headers',
      summary: `The site advertises its technology: ${leaks.map(([n, v]) => `${n}: ${v}`).join('; ')}.`,
      why,
      points: 0,
      max,
    });
  }
  return finding('powered_by', { status: PASS, title: 'Technology headers', summary: 'No X-Powered-By or similar headers give away the technology behind the site.', why, points: max, max });
}

function findGenerator(headers, body) {
  const fromHeader = header(headers, 'x-generator');
  if (fromHeader) return fromHeader;
  const meta = /<meta[^>]+name=["']generator["'][^>]*>/i.exec(body || '');
  if (!meta) return null;
  const content = /content=["']([^"']+)["']/i.exec(meta[0]);
  return content ? content[1] : null;
}

function checkGenerator(headers, body) {
  const max = 3;
  const why = 'A generator tag with a version number (for example "WordPress 6.2") tells attackers exactly which release to look up known vulnerabilities for.';
  const generator = findGenerator(headers, body);
  if (generator && /\d/.test(generator)) {
    return finding('generator', { status: WARN, title: 'CMS version', summary: `The page announces its CMS version: "${generator}".`, why, points: 0, max });
  }
  return finding('generator', {
    status: PASS,
    title: 'CMS version',
    summary: generator ? `The page names its CMS (${generator}) but not the version.` : 'The page doesn\'t announce a CMS version.',
    why,
    points: max,
    max,
  });
}

// ---------- Platform detection (information only) ----------

function detectPlatform(headers, body) {
  const html = body || '';
  const generator = findGenerator(headers, body) || '';
  if (/wordpress/i.test(generator) || /\/wp-content\/|\/wp-includes\//i.test(html)) return 'WordPress';
  if (header(headers, 'x-shopid') || header(headers, 'x-shopify-stage') || /cdn\.shopify\.com/i.test(html)) return 'Shopify';
  if (header(headers, 'x-wix-request-id') || /static\.wixstatic\.com/i.test(html)) return 'Wix';
  if (/squarespace/i.test(header(headers, 'server') || '') || /static1\.squarespace\.com/i.test(html)) return 'Squarespace';
  if (/drupal/i.test(generator) || /drupal/i.test(header(headers, 'x-generator') || '')) return 'Drupal';
  if (/joomla/i.test(generator)) return 'Joomla';
  if (/webflow/i.test(generator)) return 'Webflow';
  return null;
}

// ---------- Grading ----------

function gradeFor(score, { hasHttps, certTrusted, failCount }) {
  let grade;
  if (score >= 95 && failCount === 0) grade = 'A+';
  else if (score >= 85) grade = 'A';
  else if (score >= 70) grade = 'B';
  else if (score >= 55) grade = 'C';
  else if (score >= 40) grade = 'D';
  else grade = 'F';
  if (!hasHttps) return 'F';
  if (!certTrusted && ['A+', 'A', 'B', 'C'].includes(grade)) return 'D';
  return grade;
}

function analyze({ main, httpProbe, now = Date.now() }) {
  const headers = main.headers || {};
  const isHttps = main.url.startsWith('https://');
  const tls = isHttps ? main.tls : null;

  const categories = [
    {
      id: 'transport',
      title: 'HTTPS and certificate',
      description: 'Is the connection to the site encrypted and trusted?',
      findings: [checkHttpsAvailable(main), checkHttpRedirect(httpProbe), checkTlsVersion(tls), checkCertificate(tls, now)],
    },
    {
      id: 'headers',
      title: 'Security headers',
      description: 'Does the site tell browsers how to protect its visitors?',
      findings: [checkHsts(headers, isHttps), checkCsp(headers), checkFrame(headers), checkNosniff(headers), checkReferrer(headers), checkPermissions(headers)],
    },
    {
      id: 'cookies',
      title: 'Cookies',
      description: 'Are cookies protected from theft and misuse?',
      findings: [checkCookies(headers, isHttps)],
    },
    {
      id: 'leaks',
      title: 'Information leaks',
      description: 'Does the site give away details that help attackers?',
      findings: [checkServerVersion(headers), checkPoweredBy(headers), checkGenerator(headers, main.body)],
    },
  ];

  let score = 0;
  let max = 0;
  const counts = { pass: 0, warn: 0, fail: 0, info: 0 };
  for (const category of categories) {
    category.points = category.findings.reduce((sum, f) => sum + f.points, 0);
    category.max = category.findings.reduce((sum, f) => sum + f.max, 0);
    score += category.points;
    max += category.max;
    for (const f of category.findings) counts[f.status] += 1;
  }
  const normalized = Math.round((score / max) * 100);
  const grade = gradeFor(normalized, {
    hasHttps: isHttps,
    certTrusted: Boolean(tls && tls.authorized),
    failCount: counts.fail,
  });

  return {
    score: normalized,
    grade,
    counts,
    platform: detectPlatform(headers, main.body),
    categories,
  };
}

module.exports = { analyze, parseCsp, cspWeaknesses, parseSetCookie, gradeFor, detectPlatform };
