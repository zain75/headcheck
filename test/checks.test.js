'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { analyze, parseCsp, cspWeaknesses, parseSetCookie, detectPlatform } = require('../lib/checks');

const NOW = Date.parse('2026-12-01T00:00:00Z');
const goodTls = {
  protocol: 'TLSv1.3',
  authorized: true,
  authorizationError: null,
  certificate: { subject: 'example.com', issuer: "Let's Encrypt", validFrom: 'Nov  1 00:00:00 2026 GMT', validTo: 'Feb 28 00:00:00 2027 GMT' },
};
const redirectProbe = { res: { status: 301, headers: { location: 'https://example.com/' } } };

function statusOf(report, id) {
  for (const c of report.categories) for (const f of c.findings) if (f.id === id) return f.status;
  throw new Error(`no finding ${id}`);
}

test('a well-configured site gets A+', () => {
  const report = analyze({
    now: NOW,
    httpProbe: redirectProbe,
    main: {
      url: 'https://example.com/',
      tls: goodTls,
      body: '<html></html>',
      headers: {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'camera=()',
        'set-cookie': ['session=abc; Path=/; Secure; HttpOnly; SameSite=Lax'],
        server: 'nginx',
      },
    },
  });
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A+');
  assert.equal(report.counts.fail, 0);
});

test('a typical unhardened WordPress site scores low and gets fixes', () => {
  const report = analyze({
    now: NOW,
    httpProbe: { res: { status: 200, headers: {} } },
    main: {
      url: 'https://shop.example/',
      tls: goodTls,
      body: '<meta name="generator" content="WordPress 6.2.1"><link href="/wp-content/themes/x/style.css">',
      headers: {
        server: 'Apache/2.4.41 (Ubuntu)',
        'x-powered-by': 'PHP/7.4.3',
        'set-cookie': ['PHPSESSID=1; path=/'],
      },
    },
  });
  assert.equal(report.platform, 'WordPress');
  assert.equal(statusOf(report, 'hsts'), 'fail');
  assert.equal(statusOf(report, 'csp'), 'fail');
  assert.equal(statusOf(report, 'http_redirect'), 'fail');
  assert.equal(statusOf(report, 'server_version'), 'fail');
  assert.equal(statusOf(report, 'powered_by'), 'warn');
  assert.equal(statusOf(report, 'generator'), 'warn');
  assert.equal(statusOf(report, 'cookies'), 'fail');
  assert.ok(['D', 'F'].includes(report.grade), report.grade);
  const hsts = report.categories[1].findings[0];
  assert.ok(hsts.fixes.some((f) => f.label === 'WordPress'));
});

test('no HTTPS always means grade F', () => {
  const report = analyze({
    now: NOW,
    httpProbe: { res: { status: 200, headers: {} } },
    main: { url: 'http://example.com/', tls: null, body: '', headers: { 'x-content-type-options': 'nosniff' } },
  });
  assert.equal(report.grade, 'F');
  assert.equal(statusOf(report, 'https_available'), 'fail');
});

test('an untrusted certificate caps the grade at D', () => {
  const report = analyze({
    now: NOW,
    httpProbe: redirectProbe,
    main: {
      url: 'https://example.com/',
      tls: { ...goodTls, authorized: false, authorizationError: 'CERT_HAS_EXPIRED' },
      body: '',
      headers: {
        'strict-transport-security': 'max-age=31536000',
        'content-security-policy': "default-src 'self'",
        'x-content-type-options': 'nosniff',
        'x-frame-options': 'DENY',
        'referrer-policy': 'no-referrer',
        'permissions-policy': 'camera=()',
      },
    },
  });
  assert.equal(statusOf(report, 'certificate'), 'fail');
  assert.equal(report.grade, 'D');
});

test('CSP weaknesses are detected, and nonces make unsafe-inline acceptable', () => {
  assert.deepEqual(cspWeaknesses(parseCsp("default-src 'self'")), []);
  assert.equal(cspWeaknesses(parseCsp("script-src 'self' 'unsafe-inline'")).length, 1);
  assert.equal(cspWeaknesses(parseCsp("script-src 'self' 'unsafe-inline' 'nonce-abc'")).length, 0);
  assert.equal(cspWeaknesses(parseCsp("script-src * 'unsafe-eval'")).length, 2);
  assert.equal(cspWeaknesses(parseCsp('img-src *')).length, 1);
});

test('cookie flags are parsed', () => {
  assert.deepEqual(parseSetCookie('id=1; Secure; HttpOnly; SameSite=Strict'), { name: 'id', secure: true, httpOnly: true, sameSite: 'strict' });
  assert.deepEqual(parseSetCookie('id=1; path=/'), { name: 'id', secure: false, httpOnly: false, sameSite: null });
});

test('platforms are detected from headers and HTML', () => {
  assert.equal(detectPlatform({ 'x-shopid': '1' }, ''), 'Shopify');
  assert.equal(detectPlatform({}, '<script src="https://cdn.shopify.com/x.js">'), 'Shopify');
  assert.equal(detectPlatform({}, '<p>hello</p>'), null);
});
