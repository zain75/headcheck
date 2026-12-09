'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { scan, normalizeTarget } = require('../lib/scan');

test('addresses are normalised', () => {
  const t = normalizeTarget('Example.com/shop?x=1#top');
  assert.equal(t.httpsUrl, 'https://example.com/shop?x=1');
  assert.equal(t.httpUrl, 'http://example.com/shop?x=1');
});

test('bad input is rejected with a clear message', () => {
  assert.throws(() => normalizeTarget(''), { code: 'BAD_URL' });
  assert.throws(() => normalizeTarget('ftp://example.com'), { code: 'BAD_URL' });
  assert.throws(() => normalizeTarget('not a website'), { code: 'BAD_URL' });
  assert.throws(() => normalizeTarget('localhost'), { code: 'BAD_URL' });
});

test('the scanner refuses to reach internal addresses (SSRF protection)', async () => {
  delete process.env.ALLOW_PRIVATE_TARGETS;
  for (const target of ['127.0.0.1', 'http://169.254.169.254/latest/meta-data/', '10.0.0.5', 'http://[::1]/', 'http://[::ffff:127.0.0.1]/']) {
    await assert.rejects(scan(target), { code: 'BLOCKED_ADDRESS' }, target);
  }
});

test('the scanner refuses non-standard ports', async () => {
  delete process.env.ALLOW_PRIVATE_TARGETS;
  await assert.rejects(scan('https://example.com:8443/'), { code: 'BAD_PORT' });
});
