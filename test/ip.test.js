'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const { isReservedAddress } = require('../lib/ip');

test('blocks private, loopback and cloud-metadata IPv4 addresses', () => {
  for (const ip of ['127.0.0.1', '10.1.2.3', '172.16.0.1', '172.31.255.255', '192.168.1.10', '169.254.169.254', '0.0.0.0', '100.64.0.1', '224.0.0.1', '255.255.255.255']) {
    assert.equal(isReservedAddress(ip), true, ip);
  }
});

test('allows public IPv4 addresses', () => {
  for (const ip of ['8.8.8.8', '1.1.1.1', '172.32.0.1', '93.184.216.34']) {
    assert.equal(isReservedAddress(ip), false, ip);
  }
});

test('blocks reserved IPv6 addresses, including IPv4-mapped tricks', () => {
  for (const ip of ['::', '::1', 'fe80::1', 'fc00::1', 'fd12:3456::1', 'ff02::1', '::ffff:127.0.0.1', '::ffff:7f00:1', '::ffff:169.254.169.254', '64:ff9b::a9fe:a9fe', '2002:7f00:1::', '2001:db8::1']) {
    assert.equal(isReservedAddress(ip), true, ip);
  }
});

test('allows public IPv6 addresses', () => {
  for (const ip of ['2606:4700:4700::1111', '2001:4860:4860::8888', '::ffff:8.8.8.8']) {
    assert.equal(isReservedAddress(ip), false, ip);
  }
});

test('refuses anything that is not an IP', () => {
  assert.equal(isReservedAddress('example.com'), true);
  assert.equal(isReservedAddress(''), true);
});
