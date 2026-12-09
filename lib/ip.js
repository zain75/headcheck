'use strict';

// Decides whether an IP address is private, loopback, link-local or otherwise
// reserved. The scanner refuses to connect to these, so it can't be used to
// reach a server's internal network (SSRF).

const net = require('net');

function ipv4ToInt(ip) {
  return ip.split('.').reduce((acc, octet) => ((acc << 8) + Number(octet)) >>> 0, 0);
}

const V4_RESERVED = [
  ['0.0.0.0', 8],        // "this" network
  ['10.0.0.0', 8],       // private
  ['100.64.0.0', 10],    // carrier-grade NAT
  ['127.0.0.0', 8],      // loopback
  ['169.254.0.0', 16],   // link-local, includes cloud metadata 169.254.169.254
  ['172.16.0.0', 12],    // private
  ['192.0.0.0', 24],     // IETF protocol assignments
  ['192.0.2.0', 24],     // documentation
  ['192.88.99.0', 24],   // 6to4 relay
  ['192.168.0.0', 16],   // private
  ['198.18.0.0', 15],    // benchmarking
  ['198.51.100.0', 24],  // documentation
  ['203.0.113.0', 24],   // documentation
  ['224.0.0.0', 4],      // multicast
  ['240.0.0.0', 4],      // reserved, includes broadcast
].map(([base, bits]) => {
  const mask = (0xffffffff << (32 - bits)) >>> 0;
  return [(ipv4ToInt(base) & mask) >>> 0, mask];
});

function isReservedV4(ip) {
  const n = ipv4ToInt(ip);
  return V4_RESERVED.some(([base, mask]) => ((n & mask) >>> 0) === base);
}

function v4FromGroups(hi, lo) {
  return `${hi >> 8}.${hi & 255}.${lo >> 8}.${lo & 255}`;
}

// Expands an IPv6 address into 8 numeric groups.
function expandV6(ip) {
  let addr = ip.toLowerCase();
  const zone = addr.indexOf('%');
  if (zone !== -1) addr = addr.slice(0, zone);

  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (net.isIP(tail) !== 4) return null;
    const n = ipv4ToInt(tail);
    addr = `${addr.slice(0, lastColon + 1)}${(n >>> 16).toString(16)}:${(n & 0xffff).toString(16)}`;
  }

  const halves = addr.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...new Array(fill).fill('0'), ...rest].map((g) => parseInt(g || '0', 16));
  if (groups.length !== 8 || groups.some((g) => Number.isNaN(g) || g < 0 || g > 0xffff)) return null;
  return groups;
}

function isReservedV6(ip) {
  const g = expandV6(ip);
  if (!g) return true;
  const zerosBefore = (k) => g.slice(0, k).every((x) => x === 0);

  if (zerosBefore(8)) return true;                                   // ::
  if (zerosBefore(7) && g[7] === 1) return true;                     // ::1 loopback
  if (zerosBefore(5) && g[5] === 0xffff) return isReservedV4(v4FromGroups(g[6], g[7])); // IPv4-mapped
  if (zerosBefore(6)) return true;                                   // IPv4-compatible (deprecated)
  if (g[0] === 0x64 && g[1] === 0xff9b) return isReservedV4(v4FromGroups(g[6], g[7]));  // NAT64
  if (g[0] === 0x2002) return isReservedV4(v4FromGroups(g[1], g[2]));                  // 6to4
  if (g[0] === 0x2001 && g[1] === 0x0000) return true;               // Teredo
  if (g[0] === 0x2001 && g[1] === 0x0db8) return true;               // documentation
  if ((g[0] & 0xfe00) === 0xfc00) return true;                       // fc00::/7 unique local
  if ((g[0] & 0xffc0) === 0xfe80) return true;                       // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return true;                       // multicast
  return false;
}

function isReservedAddress(ip) {
  const version = net.isIP(ip);
  if (version === 4) return isReservedV4(ip);
  if (version === 6) return isReservedV6(ip);
  return true; // not an IP at all: refuse
}

module.exports = { isReservedAddress };
