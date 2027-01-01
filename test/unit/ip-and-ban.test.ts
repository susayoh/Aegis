import { describe, expect, it } from 'vitest';
import {
  BanManager,
  compileCidrList,
  extractClientIp,
  isMetadataIp,
  isPrivateOrReservedIp,
  isValidCidrOrIp,
  matchesCidrList,
  normalizeIp,
  parseObfuscatedIpv4,
} from '../../src/security/index.js';

describe('ip normalization & CIDR matching', () => {
  it('normalizes IPv4-mapped IPv6 and bracketed addresses', () => {
    expect(normalizeIp('::ffff:192.0.2.10')).toBe('192.0.2.10');
    expect(normalizeIp('::ffff:7f00:1')).toBe('127.0.0.1');
    expect(normalizeIp('[2001:DB8::1]')).toBe('2001:db8::1');
  });

  it('matches IPv4 and IPv6 CIDR ranges accurately', () => {
    const list = compileCidrList(['10.0.0.0/8', '192.168.1.5', '2001:db8::/32']);
    expect(matchesCidrList('10.25.30.40', list)).toBe(true);
    expect(matchesCidrList('::ffff:10.0.0.1', list)).toBe(true);
    expect(matchesCidrList('11.0.0.1', list)).toBe(false);
    expect(matchesCidrList('192.168.1.5', list)).toBe(true);
    expect(matchesCidrList('192.168.1.6', list)).toBe(false);
    expect(matchesCidrList('2001:db8:abcd::1', list)).toBe(true);
    expect(matchesCidrList('2001:db9::1', list)).toBe(false);
    expect(isValidCidrOrIp('10.0.0.0/33')).toBe(false);
    expect(isValidCidrOrIp('not-an-ip')).toBe(false);
  });

  it('extracts client IP safely walking X-Forwarded-For right-to-left', () => {
    const trusted = compileCidrList(['127.0.0.1/32', '10.0.0.0/8']);
    // Spoofed left-most IP must be ignored when traversing from trusted peer.
    expect(
      extractClientIp(
        '10.0.0.2',
        { 'x-forwarded-for': '8.8.8.8, 198.51.100.7, 10.0.0.5' },
        true,
        trusted,
      ),
    ).toBe('198.51.100.7');
    // Untrusted peer cannot spoof X-Forwarded-For at all.
    expect(
      extractClientIp('203.0.113.9', { 'x-forwarded-for': '127.0.0.1' }, true, trusted),
    ).toBe('203.0.113.9');
    // When trustProxy is false, always return peer IP.
    expect(
      extractClientIp('127.0.0.1', { 'x-forwarded-for': '203.0.113.9' }, false, trusted),
    ).toBe('127.0.0.1');
  });

  it('parses obfuscated IPv4 notations and identifies private/metadata IPs', () => {
    expect(parseObfuscatedIpv4('2130706433')).toBe('127.0.0.1');
    expect(parseObfuscatedIpv4('0x7f000001')).toBe('127.0.0.1');
    expect(parseObfuscatedIpv4('0177.0.0.1')).toBe('127.0.0.1');
    expect(parseObfuscatedIpv4('127.1')).toBe('127.0.0.1');
    expect(parseObfuscatedIpv4('2852039166')).toBe('169.254.169.254');
    expect(parseObfuscatedIpv4('example.com')).toBeNull();

    expect(isMetadataIp('169.254.169.254')).toBe(true);
    expect(isMetadataIp('fd00:ec2::254')).toBe(true);
    expect(isPrivateOrReservedIp('127.0.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('10.1.2.3')).toBe(true);
    expect(isPrivateOrReservedIp('172.16.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('192.168.0.1')).toBe(true);
    expect(isPrivateOrReservedIp('::1')).toBe(true);
    expect(isPrivateOrReservedIp('93.184.216.34')).toBe(false);
  });
});

describe('BanManager escalating bans & unban', () => {
  it('escalates ban durations across repeat violations and supports manual unban', () => {
    let now = 1_000_000;
    const manager = new BanManager(
      {
        enabled: true,
        violationThreshold: 3,
        violationWindowMs: 60_000,
        durationsSec: [60, 300, 1800],
        maxEntries: 100,
        honeypotInstantBan: true,
        responseStatus: 403,
      },
      () => now,
    );

    expect(manager.recordViolation('198.51.100.1', 'sqli', 'sqli.union').banned).toBe(false);
    expect(manager.recordViolation('198.51.100.1', 'sqli', 'sqli.union').banned).toBe(false);
    const first = manager.recordViolation('198.51.100.1', 'sqli', 'sqli.union');
    expect(first.banned).toBe(true);
    expect(first.ban?.durationSec).toBe(60);

    // Advance past first ban expiration.
    now += 61_000;
    expect(manager.getActiveBan('198.51.100.1')).toBeNull();

    // Second ban escalates to 300s.
    const second = manager.instantBan('198.51.100.1', 'honeypot', 'bot.honeypot');
    expect(second?.durationSec).toBe(300);
    expect(second?.banCount).toBe(2);

    // Third ban escalates to 1800s.
    now += 301_000;
    const third = manager.instantBan('198.51.100.1', 'honeypot', 'bot.honeypot');
    expect(third?.durationSec).toBe(1800);

    // Manual unban clears active ban immediately.
    expect(manager.listActiveBans()).toHaveLength(1);
    expect(manager.unban('::ffff:198.51.100.1')).toBe(true);
    expect(manager.getActiveBan('198.51.100.1')).toBeNull();
    expect(manager.countActiveBans()).toBe(0);
  });

  it('supports manual admin ban and violation window expiry', () => {
    let now = 5_000_000;
    const manager = new BanManager(
      {
        enabled: true,
        violationThreshold: 2,
        violationWindowMs: 10_000,
        durationsSec: [30, 120],
        maxEntries: 10,
        honeypotInstantBan: true,
        responseStatus: 403,
      },
      () => now,
    );

    expect(manager.recordViolation('203.0.113.5', 'xss', 'xss.script').banned).toBe(false);
    now += 15_000; // Outside rolling window.
    expect(manager.recordViolation('203.0.113.5', 'xss', 'xss.script').banned).toBe(false);

    const manual = manager.manualBan('203.0.113.5', 90, 'Operator block');
    expect(manual.manual).toBe(true);
    expect(manager.getActiveBan('203.0.113.5')?.reason).toBe('Operator block');
  });
});
