import net from 'node:net';

export function normalizeIp(raw: string): string {
  let ip = raw.trim();
  if (ip.startsWith('[') && ip.endsWith(']')) {
    ip = ip.slice(1, -1);
  }
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) {
    ip = ip.slice(0, zoneIdx);
  }

  // Handle IPv4-mapped IPv6 addresses like ::ffff:127.0.0.1
  const lower = ip.toLowerCase();
  if (lower.startsWith('::ffff:')) {
    const rest = lower.slice(7);
    if (net.isIPv4(rest)) {
      return rest;
    }
    const hexMatch = /^([0-9a-f]{1,4}):([0-9a-f]{1,4})$/.exec(rest);
    if (hexMatch) {
      const high = Number.parseInt(hexMatch[1]!, 16);
      const low = Number.parseInt(hexMatch[2]!, 16);
      return `${(high >> 8) & 0xff}.${high & 0xff}.${(low >> 8) & 0xff}.${low & 0xff}`;
    }
  }

  return lower;
}

export function ipv4ToBigInt(ip: string): bigint | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const num = Number(part);
    if (num > 255) return null;
    value = (value << 8n) | BigInt(num);
  }
  return value;
}

export function ipv6ToBigInt(raw: string): bigint | null {
  let ip = raw.toLowerCase();
  if (net.isIPv6(ip) === false) return null;

  // Replace trailing dotted-quad IPv4 portion if present (e.g. ::ffff:192.0.2.1).
  const lastColon = ip.lastIndexOf(':');
  if (lastColon !== -1 && ip.includes('.')) {
    const v4Part = ip.slice(lastColon + 1);
    const v4 = ipv4ToBigInt(v4Part);
    if (v4 === null) return null;
    const hi = ((v4 >> 16n) & 0xffffn).toString(16);
    const lo = (v4 & 0xffffn).toString(16);
    ip = `${ip.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = ip.split('::');
  if (halves.length > 2) return null;

  let groups: string[];
  if (halves.length === 2) {
    const left = halves[0] ? halves[0].split(':') : [];
    const right = halves[1] ? halves[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 0) return null;
    groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  } else {
    groups = ip.split(':');
    if (groups.length !== 8) return null;
  }

  let value = 0n;
  for (const group of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    value = (value << 16n) | BigInt(Number.parseInt(group, 16));
  }
  return value;
}

export interface ParsedCidr {
  raw: string;
  family: 4 | 6;
  network: bigint;
  mask: bigint;
  prefix: number;
}

export function parseCidrOrIp(input: string): ParsedCidr | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

  const slashIdx = trimmed.indexOf('/');
  const addrRaw = slashIdx === -1 ? trimmed : trimmed.slice(0, slashIdx);
  const prefixRaw = slashIdx === -1 ? null : trimmed.slice(slashIdx + 1);

  const normalized = normalizeIp(addrRaw);
  const family = net.isIP(normalized);
  if (family === 0) return null;

  const maxBits = family === 4 ? 32 : 128;
  let prefix = maxBits;
  if (prefixRaw !== null) {
    if (!/^\d{1,3}$/.test(prefixRaw)) return null;
    prefix = Number.parseInt(prefixRaw, 10);
    if (prefix < 0 || prefix > maxBits) return null;
  }

  const addrVal = family === 4 ? ipv4ToBigInt(normalized) : ipv6ToBigInt(normalized);
  if (addrVal === null) return null;

  const mask =
    prefix === 0
      ? 0n
      : ((1n << BigInt(maxBits)) - 1n) ^ ((1n << BigInt(maxBits - prefix)) - 1n);

  return {
    raw: trimmed,
    family: family as 4 | 6,
    network: addrVal & mask,
    mask,
    prefix,
  };
}

export function isValidCidrOrIp(input: string): boolean {
  return parseCidrOrIp(input) !== null;
}

export function compileCidrList(entries: string[]): ParsedCidr[] {
  const compiled: ParsedCidr[] = [];
  for (const entry of entries) {
    const parsed = parseCidrOrIp(entry);
    if (parsed) compiled.push(parsed);
  }
  return compiled;
}

export function matchesCidrList(rawIp: string, list: ParsedCidr[]): boolean {
  if (list.length === 0) return false;
  const ip = normalizeIp(rawIp);
  const family = net.isIP(ip);
  if (family === 0) return false;

  const val = family === 4 ? ipv4ToBigInt(ip) : ipv6ToBigInt(ip);
  if (val === null) return false;

  for (const cidr of list) {
    if (cidr.family !== family) continue;
    if ((val & cidr.mask) === cidr.network) {
      return true;
    }
  }
  return false;
}

export function extractClientIp(
  remoteAddress: string | undefined,
  headers: Record<string, string | string[] | undefined>,
  trustProxy: boolean,
  trustedProxies: ParsedCidr[],
): string {
  const peer = normalizeIp(remoteAddress || '127.0.0.1');
  if (!trustProxy || !matchesCidrList(peer, trustedProxies)) {
    return peer;
  }

  const xffHeader = headers['x-forwarded-for'];
  const xffRaw = Array.isArray(xffHeader) ? xffHeader.join(',') : xffHeader;
  if (xffRaw) {
    const chain = xffRaw
      .split(',')
      .map((part) => normalizeIp(part))
      .filter((part) => net.isIP(part) !== 0);

    // Walk right-to-left skipping trusted proxy hops so client-spoofed left entries are ignored.
    for (let i = chain.length - 1; i >= 0; i--) {
      const hop = chain[i]!;
      if (!matchesCidrList(hop, trustedProxies)) {
        return hop;
      }
    }
    if (chain.length > 0) {
      return chain[0]!;
    }
  }

  const xRealIp = headers['x-real-ip'];
  const realRaw = Array.isArray(xRealIp) ? xRealIp[0] : xRealIp;
  if (realRaw) {
    const candidate = normalizeIp(realRaw);
    if (net.isIP(candidate) !== 0) {
      return candidate;
    }
  }

  return peer;
}

function parseIpv4Part(part: string): number | null {
  if (/^0x[0-9a-f]+$/i.test(part)) {
    return Number.parseInt(part.slice(2), 16);
  }
  if (/^0[0-7]+$/.test(part)) {
    return Number.parseInt(part, 8);
  }
  if (/^(?:0|[1-9]\d*)$/.test(part)) {
    return Number.parseInt(part, 10);
  }
  return null;
}

/**
 * Parses standard AND obfuscated IPv4 notations commonly used in SSRF bypasses:
 * decimal integer (2130706433), hex (0x7f000001), octal dotted (0177.0.0.1),
 * mixed radix (0x7f.0.0.1), and short form (127.1, 127.0.1).
 */
export function parseObfuscatedIpv4(host: string): string | null {
  const cleaned = host.trim().toLowerCase().replace(/\.+$/, '');
  if (!cleaned) return null;

  // Reject normal domain names quickly (must only contain digits, dots, hex prefix chars).
  if (!/^[0-9a-fx.]+$/.test(cleaned)) return null;

  const parts = cleaned.split('.');
  if (parts.length < 1 || parts.length > 4) return null;

  const nums: number[] = [];
  for (const part of parts) {
    if (!part) return null;
    const n = parseIpv4Part(part);
    if (n === null || !Number.isFinite(n) || n < 0) return null;
    nums.push(n);
  }

  let value = 0;
  if (nums.length === 1) {
    if (nums[0]! > 0xffffffff) return null;
    value = nums[0]!;
  } else if (nums.length === 2) {
    if (nums[0]! > 0xff || nums[1]! > 0xffffff) return null;
    value = nums[0]! * 0x1000000 + nums[1]!;
  } else if (nums.length === 3) {
    if (nums[0]! > 0xff || nums[1]! > 0xff || nums[2]! > 0xffff) return null;
    value = nums[0]! * 0x1000000 + nums[1]! * 0x10000 + nums[2]!;
  } else {
    if (nums[0]! > 0xff || nums[1]! > 0xff || nums[2]! > 0xff || nums[3]! > 0xff) return null;
    value = nums[0]! * 0x1000000 + nums[1]! * 0x10000 + nums[2]! * 0x100 + nums[3]!;
  }

  const a = (value >>> 24) & 0xff;
  const b = (value >>> 16) & 0xff;
  const c = (value >>> 8) & 0xff;
  const d = value & 0xff;
  return `${a}.${b}.${c}.${d}`;
}

const PRIVATE_V4_CIDRS = compileCidrList([
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '224.0.0.0/4',
  '240.0.0.0/4',
]);

const METADATA_V4_CIDRS = compileCidrList(['169.254.169.254/32', '169.254.170.2/32']);

const PRIVATE_V6_CIDRS = compileCidrList([
  '::/128',
  '::1/128',
  'fc00::/7',
  'fe80::/10',
  'ff00::/8',
]);

export function isMetadataIp(rawIp: string): boolean {
  const ip = normalizeIp(rawIp);
  if (matchesCidrList(ip, METADATA_V4_CIDRS)) return true;
  if (ip === 'fd00:ec2::254') return true;
  return false;
}

export function isPrivateOrReservedIp(rawIp: string): boolean {
  const ip = normalizeIp(rawIp);
  const family = net.isIP(ip);
  if (family === 4) {
    return matchesCidrList(ip, PRIVATE_V4_CIDRS);
  }
  if (family === 6) {
    if (ip === 'fd00:ec2::254') return true;
    return matchesCidrList(ip, PRIVATE_V6_CIDRS);
  }
  return false;
}
