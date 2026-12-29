import type { AllowedProtocol, TargetContext } from '../types/audit';

const COMPOUND_TLDS = [
  'com.br',
  'gov.br',
  'org.br',
  'edu.br',
  'net.br',
  'co.uk',
  'org.uk',
  'com.au',
  'co.jp'
];

const SHELL_META_REGEX = /[;|&$`(){}[\]<>\\'"\s\0]/;
const IPV4_REGEX = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
const FQDN_REGEX = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;

function normalizeIpv6Host(raw: string): string | null {
  try {
    const parsed = new URL(`http://[${raw}]/`);
    return parsed.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return null;
  }
}

function extractMappedIpv4(normalizedIpv6: string): string | null {
  // Dotted form: ::ffff:127.0.0.1
  const dotted = normalizedIpv6.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (dotted && IPV4_REGEX.test(dotted[1])) {
    return dotted[1];
  }

  // Hex form produced by URL normalization: ::ffff:7f00:1 or ::ffff:c0a8:0101
  const hexMatch = normalizedIpv6.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i);
  if (hexMatch) {
    const hi = parseInt(hexMatch[1], 16);
    const lo = parseInt(hexMatch[2], 16);
    if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
      const a = (hi >> 8) & 0xff;
      const b = hi & 0xff;
      const c = (lo >> 8) & 0xff;
      const d = lo & 0xff;
      return `${a}.${b}.${c}.${d}`;
    }
  }

  return null;
}

export class TargetValidator {
  public static isValidIpv4(ip: string): boolean {
    const trimmed = ip.trim();
    if (!trimmed || trimmed.startsWith('-') || SHELL_META_REGEX.test(trimmed)) {
      return false;
    }
    return IPV4_REGEX.test(trimmed);
  }

  public static isValidIpv6(ip: string): boolean {
    const trimmed = ip.trim().replace(/^\[|\]$/g, '');
    if (!trimmed || !trimmed.includes(':') || trimmed.startsWith('-') || SHELL_META_REGEX.test(trimmed)) {
      return false;
    }
    return normalizeIpv6Host(trimmed) !== null;
  }

  public static isIpAddress(hostname: string): boolean {
    return this.isValidIpv4(hostname) || this.isValidIpv6(hostname);
  }

  public static isLocalOrPrivateHost(hostname: string): boolean {
    const clean = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
    if (!clean) return true;

    if (
      clean === 'localhost' ||
      clean.endsWith('.local') ||
      clean.endsWith('.internal') ||
      clean.endsWith('.localhost')
    ) {
      return true;
    }

    if (this.isValidIpv4(clean)) {
      const parts = clean.split('.').map(Number);
      const [a, b] = parts;
      if (a === 0 || a === 10 || a === 127) return true;
      if (a === 169 && b === 254) return true;
      if (a === 172 && b >= 16 && b <= 31) return true;
      if (a === 192 && b === 168) return true;
      return false;
    }

    if (this.isValidIpv6(clean)) {
      const normalized = normalizeIpv6Host(clean);
      if (!normalized) return true;

      if (normalized === '::1' || normalized === '::') return true;

      // IPv4-mapped IPv6 (::ffff:0:0/96)
      if (normalized.startsWith('::ffff:')) {
        const mappedIpv4 = extractMappedIpv4(normalized);
        if (!mappedIpv4) return true;
        return this.isLocalOrPrivateHost(mappedIpv4);
      }

      // Unique Local Addresses (fc00::/7)
      const firstHextetStr = normalized.split(':')[0] || '0';
      const firstHextet = parseInt(firstHextetStr, 16);
      if (!Number.isNaN(firstHextet)) {
        if (firstHextet >= 0xfc00 && firstHextet <= 0xfdff) return true;
        // Link-local (fe80::/10 => fe80..febf)
        if (firstHextet >= 0xfe80 && firstHextet <= 0xfebf) return true;
      }

      return false;
    }

    return false;
  }

  public static isValidHostname(hostname: string): boolean {
    const clean = hostname.trim().toLowerCase().replace(/\.$/, '');
    if (!clean || clean.startsWith('-') || SHELL_META_REGEX.test(clean)) {
      return false;
    }
    if (this.isIpAddress(clean)) return true;
    return FQDN_REGEX.test(clean);
  }

  public static sanitizeTargetToken(raw: string): string {
    return raw.trim().toLowerCase().replace(/\.$/, '').replace(/[^a-z0-9.:-]/g, '');
  }

  public static extractRootDomain(hostname: string): string {
    const clean = hostname.trim().toLowerCase().replace(/\.$/, '').replace(/^\[|\]$/g, '');
    if (!clean) return '';
    if (this.isIpAddress(clean)) return clean;

    const parts = clean.split('.');
    if (parts.length <= 2) return clean;

    const isCompound = COMPOUND_TLDS.some((tld) => clean.endsWith(`.${tld}`) || clean === tld);
    if (isCompound && parts.length >= 3) {
      return parts.slice(-3).join('.');
    }
    return parts.slice(-2).join('.');
  }

  public static parseTarget(rawUrl: string): TargetContext | null {
    if (!rawUrl || typeof rawUrl !== 'string') return null;

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return null;
    }

    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }

    if (parsed.username || parsed.password) {
      return null;
    }

    const hostname = parsed.hostname.toLowerCase().replace(/\.$/, '');
    if (!hostname) return null;

    const protocol = parsed.protocol as AllowedProtocol;
    const isLocalOrPrivate = this.isLocalOrPrivateHost(hostname);
    const rootDomain = this.extractRootDomain(hostname);

    return {
      url: parsed.href,
      origin: parsed.origin,
      hostname,
      rootDomain,
      protocol,
      isLocalOrPrivate
    };
  }

  public static parsePublicTarget(rawUrl: string): TargetContext | null {
    const target = this.parseTarget(rawUrl);
    if (!target || target.isLocalOrPrivate) return null;
    return target;
  }

  public static isSameOrigin(urlA: string, urlB: string): boolean {
    try {
      return new URL(urlA).origin === new URL(urlB).origin;
    } catch {
      return false;
    }
  }
}
