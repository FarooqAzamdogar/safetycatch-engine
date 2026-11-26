// Copyright 2026 The ActionGuard Authors
// SPDX-License-Identifier: Apache-2.0

import { parse } from 'tldts';
import { toUnicodeHost } from './punycode.ts';

/** Everything the analyzers need to know about a host name. */
export interface HostInfo {
  /** Lower-case ASCII host (IDN labels in `xn--` form, IPv6 in brackets). */
  host: string;
  /** Host with Punycode labels decoded for display and homograph checks. */
  unicode: string;
  hadPunycode: boolean;
  punycodeInvalid: boolean;
  isIp: boolean;
  /** Loopback, private, link-local or carrier-grade NAT address. */
  isPrivateIp: boolean;
  /**
   * Registrable domain under the ICANN section of the Public Suffix List
   * (`example.co.uk`, or `github.io` for `user.github.io`). `null` for IPs and single labels.
   */
  domain: string | null;
  /** The label left of the ICANN public suffix (`example` for `example.co.uk`). */
  domainLabel: string | null;
  /** ICANN public suffix (`co.uk`). */
  publicSuffix: string | null;
  /** True when the suffix is in the ICANN section of the PSL (false for `.test`, `.invalid`, `localhost`). */
  isIcann: boolean;
  /**
   * Registrable domain when private PSL entries count too (`user.github.io`).
   * Identifies the tenant on hosting platforms.
   */
  tenantDomain: string | null;
  /** Labels left of the registrable domain, e.g. `www.login` for `www.login.example.com`. */
  subdomain: string;
  labels: string[];
}

const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

function isPrivateIpv4(ip: string): boolean {
  const parts = ip.split('.').map(Number);
  const [a = 0, b = 0] = parts;
  return (
    a === 10 ||
    a === 127 ||
    a === 0 ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168) ||
    (a === 100 && b >= 64 && b <= 127)
  );
}

function isPrivateIpv6(ip: string): boolean {
  const v = ip.replace(/^\[|\]$/g, '').toLowerCase();
  return v === '::1' || v === '::' || /^f[cd][0-9a-f]{2}:/.test(v) || /^fe[89ab][0-9a-f]:/.test(v) || v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') || v.startsWith('::ffff:192.168.');
}

/** Analyse a host name (ASCII or Unicode; trailing dot allowed). Never throws. */
export function hostInfo(rawHost: string): HostInfo {
  const host = rawHost.trim().toLowerCase().replace(/\.+$/, '');
  const isV6 = host.startsWith('[') && host.endsWith(']');
  const isV4 = IPV4_RE.test(host);
  const isIp = isV4 || isV6;
  const uni = isIp ? { unicode: host, hadPunycode: false, invalid: false } : toUnicodeHost(host);
  const labels = host.split('.').filter((l) => l.length > 0);
  let domain: string | null = null;
  let domainLabel: string | null = null;
  let publicSuffix: string | null = null;
  let isIcann = false;
  let tenantDomain: string | null = null;
  let subdomain = '';
  if (!isIp && host.length > 0 && host.length <= 253) {
    try {
      const icann = parse(host, { allowPrivateDomains: false, extractHostname: false, validateHostname: false });
      domain = icann.domain ?? null;
      domainLabel = icann.domainWithoutSuffix ?? null;
      publicSuffix = icann.publicSuffix ?? null;
      isIcann = icann.isIcann === true;
      subdomain = icann.subdomain ?? '';
      const priv = parse(host, { allowPrivateDomains: true, extractHostname: false, validateHostname: false });
      tenantDomain = priv.domain ?? domain;
    } catch {
      // tldts should not throw; stay conservative if it does.
    }
  }
  return {
    host,
    unicode: uni.unicode,
    hadPunycode: uni.hadPunycode,
    punycodeInvalid: uni.invalid,
    isIp,
    isPrivateIp: isV4 ? isPrivateIpv4(host) : isV6 ? isPrivateIpv6(host) : host === 'localhost' || host.endsWith('.localhost'),
    domain,
    domainLabel,
    publicSuffix,
    isIcann,
    tenantDomain,
    subdomain,
    labels,
  };
}

/** True when `host` equals `suffix` or is a subdomain of it. Both must be lower case. */
export function hostMatches(host: string, suffix: string): boolean {
  return host === suffix || (host.length > suffix.length && host.endsWith(suffix) && host[host.length - suffix.length - 1] === '.');
}

/**
 * Registrable domain ("eTLD+1") of a host name or URL using the ICANN section
 * of the Public Suffix List, e.g. `login.example.co.uk` → `example.co.uk`.
 * Returns `null` for IP addresses, single-label hosts and unparseable input.
 */
export function registrableDomain(hostOrUrl: string): string | null {
  if (typeof hostOrUrl !== 'string' || hostOrUrl.length === 0 || hostOrUrl.length > 4096) return null;
  let host = hostOrUrl.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(host)) {
    try {
      host = new URL(host).hostname;
    } catch {
      return null;
    }
  } else {
    host = host.replace(/[/?#].*$/s, '').replace(/:\d+$/, '');
    try {
      host = new URL(`http://${host}`).hostname;
    } catch {
      return null;
    }
  }
  return hostInfo(host).domain;
}
