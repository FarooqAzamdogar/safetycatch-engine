// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: CC-BY-4.0
//
// Read-only views of the engine's data tables for consumers that want cheap
// pre-filters (for example "is this host a user-content platform?") without
// copying the lists. The objects are frozen so a consumer cannot change the
// engine's behaviour by mutating them.

import { BRANDS as BRANDS_DATA } from './brands.ts';
import { DEVICE_CODE_ENDPOINTS as DEVICE, FIRST_PARTY_CLIENTS as CLIENTS, OAUTH_ENDPOINTS as OAUTH, SCOPE_RISKS as SCOPES } from './auth.ts';
import { KNOWN_INSTALLERS as INSTALLERS } from './command.ts';
import {
  AD_CLICK_HOSTS as AD_HOSTS,
  FREE_EMAIL_DOMAINS as FREE_MAIL,
  MESSAGE_HOSTS as MSG_HOSTS,
  PLATFORMS as PLATFORM_DATA,
  REDIRECTORS as REDIRECTOR_DATA,
  RISKY_TLDS as TLDS,
  SHORTENERS as SHORTENER_DATA,
} from './platforms.ts';

/** Freeze an array, its entries and their array-valued fields (RegExp objects are left as they are). */
function freezeTable<T>(table: readonly T[]): readonly T[] {
  for (const entry of table) {
    if (entry && typeof entry === 'object' && !(entry instanceof RegExp)) {
      for (const value of Object.values(entry)) if (Array.isArray(value)) Object.freeze(value);
      Object.freeze(entry);
    }
  }
  return Object.freeze(table);
}

/** User-content platforms (shared AI chats, site builders, file hosts, tunnels, IPFS...). */
export const PLATFORMS = freezeTable(PLATFORM_DATA);
/** URL shortener hosts. */
export const SHORTENERS = freezeTable(SHORTENER_DATA);
/** Known open redirectors and link wrappers. */
export const REDIRECTORS = freezeTable(REDIRECTOR_DATA);
/** Light-weight risky top-level domains. */
export const RISKY_TLDS = freezeTable(TLDS);
/** Webmail, chat and social hosts (a link opened from these was sent by someone). */
export const MESSAGE_HOSTS = freezeTable(MSG_HOSTS);
/** Hosts that only appear as referrers after an ad click. */
export const AD_CLICK_HOSTS = freezeTable(AD_HOSTS);
/** Free email providers. */
export const FREE_EMAIL_DOMAINS = freezeTable(FREE_MAIL);
/** Brands with their official domains. */
export const BRANDS = freezeTable(BRANDS_DATA);
/** Device-code ("enter the code shown on your device") endpoints. */
export const DEVICE_CODE_ENDPOINTS = freezeTable(DEVICE);
/** OAuth authorization / consent endpoints. */
export const OAUTH_ENDPOINTS = freezeTable(OAUTH);
/** Risky OAuth scope table. */
export const SCOPE_RISKS = freezeTable(SCOPES);
/** Official installer URL prefixes treated as low risk by analyzeCommand. */
export const KNOWN_INSTALLERS = freezeTable(INSTALLERS);
/** Microsoft first-party public client ids often abused in device-code and ConsentFix flows. */
export const FIRST_PARTY_CLIENTS: Readonly<Record<string, string>> = Object.freeze({ ...CLIENTS });
