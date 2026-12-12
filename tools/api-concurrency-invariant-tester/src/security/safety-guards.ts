import dns from 'node:dns/promises';
import net from 'node:net';
import { CliUsageError } from '../domain/errors.js';
import type { AllowedEnvironment, RacePolicyDocument, SafetyConfig } from '../domain/types.js';
import { redactSensitiveText } from './redaction.js';

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const LOOPBACK_ENVIRONMENTS = new Set<AllowedEnvironment>([
  'local',
  'dev',
  'development',
  'test',
  'ci',
]);

export const AllowedEnvironmentValues = [
  'local',
  'dev',
  'development',
  'test',
  'ci',
  'staging',
  'sandbox',
] as const;

export interface VerifiedTargetAddress {
  address: string;
  family: 4 | 6;
  /** Every validated record for the host (the first entry equals address/family). */
  all?: Array<{ address: string; family: 4 | 6 }>;
}

/** Injectable resolver so tests can exercise DNS pinning without real DNS. */
export type DnsLookupAll = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

const defaultDnsLookupAll: DnsLookupAll = (hostname) => dns.lookup(hostname, { all: true });

function normalizeIpv4Tuple(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
}

function expandIpv6Groups(raw: string): number[] | null {
  const clean =
    raw
      .replace(/^\[|\]$/g, '')
      .split('%')[0]
      ?.toLowerCase() ?? '';
  if (!clean.includes(':')) return null;

  let working = clean;
  // Handle embedded dotted IPv4 at end (e.g. ::ffff:169.254.169.254 or 64:ff9b::169.254.169.254)
  const lastColon = working.lastIndexOf(':');
  const tail = working.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = normalizeIpv4Tuple(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    working = `${working.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const sides = working.split('::');
  if (sides.length > 2) return null;

  const parseGroups = (part: string): number[] | null => {
    if (!part) return [];
    const tokens = part.split(':');
    const out: number[] = [];
    for (const tok of tokens) {
      if (!/^[0-9a-f]{1,4}$/.test(tok)) return null;
      out.push(Number.parseInt(tok, 16));
    }
    return out;
  };

  const left = parseGroups(sides[0] ?? '');
  const right = sides.length === 2 ? parseGroups(sides[1] ?? '') : [];
  if (!left || !right) return null;

  if (sides.length === 1) {
    return left.length === 8 ? left : null;
  }
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

function extractEmbeddedIpv4FromIpv6(clean: string): string | null {
  const groups = expandIpv6Groups(clean);
  if (!groups || groups.length !== 8) return null;

  const isMappedV4 =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff;

  const isNat64 =
    groups[0] === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0;

  if (isMappedV4 || isNat64) {
    const g6 = groups[6] ?? 0;
    const g7 = groups[7] ?? 0;
    return `${String((g6 >> 8) & 0xff)}.${String(g6 & 0xff)}.${String((g7 >> 8) & 0xff)}.${String(g7 & 0xff)}`;
  }
  return null;
}

const PRODUCTION_TOKEN = /^(?:prod|production|prd|live)\d*$/;
const NEGATING_TOKENS = new Set(['non', 'not', 'no', 'pre']);

/**
 * Name heuristic for production hosts. It looks at every dot/dash/underscore separated
 * token of the hostname: `prod`, `production`, `prd` and `live` (optionally followed by
 * digits, e.g. `prod2`) mark the host as production, unless the token directly before it
 * in the same DNS label negates it (`non-prod`, `pre-prod`, `not-production`).
 *
 * This is a guard against accidents, not proof: a production host with a neutral name
 * (api.example.com) cannot be recognised. Hosts listed in `nonProductionHosts` are exempt,
 * which is the explicit override for false positives.
 */
export function isProductionHostname(
  hostname: string,
  nonProductionHosts: ReadonlyArray<string> = [],
): boolean {
  const clean = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(clean) !== 0) {
    return false;
  }
  if (nonProductionHosts.some((h) => h.trim().toLowerCase() === clean)) {
    return false;
  }
  for (const label of clean.split('.')) {
    const tokens = label.split(/[-_]/);
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] ?? '';
      if (!PRODUCTION_TOKEN.test(token)) {
        continue;
      }
      const previous = i > 0 ? (tokens[i - 1] ?? '') : '';
      if (!NEGATING_TOKENS.has(previous)) {
        return true;
      }
    }
  }
  return false;
}

export function isLoopbackAddress(rawHostOrIp: string): boolean {
  const clean = rawHostOrIp.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost') return true;
  const groups = expandIpv6Groups(clean);
  if (
    groups &&
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 1
  ) {
    return true;
  }
  const v4 = normalizeIpv4Tuple(clean);
  if (v4 && v4[0] === 127) return true;
  const embeddedV4 = extractEmbeddedIpv4FromIpv6(clean);
  return embeddedV4 ? isLoopbackAddress(embeddedV4) : false;
}

export function isCloudMetadataIp(rawIp: string): boolean {
  const clean = rawIp.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === '169.254.169.254' || clean === '169.254.170.2' || clean === '100.100.100.200') {
    return true;
  }
  const groups = expandIpv6Groups(clean);
  if (
    groups &&
    groups[0] === 0xfd00 &&
    groups[1] === 0x0ec2 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0 &&
    groups[6] === 0 &&
    groups[7] === 0x0254
  ) {
    return true;
  }
  const embeddedV4 = extractEmbeddedIpv4FromIpv6(clean);
  return embeddedV4 ? isCloudMetadataIp(embeddedV4) : false;
}

export function isPrivateOrLinkLocalIp(rawIp: string): boolean {
  const clean = rawIp.replace(/^\[|\]$/g, '').toLowerCase();
  const embeddedV4 = extractEmbeddedIpv4FromIpv6(clean);
  if (embeddedV4) return isPrivateOrLinkLocalIp(embeddedV4);
  const groups = expandIpv6Groups(clean);
  if (groups) {
    const g0 = groups[0] ?? 0;
    const isAllZero = groups.every((g) => g === 0);
    if (isAllZero) return true;
    if (g0 === 0 && groups[7] === 1 && groups.slice(0, 7).every((g) => g === 0)) return true;
    // fe80::/10, fc00::/7, ff00::/8, 64:ff9b::/96
    if ((g0 & 0xffc0) === 0xfe80) return true;
    if ((g0 & 0xfe00) === 0xfc00) return true;
    if ((g0 & 0xff00) === 0xff00) return true;
    if (g0 === 0x0064 && groups[1] === 0xff9b) return true;
    return false;
  }
  const v4 = normalizeIpv4Tuple(clean);
  if (!v4) return false;
  const [a, b] = v4;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

export function isHostAllowlisted(hostname: string, safety: SafetyConfig): boolean {
  const normHost = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  return safety.allowedHosts.some(
    (allowed) =>
      allowed
        .replace(/^\[|\]$/g, '')
        .trim()
        .toLowerCase() === normHost,
  );
}

export function assertUrlSafetyPreFlight(
  rawUrl: string,
  safety: SafetyConfig,
  environment: AllowedEnvironment,
  label = 'target.baseUrl',
): void {
  const safeRawUrl = redactSensitiveText(rawUrl);
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new CliUsageError(`Invalid ${label} "${safeRawUrl}".`);
  }

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new CliUsageError(
      `Unsupported protocol "${parsedUrl.protocol}" in ${label}. Only http: and https: are allowed.`,
    );
  }

  if (parsedUrl.username || parsedUrl.password) {
    throw new CliUsageError(
      `Safety refusal: embedded credentials (URL userinfo) are disallowed in ${label}; configure credentials under "auth" instead.`,
    );
  }

  const hostClean = parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!isHostAllowlisted(hostClean, safety)) {
    throw new CliUsageError(
      `Safety refusal: host "${hostClean}" in ${label} is not in safety.allowedHosts [${safety.allowedHosts.join(', ')}].`,
    );
  }

  // Token/login endpoints are exempt from the name heuristic (an identity provider is
  // commonly a shared production service); the exemption applies both when a policy is
  // validated and when the auth request is dispatched (label "auth.<name>...").
  if (!label.startsWith('auth.') && isProductionHostname(hostClean, safety.nonProductionHosts)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${hostClean}" in ${label} matches production naming pattern. If this host is not production, list it under safety.nonProductionHosts.`,
    );
  }

  const isLoopback = isLoopbackAddress(hostClean);
  if (
    parsedUrl.protocol === 'http:' &&
    !safety.allowHttpInsecure &&
    !(isLoopback && LOOPBACK_ENVIRONMENTS.has(environment))
  ) {
    throw new CliUsageError(
      `Safety refusal: plain HTTP URL "${safeRawUrl}" (${label}) requires HTTPS or explicit "safety.allowHttpInsecure: true" (non-loopback).`,
    );
  }

  if (net.isIP(hostClean) !== 0) {
    if (isCloudMetadataIp(hostClean)) {
      throw new CliUsageError(
        `Safety refusal: cloud metadata IP "${hostClean}" in ${label} is always blocked.`,
      );
    }
    if (
      isPrivateOrLinkLocalIp(hostClean) &&
      !safety.allowPrivateNetworkHosts &&
      !(isLoopback && LOOPBACK_ENVIRONMENTS.has(environment))
    ) {
      throw new CliUsageError(
        `Safety refusal: private/link-local IP "${hostClean}" in ${label} blocked unless "safety.allowPrivateNetworkHosts: true" is declared.`,
      );
    }
    if (
      environment === 'local' &&
      !label.startsWith('auth.') &&
      !isPrivateOrLinkLocalIp(hostClean)
    ) {
      throw new CliUsageError(
        `Safety refusal: target.environment is "local" but ${label} points at public address "${hostClean}". Declare the real environment (dev, test, ci, staging or sandbox).`,
      );
    }
  }
}

function countPollAttempts(poll: { intervalMs: number; timeoutMs: number } | undefined): number {
  if (!poll) {
    return 1;
  }
  return Math.min(200, Math.ceil(poll.timeoutMs / Math.max(1, poll.intervalMs)) + 1);
}

export interface RequestVolumeEstimate {
  total: number;
  perTrial: number;
  trials: number;
  authRequests: number;
  breakdown: string;
}

/**
 * Worst-case number of HTTP requests a run can send. Includes every poll attempt of
 * initialState/finalState/reconcile, the cleanup request, auth token/login requests and,
 * when redirects are followed, the maximum number of redirect hops per request.
 */
export function estimateRequestVolume(policy: RacePolicyDocument): RequestVolumeEstimate {
  const { scenario } = policy;
  const setupReqs = scenario.setup?.length ?? 0;
  const initReqs = scenario.initialState ? countPollAttempts(scenario.initialState.poll) : 0;
  const opReqs = scenario.concurrency.workers * scenario.concurrency.iterationsPerWorker;
  const reconcileReqs = scenario.reconcile ? countPollAttempts(scenario.reconcile.poll) : 0;
  const finalReqs = scenario.finalState ? countPollAttempts(scenario.finalState.poll) : 0;
  const cleanupReqs = scenario.cleanup?.enabled ? 1 : 0;
  const hopFactor = policy.safety.followRedirects === 'never' ? 1 : 1 + MAX_REDIRECT_HOPS;
  const perTrial =
    (setupReqs + initReqs + opReqs + reconcileReqs + finalReqs + cleanupReqs) * hopFactor;
  const authRequests = Object.values(policy.auth).filter(
    (a) => a.type === 'oauth2ClientCredentials' || a.type === 'login',
  ).length;
  const trials = scenario.concurrency.trials;
  const parts = [
    `setup=${String(setupReqs)}`,
    `initialState=${String(initReqs)}`,
    `operations=${String(opReqs)}`,
    `reconcile=${String(reconcileReqs)}`,
    `finalState=${String(finalReqs)}`,
    `cleanup=${String(cleanupReqs)}`,
  ];
  const breakdown = `${String(trials)} trial(s) x (${parts.join(' + ')})${hopFactor > 1 ? ` x ${String(hopFactor)} (redirect hops)` : ''} + auth=${String(authRequests)}`;
  return {
    total: trials * perTrial + authRequests,
    perTrial,
    trials,
    authRequests,
    breakdown,
  };
}

export const MAX_REDIRECT_HOPS = 5;

export function estimateWorstCaseRequests(policy: RacePolicyDocument): number {
  return estimateRequestVolume(policy).total;
}

export function assertPolicySafetyPreFlight(
  policy: RacePolicyDocument,
  options: { allowWrites?: boolean } = {},
): void {
  assertUrlSafetyPreFlight(policy.target.baseUrl, policy.safety, policy.target.environment);

  for (const [authName, authCfg] of Object.entries(policy.auth)) {
    if (authCfg.type === 'oauth2ClientCredentials') {
      assertUrlSafetyPreFlight(
        authCfg.tokenUrl,
        policy.safety,
        policy.target.environment,
        `auth.${authName}.tokenUrl`,
      );
    } else if (authCfg.type === 'login') {
      assertUrlSafetyPreFlight(
        authCfg.url,
        policy.safety,
        policy.target.environment,
        `auth.${authName}.url`,
      );
    }
  }

  if (policy.scenario.concurrency.workers > policy.safety.maxWorkers) {
    throw new CliUsageError(
      `Safety refusal: scenario.concurrency.workers (${String(policy.scenario.concurrency.workers)}) exceeds safety.maxWorkers (${String(policy.safety.maxWorkers)}).`,
    );
  }

  const setupMutating = (policy.scenario.setup ?? []).find((s) => WRITE_METHODS.has(s.method));
  if (setupMutating && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.setup uses mutating method ${setupMutating.method}; pass "--allow-writes" on the CLI to authorize mutations.`,
    );
  }

  const op = policy.scenario.operation;
  if (WRITE_METHODS.has(op.method) && !op.readOnly && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.operation uses mutating method ${op.method}; pass "--allow-writes" on the CLI (set "readOnly: true" only for safe POST queries).`,
    );
  }

  if (policy.scenario.cleanup?.enabled && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.cleanup.enabled=true requires passing "--allow-writes" on the CLI.`,
    );
  }

  const volume = estimateRequestVolume(policy);
  if (volume.total > policy.safety.maxTotalRequests) {
    throw new CliUsageError(
      `Safety refusal: worst-case request volume (${String(volume.total)}) exceeds safety.maxTotalRequests (${String(policy.safety.maxTotalRequests)}). Worst case = ${volume.breakdown}; poll attempts count as ceil(timeoutMs / intervalMs) + 1.`,
    );
  }
}

export async function verifyTargetAddressPreConnect(
  rawUrl: string,
  safety: SafetyConfig,
  environment: AllowedEnvironment,
  lookupAll: DnsLookupAll = defaultDnsLookupAll,
): Promise<VerifiedTargetAddress | null> {
  const url = new URL(rawUrl);
  const hostClean = url.hostname.replace(/^\[|\]$/g, '').toLowerCase();

  if (!isHostAllowlisted(hostClean, safety)) {
    throw new Error(`Target host "${hostClean}" is not in safety.allowedHosts.`);
  }

  const ipVersion = net.isIP(hostClean);
  if (ipVersion !== 0) {
    if (isCloudMetadataIp(hostClean)) {
      throw new Error(`Resolved metadata IP "${hostClean}" is blocked.`);
    }
    if (
      isPrivateOrLinkLocalIp(hostClean) &&
      !safety.allowPrivateNetworkHosts &&
      !(isLoopbackAddress(hostClean) && LOOPBACK_ENVIRONMENTS.has(environment))
    ) {
      throw new Error(`Private/link-local IP "${hostClean}" is disallowed.`);
    }
    return { address: hostClean, family: ipVersion === 6 ? 6 : 4 };
  }

  if (hostClean === 'localhost') {
    if (!LOOPBACK_ENVIRONMENTS.has(environment) && !safety.allowPrivateNetworkHosts) {
      throw new Error('Loopback host "localhost" blocked outside local/test/ci environments.');
    }
    return null;
  }

  const resolved = await lookupAll(hostClean);
  if (resolved.length === 0) {
    throw new Error(`DNS resolution for "${hostClean}" returned no addresses.`);
  }
  for (const record of resolved) {
    if (isCloudMetadataIp(record.address)) {
      throw new Error(`DNS resolution returned blocked metadata IP "${record.address}".`);
    }
    if (
      isPrivateOrLinkLocalIp(record.address) &&
      !safety.allowPrivateNetworkHosts &&
      !(isLoopbackAddress(record.address) && LOOPBACK_ENVIRONMENTS.has(environment))
    ) {
      throw new Error(
        `DNS resolution for "${hostClean}" returned private IP "${record.address}" without allowPrivateNetworkHosts: true.`,
      );
    }
  }
  if (
    environment === 'local' &&
    resolved.some((record) => !isPrivateOrLinkLocalIp(record.address))
  ) {
    throw new Error(
      `target.environment is "local" but "${hostClean}" resolves to a public address; declare the real environment (dev, test, ci, staging or sandbox).`,
    );
  }
  // Every record was validated above, so all of them are pinned: the connection can fall
  // back to another validated address (e.g. IPv4 when IPv6 is unreachable) without a second,
  // unvalidated DNS lookup.
  const all: Array<{ address: string; family: 4 | 6 }> = resolved.map((record) => ({
    address: record.address,
    family: record.family === 6 ? 6 : 4,
  }));
  const first = all[0];
  return first ? { address: first.address, family: first.family, all } : null;
}
