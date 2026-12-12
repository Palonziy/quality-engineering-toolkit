import dns from 'node:dns/promises';
import net from 'node:net';
import { CliUsageError } from '../domain/errors.js';
import type {
  AllowedEnvironment,
  ConsistencyPolicyDocument,
  SafetyConfig,
} from '../domain/types.js';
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
}

/** Resolver used for DNS pinning; injectable so tests never touch the system resolver. */
export type HostLookupFn = (
  hostname: string,
) => Promise<Array<{ address: string; family: number }>>;

export type AddressVerifier = (rawUrl: string) => Promise<VerifiedTargetAddress | null>;

const PRODUCTION_HOST_TOKENS = new Set(['prod', 'production', 'prd', 'live']);
const NON_PRODUCTION_QUALIFIERS = new Set(['non', 'pre', 'not', 'no']);

/**
 * Heuristic: does a hostname advertise itself as production?
 *
 * Every DNS label is split on "-" and "_"; a token equal to prod / production / prd / live
 * (optionally followed by digits, e.g. "prod2") marks the host as production unless the token
 * right before it is a negating qualifier ("non-prod", "pre-prod"). Tokens that merely contain
 * the letters ("product", "nonprod", "preprod") do not match. IP literals never match.
 *
 * This is a naming heuristic, not proof: a production host with a neutral name is not detected,
 * which is why the host allowlist and target.environment remain the primary controls.
 */
export function looksLikeProductionHostname(rawHostname: string): boolean {
  const host = rawHostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (net.isIP(host) !== 0) return false;
  for (const label of host.split('.')) {
    const tokens = label.split(/[-_]/).filter(Boolean);
    for (let i = 0; i < tokens.length; i += 1) {
      const base = (tokens[i] ?? '').replace(/\d+$/, '');
      if (!PRODUCTION_HOST_TOKENS.has(base)) continue;
      if (i > 0 && NON_PRODUCTION_QUALIFIERS.has(tokens[i - 1] ?? '')) continue;
      return true;
    }
  }
  return false;
}

/** True for environment names that denote production ("prod", "production-eu", "prd", "live"). */
export function looksLikeProductionEnvironment(rawEnv: string): boolean {
  return /^(?:prod|production|prd|live)(?:[-_.\d].*)?$/.test(rawEnv.trim().toLowerCase());
}

/**
 * Validates a user-supplied environment name. Production-looking names are always refused and
 * anything outside the allowlist is rejected, so a typo can never silently relax loopback rules.
 */
export function parseTargetEnvironment(
  rawEnv: string,
  label = 'target.environment',
): AllowedEnvironment {
  const envLower = rawEnv.trim().toLowerCase();
  if (looksLikeProductionEnvironment(envLower)) {
    throw new CliUsageError(
      `Safety refusal: ${label}="${rawEnv}" looks like production. api-consistency-probe refuses to run against production environments.`,
    );
  }
  const match = AllowedEnvironmentValues.find((v) => v === envLower);
  if (!match) {
    throw new CliUsageError(
      `Invalid ${label} "${rawEnv}". Allowed environments: ${AllowedEnvironmentValues.join(', ')}.`,
    );
  }
  return match;
}

function normalizeIpv4Tuple(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
}

function extractIpv4FromMappedIpv6(clean: string): string | null {
  const mappedPrefixMatch = /^(?:::ffff:|(?:0{1,4}:){5}ffff:)(.+)$/i.exec(clean);
  if (!mappedPrefixMatch || !mappedPrefixMatch[1]) {
    return null;
  }
  const rest = mappedPrefixMatch[1];
  if (normalizeIpv4Tuple(rest)) {
    return rest;
  }
  const hexParts = rest.split(':');
  if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/i.test(p))) {
    const hi = Number.parseInt(hexParts[0] ?? '0', 16);
    const lo = Number.parseInt(hexParts[1] ?? '0', 16);
    return `${String((hi >> 8) & 0xff)}.${String(hi & 0xff)}.${String((lo >> 8) & 0xff)}.${String(lo & 0xff)}`;
  }
  return null;
}

export function isLoopbackAddress(rawHostOrIp: string): boolean {
  const clean = rawHostOrIp.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === 'localhost' || clean === '::1') {
    return true;
  }
  const v4 = normalizeIpv4Tuple(clean);
  if (v4 && v4[0] === 127) {
    return true;
  }
  const mappedV4 = extractIpv4FromMappedIpv6(clean);
  if (mappedV4) {
    return isLoopbackAddress(mappedV4);
  }
  return false;
}

export function isCloudMetadataIp(rawIp: string): boolean {
  const clean = rawIp.replace(/^\[|\]$/g, '').toLowerCase();
  if (clean === '169.254.169.254' || clean === '100.100.100.200' || clean === 'fd00:ec2::254') {
    return true;
  }
  const mappedV4 = extractIpv4FromMappedIpv6(clean);
  if (mappedV4) {
    return isCloudMetadataIp(mappedV4);
  }
  return false;
}

export function isPrivateOrLinkLocalIp(rawIp: string): boolean {
  const clean = rawIp.replace(/^\[|\]$/g, '').toLowerCase();
  const mappedV4 = extractIpv4FromMappedIpv6(clean);
  if (mappedV4) {
    return isPrivateOrLinkLocalIp(mappedV4);
  }
  if (clean.startsWith('::ffff:') || /^(?:0{1,4}:){5}ffff:/i.test(clean)) {
    return true;
  }
  if (clean === '::' || clean === '::1') {
    return true;
  }
  if (/^(?:fe[89a-f]|fc|fd|ff[0-9a-f]{0,2}:|64:ff9b:)/i.test(clean)) {
    return true;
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

  if (
    !label.startsWith('auth.') &&
    !safety.allowProductionLikeHostnames &&
    looksLikeProductionHostname(hostClean)
  ) {
    throw new CliUsageError(
      `Safety refusal: hostname "${hostClean}" in ${label} matches production naming pattern. If this host is not production, set "safety.allowProductionLikeHostnames: true".`,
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
  }
}

export function estimateWorstCaseRequests(policy: ConsistencyPolicyDocument): number {
  const { scenario } = policy;
  const setupReqs = scenario.setup?.length ?? 0;
  const writeReqs = scenario.write?.enabled ? 1 : 0;
  const cleanupReqs = scenario.cleanup?.enabled ? 1 : 0;
  const redirectMultiplier = policy.safety.followRedirects === 'never' ? 1 : 4;
  let perSampleProbeReqs = 0;
  for (const probe of scenario.probes) {
    const minInterval = Math.max(1, probe.consistency.pollIntervalMs);
    const maxPolls = Math.ceil(probe.consistency.overallTimeoutMs / minInterval) + 1;
    perSampleProbeReqs += (maxPolls + probe.consistency.stabilityWindowChecks) * redirectMultiplier;
  }
  return scenario.samples * (setupReqs + writeReqs + perSampleProbeReqs + cleanupReqs);
}

export function assertPolicySafetyPreFlight(
  policy: ConsistencyPolicyDocument,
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

  const setupMutating = (policy.scenario.setup ?? []).find((s) => WRITE_METHODS.has(s.method));
  if (setupMutating && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.setup step uses mutating method ${setupMutating.method}; pass "--allow-writes" on the CLI to authorize setup mutations.`,
    );
  }

  const writeCfg = policy.scenario.write;
  if (writeCfg && writeCfg.enabled && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.write.enabled=true requires passing "--allow-writes" on the CLI (double opt-in write safeguard).`,
    );
  }
  if (!writeCfg?.enabled && policy.scenario.cleanup?.enabled && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: scenario.cleanup.enabled=true requires passing "--allow-writes" on the CLI.`,
    );
  }

  const probeWriteMethods = policy.scenario.probes.filter(
    (p) => WRITE_METHODS.has(p.method) && !p.readOnly,
  );
  if (probeWriteMethods.length > 0 && !options.allowWrites) {
    throw new CliUsageError(
      `Safety refusal: probe "${probeWriteMethods[0]?.name ?? ''}" uses mutating method ${probeWriteMethods[0]?.method ?? ''} (set "readOnly: true" for safe POST queries like GraphQL, or pass "--allow-writes" to authorize mutations).`,
    );
  }

  const worstCase = estimateWorstCaseRequests(policy);
  if (worstCase > policy.safety.maxTotalRequests) {
    throw new CliUsageError(
      `Safety refusal: worst-case request volume (${String(worstCase)} = ${String(policy.scenario.samples)} samples x probe budgets) exceeds safety.maxTotalRequests (${String(policy.safety.maxTotalRequests)}). Increase safety.maxTotalRequests or adjust samples/pollIntervalMs.`,
    );
  }
}

const systemHostLookup: HostLookupFn = (hostname) => dns.lookup(hostname, { all: true });

export async function verifyTargetAddressPreConnect(
  rawUrl: string,
  safety: SafetyConfig,
  environment: AllowedEnvironment,
  lookupFn: HostLookupFn = systemHostLookup,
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

  const resolved = await lookupFn(hostClean);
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
  const first = resolved[0];
  return first ? { address: first.address, family: first.family === 6 ? 6 : 4 } : null;
}

/**
 * Wraps verifyTargetAddressPreConnect with a short per-host cache. Polling the same host every
 * few milliseconds would otherwise put a DNS lookup inside every timed read; the verified address
 * stays pinned for `ttlMs`, after which it is resolved and checked again.
 */
export function createCachedAddressVerifier(
  safety: SafetyConfig,
  environment: AllowedEnvironment,
  options: { ttlMs?: number; lookup?: HostLookupFn } = {},
): AddressVerifier {
  const ttlNs = BigInt(Math.max(0, Math.round(options.ttlMs ?? 5000))) * 1_000_000n;
  const cache = new Map<string, { expiresAtNs: bigint; value: VerifiedTargetAddress | null }>();
  return async (rawUrl: string) => {
    const key = new URL(rawUrl).host.toLowerCase();
    const now = process.hrtime.bigint();
    const hit = cache.get(key);
    if (hit && now < hit.expiresAtNs) return hit.value;
    const value = await verifyTargetAddressPreConnect(rawUrl, safety, environment, options.lookup);
    cache.set(key, { expiresAtNs: now + ttlNs, value });
    return value;
  };
}
