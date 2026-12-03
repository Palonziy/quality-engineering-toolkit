import dns from 'node:dns/promises';
import net from 'node:net';
import { CliUsageError } from '../domain/errors.js';
import type {
  AllowedEnvironment,
  AuthzPolicyDocument,
  ResolvedTestCase,
  SafetyConfig,
} from '../domain/types.js';

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const LOOPBACK_ENVIRONMENTS = new Set<AllowedEnvironment>([
  'local',
  'dev',
  'development',
  'test',
  'ci',
]);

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
  if (clean === '169.254.169.254' || clean === 'fd00:ec2::254') {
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
  if (/^(?:fe[89a-f]|fc|fd|64:ff9b:)/i.test(clean)) {
    return true;
  }
  const v4 = normalizeIpv4Tuple(clean);
  if (!v4) return false;
  const [a, b] = v4;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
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
  let parsedUrl: URL;
  try {
    parsedUrl = new URL(rawUrl);
  } catch {
    throw new CliUsageError(`Invalid ${label} "${rawUrl}".`);
  }

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new CliUsageError(
      `Unsupported protocol "${parsedUrl.protocol}" in ${label}. Only http: and https: are allowed.`,
    );
  }

  const hostClean = parsedUrl.hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (!isHostAllowlisted(hostClean, safety)) {
    throw new CliUsageError(
      `Safety refusal: host "${hostClean}" in ${label} is not in safety.allowedHosts [${safety.allowedHosts.join(', ')}].`,
    );
  }

  if (/(?:^|\.)(?:prod|production)(?:\.|$)/i.test(hostClean)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${hostClean}" in ${label} matches production naming pattern.`,
    );
  }

  const isLoopback = isLoopbackAddress(hostClean);
  if (
    parsedUrl.protocol === 'http:' &&
    !safety.allowHttpInsecure &&
    !(isLoopback && LOOPBACK_ENVIRONMENTS.has(environment))
  ) {
    throw new CliUsageError(
      `Safety refusal: plain HTTP URL "${rawUrl}" (${label}) requires HTTPS or explicit "safety.allowHttpInsecure: true" (non-loopback).`,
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

export function assertTargetSafetyPreFlight(
  policy: AuthzPolicyDocument,
  cases: ResolvedTestCase[],
  options: { allowMutations?: boolean } = {},
): void {
  assertUrlSafetyPreFlight(policy.target.baseUrl, policy.safety, policy.target.environment);

  for (const [actorId, actor] of Object.entries(policy.actors)) {
    if (actor.auth.type === 'oauth2ClientCredentials') {
      assertUrlSafetyPreFlight(
        actor.auth.tokenUrl,
        policy.safety,
        policy.target.environment,
        `actors.${actorId}.auth.tokenUrl`,
      );
    } else if (actor.auth.type === 'login') {
      assertUrlSafetyPreFlight(
        actor.auth.url,
        policy.safety,
        policy.target.environment,
        `actors.${actorId}.auth.url`,
      );
    }
  }

  const totalPlannedRequests =
    cases.length + (policy.setup?.length ?? 0) + (policy.teardown?.length ?? 0);
  if (totalPlannedRequests > policy.safety.maxRequests) {
    throw new CliUsageError(
      `Safety refusal: expanded matrix requires ${String(totalPlannedRequests)} requests, exceeding safety.maxRequests (${String(policy.safety.maxRequests)}).`,
    );
  }

  const mutationCases = cases.filter((tc) => WRITE_METHODS.has(tc.method));
  const lifecycleMutations = [...(policy.setup ?? []), ...(policy.teardown ?? [])].filter((s) =>
    WRITE_METHODS.has(s.method ?? 'POST'),
  );
  if (mutationCases.length > 0 || lifecycleMutations.length > 0) {
    if (!policy.safety.allowMutations || !options.allowMutations) {
      const sample = [
        ...mutationCases.slice(0, 2).map((c) => `${c.method} ${c.resolvedPath}`),
        ...lifecycleMutations
          .slice(0, 2)
          .map((s) => `${s.method ?? 'POST'} ${s.path ?? s.operationId ?? s.id}`),
      ].join(', ');
      throw new CliUsageError(
        `Safety refusal: execution includes ${String(mutationCases.length + lifecycleMutations.length)} write/mutation request(s) (${sample}). Both "safety.allowMutations: true" in policy AND "--allow-mutations" CLI flag are required.`,
      );
    }
  }
}

export interface VerifiedTargetAddress {
  address: string;
  family: 4 | 6;
}

export async function verifyTargetAddressPreConnect(
  rawUrl: string,
  safety: SafetyConfig,
  environment: AllowedEnvironment,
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

  const resolved = await dns.lookup(hostClean, { all: true });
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
