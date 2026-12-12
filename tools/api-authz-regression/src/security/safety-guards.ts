import dns from 'node:dns/promises';
import net from 'node:net';
import { CliUsageError } from '../domain/errors.js';
import type {
  AllowedEnvironment,
  AuthzPolicyDocument,
  ResolvedTestCase,
  SafetyConfig,
} from '../domain/types.js';
import { stripUrlCredentials } from './redaction.js';

const WRITE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const LOOPBACK_ENVIRONMENTS = new Set<AllowedEnvironment>([
  'local',
  'dev',
  'development',
  'test',
  'ci',
]);

/** Instance-metadata / credential endpoints that are never a legitimate test target. */
const METADATA_IPV4 = new Set([
  '169.254.169.254', // AWS / GCP / Azure / OpenStack / DigitalOcean IMDS
  '169.254.170.2', // AWS ECS task credentials
  '169.254.170.23', // AWS EKS pod identity
  '100.100.100.200', // Alibaba Cloud
  '192.0.0.192', // Oracle Cloud
  '168.63.129.16', // Azure WireServer
]);
const METADATA_IPV6_GROUPS = [
  [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], // AWS IMDS IPv6
  [0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254], // GCP metadata IPv6
];
const METADATA_HOSTNAMES = new Set([
  'metadata',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  'instance-data.ec2.internal',
  'metadata.azure.internal',
]);

const PRODUCTION_TOKENS = new Set(['prod', 'production', 'prd', 'live']);
const NEGATING_TOKENS = new Set(['non', 'pre', 'not', 'no']);

function cleanHost(rawHostOrIp: string): string {
  return rawHostOrIp
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/%.*$/, '')
    .toLowerCase();
}

function normalizeIpv4Tuple(ip: string): [number, number, number, number] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  if (parts.some((p) => !/^\d{1,3}$/.test(p))) return null;
  const nums = parts.map((p) => Number(p));
  if (nums.some((n) => n > 255)) return null;
  return [nums[0] ?? 0, nums[1] ?? 0, nums[2] ?? 0, nums[3] ?? 0];
}

/** Expands any textual IPv6 form (compressed, embedded dotted IPv4) to eight 16-bit groups. */
function expandIpv6(clean: string): number[] | null {
  if (!net.isIPv6(clean)) return null;
  let text = clean;
  const lastColon = text.lastIndexOf(':');
  const tail = text.slice(lastColon + 1);
  if (tail.includes('.')) {
    const v4 = normalizeIpv4Tuple(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }
  const halves = text.split('::');
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] =>
    side === '' ? [] : side.split(':').map((g) => Number.parseInt(g, 16));
  const head = parseSide(halves[0] ?? '');
  const rest = halves.length === 2 ? parseSide(halves[1] ?? '') : [];
  const fill = halves.length === 2 ? 8 - head.length - rest.length : 0;
  if (fill < 0) return null;
  const groups = [...head, ...new Array<number>(fill).fill(0), ...rest];
  if (groups.length !== 8 || groups.some((g) => !Number.isInteger(g) || g < 0 || g > 0xffff)) {
    return null;
  }
  return groups;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${String((hi >> 8) & 0xff)}.${String(hi & 0xff)}.${String((lo >> 8) & 0xff)}.${String(lo & 0xff)}`;
}

/**
 * Returns the IPv4 address embedded in a transition-mechanism IPv6 address (IPv4-mapped,
 * IPv4-compatible, IPv4-translated, NAT64 well-known prefix, 6to4), or null.
 */
function embeddedIpv4(groups: number[]): string | null {
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;
  const firstFourZero = g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0;
  if (firstFourZero && g4 === 0 && g5 === 0xffff) return groupsToIpv4(g6, g7); // ::ffff:a.b.c.d
  if (firstFourZero && g4 === 0xffff && g5 === 0) return groupsToIpv4(g6, g7); // ::ffff:0:a.b.c.d
  if (firstFourZero && g4 === 0 && g5 === 0 && (g6 !== 0 || g7 > 1)) return groupsToIpv4(g6, g7); // ::a.b.c.d
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return groupsToIpv4(g6, g7); // 64:ff9b::/96
  }
  if (g0 === 0x2002) return groupsToIpv4(g1, g2); // 6to4
  return null;
}

function isLoopbackIpv4(v4: [number, number, number, number]): boolean {
  return v4[0] === 127;
}

function isNonPublicIpv4(v4: [number, number, number, number]): boolean {
  const [a, b, c] = v4;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF protocol / TEST-NET-1
  if (a === 192 && b === 88 && c === 99) return true; // 6to4 relay anycast
  if (a === 198 && (b === 18 || b === 19)) return true; // benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  return false;
}

export function isLoopbackAddress(rawHostOrIp: string): boolean {
  const clean = cleanHost(rawHostOrIp);
  if (clean === 'localhost' || clean.endsWith('.localhost')) {
    return true;
  }
  const v4 = normalizeIpv4Tuple(clean);
  if (v4) return isLoopbackIpv4(v4);
  const groups = expandIpv6(clean);
  if (!groups) return false;
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true;
  const inner = embeddedIpv4(groups);
  const innerTuple = inner ? normalizeIpv4Tuple(inner) : null;
  return innerTuple ? isLoopbackIpv4(innerTuple) : false;
}

export function isCloudMetadataIp(rawIp: string): boolean {
  const clean = cleanHost(rawIp);
  if (METADATA_IPV4.has(clean)) return true;
  const groups = expandIpv6(clean);
  if (!groups) return false;
  if (METADATA_IPV6_GROUPS.some((meta) => meta.every((g, i) => g === groups[i]))) return true;
  const inner = embeddedIpv4(groups);
  return inner !== null && METADATA_IPV4.has(inner);
}

export function isCloudMetadataHostname(rawHost: string): boolean {
  return METADATA_HOSTNAMES.has(cleanHost(rawHost).replace(/\.$/, ''));
}

export function isPrivateOrLinkLocalIp(rawIp: string): boolean {
  const clean = cleanHost(rawIp);
  const v4 = normalizeIpv4Tuple(clean);
  if (v4) return isNonPublicIpv4(v4);
  const groups = expandIpv6(clean);
  if (!groups) return false;
  const [g0 = 0, g1 = 0, g2 = 0] = groups;
  if (groups.every((g) => g === 0)) return true; // ::
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true; // ::1
  const inner = embeddedIpv4(groups);
  if (inner) {
    const innerTuple = normalizeIpv4Tuple(inner);
    // Transition addresses are judged by the IPv4 address they actually reach.
    return innerTuple ? isNonPublicIpv4(innerTuple) : true;
  }
  if (g0 === 0x64 && g1 === 0xff9b) return true; // NAT64 local-use 64:ff9b:1::/48 and friends
  if ((g0 & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((g0 & 0xffc0) === 0xfec0) return true; // deprecated site-local fec0::/10
  if ((g0 & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
  if ((g0 & 0xff00) === 0xff00) return true; // multicast ff00::/8
  if (g0 === 0x2001 && g1 === 0x0db8) return true; // documentation
  if (g0 === 0x2001 && g1 === 0 && g2 === 0) return true; // Teredo 2001::/32
  return false;
}

/**
 * Heuristic only: flags hostnames carrying a production marker (`prod`, `production`, `prd`,
 * `live`) as a whole DNS label or as a `-`/`_` separated token (api-prod.example.com,
 * prod-api.example.com), unless negated (non-prod, pre-prod). A production host without such a
 * marker cannot be recognised; `safety.allowedHosts` remains the real control.
 */
export function looksLikeProductionHostname(rawHost: string): boolean {
  const host = cleanHost(rawHost);
  if (net.isIP(host) !== 0) return false;
  for (const label of host.split('.')) {
    const tokens = label.split(/[-_]/).filter(Boolean);
    for (let i = 0; i < tokens.length; i += 1) {
      const token = tokens[i] ?? '';
      if (PRODUCTION_TOKENS.has(token) && !NEGATING_TOKENS.has(tokens[i - 1] ?? '')) {
        return true;
      }
    }
  }
  return false;
}

function normalizeAllowlistEntry(entry: string): string {
  return entry
    .trim()
    .replace(/^\[|\]$/g, '')
    .toLowerCase();
}

export function isHostAllowlisted(hostname: string, safety: SafetyConfig): boolean {
  const normHost = normalizeAllowlistEntry(hostname);
  return safety.allowedHosts.some((allowed) => normalizeAllowlistEntry(allowed) === normHost);
}

function isProductionNameOverridden(host: string, safety: SafetyConfig): boolean {
  return (safety.nonProductionHostOverrides ?? []).some(
    (entry) => normalizeAllowlistEntry(entry) === host,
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
    throw new CliUsageError(`Invalid ${label} "${stripUrlCredentials(rawUrl)}".`);
  }
  const displayUrl = stripUrlCredentials(rawUrl);

  if (parsedUrl.protocol !== 'https:' && parsedUrl.protocol !== 'http:') {
    throw new CliUsageError(
      `Unsupported protocol "${parsedUrl.protocol}" in ${label}. Only http: and https: are allowed.`,
    );
  }

  if (parsedUrl.username !== '' || parsedUrl.password !== '') {
    throw new CliUsageError(
      `Safety refusal: ${label} must not embed credentials (user:password@host). Remove the userinfo and configure the credentials as actor auth (e.g. type: basic with usernameEnv/passwordEnv).`,
    );
  }

  const hostClean = cleanHost(parsedUrl.hostname);
  if (!isHostAllowlisted(hostClean, safety)) {
    throw new CliUsageError(
      `Safety refusal: host "${hostClean}" in ${label} is not in safety.allowedHosts [${safety.allowedHosts.join(', ')}].`,
    );
  }

  if (looksLikeProductionHostname(hostClean) && !isProductionNameOverridden(hostClean, safety)) {
    throw new CliUsageError(
      `Safety refusal: hostname "${hostClean}" in ${label} matches production naming pattern. If this host is genuinely non-production, list it under "safety.nonProductionHostOverrides".`,
    );
  }

  if (isCloudMetadataHostname(hostClean)) {
    throw new CliUsageError(
      `Safety refusal: cloud metadata hostname "${hostClean}" in ${label} is always blocked.`,
    );
  }

  const isLoopback = isLoopbackAddress(hostClean);
  const loopbackPermitted = isLoopback && LOOPBACK_ENVIRONMENTS.has(environment);
  if (parsedUrl.protocol === 'http:' && !safety.allowHttpInsecure && !loopbackPermitted) {
    throw new CliUsageError(
      `Safety refusal: plain HTTP URL "${displayUrl}" (${label}) requires HTTPS or explicit "safety.allowHttpInsecure: true" (non-loopback).`,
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
      !loopbackPermitted
    ) {
      throw new CliUsageError(
        `Safety refusal: private/link-local IP "${hostClean}" in ${label} blocked unless "safety.allowPrivateNetworkHosts: true" is declared.`,
      );
    }
  } else if (isLoopback && !loopbackPermitted && !safety.allowPrivateNetworkHosts) {
    throw new CliUsageError(
      `Safety refusal: loopback host "${hostClean}" in ${label} is only allowed for target.environment local/dev/development/test/ci, or with "safety.allowPrivateNetworkHosts: true".`,
    );
  }
}

export function assertTargetSafetyPreFlight(
  policy: AuthzPolicyDocument,
  cases: ResolvedTestCase[],
  options: { allowMutations?: boolean; cliFlagAvailable?: boolean } = {},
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
  const lifecycleMutations = [
    ...(policy.setup ?? []).map((s) => ({ step: s, fallback: 'POST' })),
    ...(policy.teardown ?? []).map((s) => ({ step: s, fallback: 'DELETE' })),
  ].filter(({ step, fallback }) => WRITE_METHODS.has(step.method ?? fallback));
  if (mutationCases.length > 0 || lifecycleMutations.length > 0) {
    if (!policy.safety.allowMutations || !options.allowMutations) {
      const sample = [
        ...mutationCases.slice(0, 2).map((c) => `${c.method} ${c.resolvedPath}`),
        ...lifecycleMutations
          .slice(0, 2)
          .map(
            ({ step, fallback }) =>
              `${step.method ?? fallback} ${step.path ?? step.operationId ?? step.id}`,
          ),
      ].join(', ');
      const remedy =
        options.cliFlagAvailable === false
          ? '"safety.allowMutations: true" is required in the policy (and "--allow-mutations" when running).'
          : 'Both "safety.allowMutations: true" in policy AND "--allow-mutations" CLI flag are required.';
      throw new CliUsageError(
        `Safety refusal: execution includes ${String(mutationCases.length + lifecycleMutations.length)} write/mutation request(s) (${sample}). ${remedy}`,
      );
    }
  }
}

const PROXY_ENV_NAMES = [
  'HTTP_PROXY',
  'HTTPS_PROXY',
  'ALL_PROXY',
  'http_proxy',
  'https_proxy',
  'all_proxy',
  'NODE_USE_ENV_PROXY',
];

/**
 * Non-fatal conditions that weaken the safety posture of a run. They are surfaced as report
 * warnings so that they are visible in CI output and artifacts.
 */
export function collectSafetyWarnings(
  policy: AuthzPolicyDocument,
  env: Record<string, string | undefined> = process.env,
): string[] {
  const warnings: string[] = [];
  if (policy.safety.tls?.rejectUnauthorized === false) {
    warnings.push(
      'TLS certificate verification is DISABLED (safety.tls.rejectUnauthorized: false): credentials are sent to a server whose identity is not verified.',
    );
  }
  if (env['NODE_TLS_REJECT_UNAUTHORIZED'] === '0') {
    warnings.push(
      'NODE_TLS_REJECT_UNAUTHORIZED=0 is set: TLS certificate verification is disabled process-wide.',
    );
  }
  const proxyVars = Array.from(new Set(PROXY_ENV_NAMES.filter((name) => Boolean(env[name]))));
  if (proxyVars.length > 0) {
    warnings.push(
      `Proxy environment variable(s) ${proxyVars.join(', ')} are set but ignored: authz-check always connects directly to the verified, allowlisted address so the SSRF and DNS-pinning guards cannot be bypassed. Targets reachable only through a proxy are not supported.`,
    );
  }
  if ((policy.safety.nonProductionHostOverrides ?? []).length > 0) {
    warnings.push(
      `Production-name heuristic overridden for host(s): ${(policy.safety.nonProductionHostOverrides ?? []).join(', ')} (safety.nonProductionHostOverrides).`,
    );
  }
  return warnings;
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
  const hostClean = cleanHost(url.hostname);

  if (url.username !== '' || url.password !== '') {
    throw new Error('URL credentials (userinfo) are not allowed.');
  }
  if (!isHostAllowlisted(hostClean, safety)) {
    throw new Error(`Target host "${hostClean}" is not in safety.allowedHosts.`);
  }
  if (isCloudMetadataHostname(hostClean)) {
    throw new Error(`Cloud metadata hostname "${hostClean}" is blocked.`);
  }
  const loopbackEnv = LOOPBACK_ENVIRONMENTS.has(environment);

  const ipVersion = net.isIP(hostClean);
  if (ipVersion !== 0) {
    if (isCloudMetadataIp(hostClean)) {
      throw new Error(`Resolved metadata IP "${hostClean}" is blocked.`);
    }
    if (
      isPrivateOrLinkLocalIp(hostClean) &&
      !safety.allowPrivateNetworkHosts &&
      !(isLoopbackAddress(hostClean) && loopbackEnv)
    ) {
      throw new Error(`Private/link-local IP "${hostClean}" is disallowed.`);
    }
    return { address: hostClean, family: ipVersion === 6 ? 6 : 4 };
  }

  if (hostClean === 'localhost') {
    if (!loopbackEnv && !safety.allowPrivateNetworkHosts) {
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
      !(isLoopbackAddress(record.address) && loopbackEnv)
    ) {
      throw new Error(
        `DNS resolution for "${hostClean}" returned private IP "${record.address}" without allowPrivateNetworkHosts: true.`,
      );
    }
  }
  const first = resolved[0];
  return first ? { address: first.address, family: first.family === 6 ? 6 : 4 } : null;
}
