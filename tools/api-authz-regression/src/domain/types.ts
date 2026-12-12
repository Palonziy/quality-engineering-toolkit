export const REPORT_SCHEMA_VERSION = '1.1.0';
export const TOOL_NAME = 'api-authz-regression';
export const TOOL_VERSION = '0.1.1';

export type AllowedEnvironment =
  'local' | 'dev' | 'development' | 'test' | 'ci' | 'staging' | 'sandbox';

export type RedirectPolicy = 'never' | 'same-origin-allowlisted';
export type ConflictStrategy = 'fail' | 'deny-overrides';
export type PolicyAction = 'read' | 'create' | 'update' | 'delete';
export type HttpVerb = 'GET' | 'HEAD' | 'OPTIONS' | 'POST' | 'PUT' | 'PATCH' | 'DELETE';
export type ExpectedDecision = 'allow' | 'deny';
export type AuthorizationCategory = 'bola' | 'bfla' | 'cross_tenant' | 'authn' | 'rbac' | 'bopla';

export type FailureType =
  | 'FAIL_BOLA'
  | 'FAIL_BFLA'
  | 'FAIL_CROSS_TENANT'
  | 'FAIL_AUTHN'
  | 'FAIL_UNEXPECTED_ALLOW'
  | 'FAIL_UNEXPECTED_DENY'
  | 'FAIL_UNEXPECTED_STATUS'
  | 'FAIL_SOFT_200_HTML'
  | 'FAIL_FORBIDDEN_FIELD'
  | 'FAIL_ASSERTION'
  | 'ERROR_NETWORK'
  | 'ERROR_TIMEOUT'
  | 'ERROR_RATE_LIMIT'
  | 'ERROR_SAFETY_BLOCKED'
  | 'ERROR_REDIRECT_BLOCKED';

export type ActorAuthConfig =
  | { type: 'none' }
  | { type: 'bearer'; tokenEnv: string }
  | { type: 'basic'; usernameEnv: string; passwordEnv: string }
  | { type: 'apiKey'; keyEnv: string; in: 'header' | 'query'; name: string }
  | { type: 'customHeaders'; headersEnv: Record<string, string> }
  | {
      type: 'oauth2ClientCredentials';
      tokenUrl: string;
      clientIdEnv: string;
      clientSecretEnv: string;
      scope?: string;
      audience?: string;
    }
  | {
      type: 'login';
      url: string;
      method?: HttpVerb;
      headers?: Record<string, string>;
      body?: unknown;
      tokenJsonPath?: string;
      headerName?: string;
      tokenPrefix?: string;
      captureCookies?: boolean;
    };

export interface RoleDefinition {
  description?: string;
  inherits?: string[];
}

export interface ActorDefinition {
  roles: string[];
  tenant?: string;
  scopes?: string[];
  expectInvalidAuth?: boolean;
  auth: ActorAuthConfig;
}

export interface ResourceParameters {
  path?: Record<string, string>;
  query?: Record<string, string>;
  headers?: Record<string, string>;
  body?: unknown;
}

export interface ResourceDefinition {
  operationId?: string;
  method?: HttpVerb;
  path?: string;
  ownerActor?: string;
  tenant?: string;
  sensitivity?: 'public' | 'private' | 'privileged';
  tags?: string[];
  metadata?: Record<string, unknown>;
  parameters?: ResourceParameters;
  /**
   * Query/header/body parameters exactly as written in the policy (with ${VAR} placeholders
   * unresolved). Used for display surfaces (plan output, reproduction hints) so environment
   * values never have to be rendered.
   */
  parameterTemplates?: ResourceParameters;
}

export interface JsonEqualsAssertion {
  path: string;
  value: unknown;
}

export interface PolicyAssertions {
  contentType?: string;
  rejectHtmlOnAllow?: boolean;
  forbiddenResponseFields?: string[];
  jsonEquals?: JsonEqualsAssertion[];
}

export interface PolicyRuleDefinition {
  id: string;
  name?: string;
  actors?: string[];
  roles?: string[];
  resources: string[];
  action: PolicyAction;
  method?: HttpVerb;
  expected: ExpectedDecision;
  expectedStatus: number[];
  category?: AuthorizationCategory;
  metadata?: Record<string, unknown>;
  assertions?: PolicyAssertions;
}

export interface TlsConfig {
  caFile?: string;
  certFile?: string;
  keyFile?: string;
  rejectUnauthorized?: boolean;
}

export interface SafetyConfig {
  allowedHosts: string[];
  allowPrivateNetworkHosts: boolean;
  allowHttpInsecure: boolean;
  allowMutations: boolean;
  followRedirects: RedirectPolicy;
  maxRequests: number;
  concurrency: number;
  timeoutMs: number;
  rateLimitRps?: number;
  maxResponseBytes: number;
  tls?: TlsConfig;
  /** Hosts the policy author asserts are non-production despite a production-looking name. */
  nonProductionHostOverrides?: string[];
}

export interface LifecycleStep {
  id: string;
  actor: string;
  operationId?: string;
  method?: HttpVerb;
  path?: string;
  headers?: Record<string, string>;
  query?: Record<string, string>;
  body?: unknown;
  expectedStatus?: number[];
  extract?: Record<string, string>;
}

export interface TargetConfig {
  baseUrl: string;
  environment: AllowedEnvironment;
}

export interface AuthzPolicyDocument {
  version: 1;
  includes?: string[];
  target: TargetConfig;
  safety: SafetyConfig;
  conflictStrategy: ConflictStrategy;
  roles: Record<string, RoleDefinition>;
  actors: Record<string, ActorDefinition>;
  resources: Record<string, ResourceDefinition>;
  policies: PolicyRuleDefinition[];
  setup?: LifecycleStep[];
  teardown?: LifecycleStep[];
}

export interface OpenApiSecuritySchemeInfo {
  name: string;
  type: string;
  scheme?: string;
  in?: string;
  headerOrQueryName?: string;
}

export interface OpenApiOperationInfo {
  method: HttpVerb;
  pathTemplate: string;
  operationId: string | null;
  tags: string[];
  requiredPathParams: string[];
  requiredQueryParams: string[];
  securityRequirements: Array<Record<string, string[]>>;
  hasExplicitSecurityOverride: boolean;
  allowsAnonymous: boolean;
}

export interface OpenApiOperationIndex {
  specVersion: string;
  title: string | null;
  serverBasePath?: string | null;
  schemes: Record<string, OpenApiSecuritySchemeInfo>;
  operations: OpenApiOperationInfo[];
  byOperationId: Map<string, OpenApiOperationInfo>;
  byMethodPath: Map<string, OpenApiOperationInfo>;
  warnings: string[];
}

export interface ResolvedTestCase {
  caseId: string;
  policyId: string;
  policyName: string;
  ruleOrigin: 'actor' | 'role';
  actorId: string;
  actorRoles: string[];
  actorTenant: string | null;
  actorScopes: string[];
  expectInvalidAuth: boolean;
  authConfig: ActorAuthConfig;
  resourceId: string;
  resourceOwnerActor: string | null;
  resourceTenant: string | null;
  action: PolicyAction;
  method: HttpVerb;
  pathTemplate: string;
  resolvedPath: string;
  fullUrl: string;
  queryParams: Record<string, string>;
  extraHeaders: Record<string, string>;
  requestBody?: unknown;
  /** Placeholder (unresolved) forms used only for display; never sent on the wire. */
  templateQueryParams?: Record<string, string>;
  templateHeaders?: Record<string, string>;
  templateBody?: unknown;
  operationId: string | null;
  expectedDecision: ExpectedDecision;
  expectedStatus: number[];
  inferredCategory: AuthorizationCategory;
  assertions: PolicyAssertions;
}

export interface RedirectHop {
  /** Status code of the redirect response. */
  status: number;
  /** Same-origin path the redirect pointed at (query values redacted). */
  location: string;
}

export interface ExecutedTestResult {
  caseId: string;
  policyId: string;
  policyName: string;
  actorId: string;
  actorRoles: string[];
  actorTenant: string | null;
  resourceId: string;
  method: string;
  resolvedPath: string;
  operationId: string | null;
  expectedDecision: ExpectedDecision;
  expectedStatus: number[];
  inferredCategory: AuthorizationCategory;
  verdict: 'pass' | 'fail' | 'error';
  failureType: FailureType | null;
  owaspCategory: string | null;
  actualStatus: number | null;
  actualContentType: string | null;
  latencyMs: number | null;
  reason: string;
  reproductionHint: string;
  responseTruncated: boolean;
  /** Status of the first response, before any redirect was followed (schema 1.1.0). */
  initialStatus?: number | null;
  /** Redirect hops that were followed, in order (schema 1.1.0). Absent when none. */
  redirectChain?: RedirectHop[];
  /** True when the request was retried once after re-authenticating the actor (schema 1.1.0). */
  reauthenticated?: boolean;
}

export interface UncoveredOperationEntry {
  method: HttpVerb;
  pathTemplate: string;
  operationId: string | null;
  securitySchemes: string[];
  tags: string[];
}

export interface AuthzMetrics {
  plannedCases: number;
  executedCases: number;
  passedCases: number;
  failedCases: number;
  errorCases: number;
  passRatePercent: number;
  bolaFailures: number;
  bflaFailures: number;
  crossTenantFailures: number;
  authnFailures: number;
  assertionFailures: number;
  openApiOperationsTotal: number | null;
  openApiOperationsCovered: number | null;
  openApiCoveragePercent: number | null;
  openApiDepthCoveredOperations?: number | null;
  openApiDepthCoveragePercent?: number | null;
  openApiShallowOperations?: number | null;
  durationMs: number;
}

export interface QualityGateConfig {
  failOnRegression: boolean;
  failOnUncoveredOperations: boolean;
  failOnError: boolean;
}

export interface QualityGateCheck {
  rule: string;
  passed: boolean;
  actual: number | boolean;
  threshold: number | boolean;
  message: string;
}

export interface QualityGateResult {
  configured: boolean;
  passed: boolean;
  checks: QualityGateCheck[];
}

export interface AuthzRegressionReport {
  schemaVersion: string;
  tool: {
    name: typeof TOOL_NAME;
    version: string;
  };
  target: {
    baseUrl: string;
    environment: AllowedEnvironment;
    openApiSpecVersion: string | null;
    mutationsEnabled: boolean;
  };
  metrics: AuthzMetrics;
  failuresByCategory: Record<string, number>;
  results: ExecutedTestResult[];
  uncoveredOperations: UncoveredOperationEntry[];
  warnings: string[];
  qualityGate: QualityGateResult;
}
