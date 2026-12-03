# API Authorization Regression Tester (`authz-check`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**Configuration-driven CLI, TypeScript library, and GitHub Composite Action for deterministic API authorization regression testing across BOLA, BFLA, tenant isolation, and OpenAPI endpoint coverage.**

`api-authz-regression` (`authz-check`) turns declarative **Actor–Resource–Action** YAML/JSON permission matrices and optional OpenAPI 3.0/3.1 specs into repeatable CI regression gates. It runs strictly against explicitly allowlisted local, CI, or staging environments, disables mutations and production targets by default, prevents SSRF and cross-host auth redirects, and strips tokens before emitting Terminal, JSON, Markdown, or HTML reports.

---

## Why This Exists

Authorization bugs frequently slip past functional happy-path suites during controller refactors, middleware changes, or new feature launches:

- **Broken Object Level Authorization (OWASP API1:2023):** `userB` reads or modifies `userA`'s resource despite valid authentication.
- **Broken Function Level Authorization (OWASP API5:2023):** Standard or anonymous users invoke administrative routes or restricted HTTP methods.
- **Cross-Tenant Leakage:** A tenant administrator or member from `tenant-2` accesses data belonging to `tenant-1`.
- **OpenAPI Drift Without Policy Guardrails:** New API operations ship in OpenAPI without corresponding authorization test rules.
- **Unsafe or Brittle Workarounds:** Manual Burp extensions (`AuthMatrix`, `Autorize`) do not run natively in headless CI without proxy runtimes, while bespoke scripts rarely enforce SSRF, redirect, mutation, and token-redaction safeguards.

## Core Capabilities

- **Declarative Actor–Resource–Action Matrices:** YAML/JSON policies supporting role inheritance (`inherits` with cycle rejection), multi-file `includes`, multi-role rules, object `ownerActor` bindings, multi-tenant namespaces, and deterministic conflict detection.
- **Dynamic Authentication & Stateful Fixtures:** Supports static credentials (`bearer`, `basic`, `apiKey`, `customHeaders`), OAuth2 `client_credentials`, dynamic HTTP `login` (JSON token extraction + `Set-Cookie` capture), and stateful `setup` -> `extract` -> test -> `teardown` resource lifecycles.
- **OpenAPI 3.0 & 3.1 Aware:** Scaffolds starter policies with `authz-check init --openapi`, respects `servers[].url` base paths, resolves safe local sibling `$ref` pointers, validates required parameters, and tracks both endpoint hit coverage and **depth-aware (`allow` + `deny`) coverage**.
- **True Assertion & Trap Detection:** Separates authentication failures (`401`) from authorization denials (`403`/`404`), catches **soft-200 HTML login traps**, checks `Content-Type`, validates JSON fields (`jsonEquals` across all matching array items), and detects forbidden property leaks (`forbiddenResponseFields`, API3 BOPLA).
- **Safe-by-Default Execution:** Mandatory `safety.allowedHosts`, blocks `production` targets, enforces pinned DNS IP resolution against TOCTOU rebinding, blocks IPv4/IPv6 metadata and private IPs, supports custom CA/mTLS (`safety.tls`), enforces same-origin redirect guards, and refuses writes (`POST`/`PUT`/`PATCH`/`DELETE`) without double opt-in (`safety.allowMutations: true` + `--allow-mutations`).
- **Redacted Multi-Format Reporting:** Terminal, versioned JSON (`schemaVersion: "1.0.0"`), PR-friendly Markdown, offline HTML dashboard (`--format html`), and GitHub Action ([action.yml](action.yml)) annotations & sticky PR comments.

## Requirements

- **Node.js:** `>= 22.12.0` (LTS `22.x`, `24.x`, `26.x`)
- **Credentials:** Passed strictly via environment variables (`tokenEnv`, `keyEnv`, `usernameEnv`/`passwordEnv`) — hardcoded secrets in policy YAML are rejected pre-flight.

## Installation (From Source)

```bash
git clone https://github.com/Palonziy/api-authz-regression.git
cd api-authz-regression
npm ci
npm run build
```

Run directly with Node or link globally:

```bash
node dist/cli/bin.js validate --policy ./authz-policy.yaml --openapi ./openapi.yaml
node dist/cli/bin.js run --policy ./authz-policy.yaml --openapi ./openapi.yaml
```

## Example Policy (`authz-policy.yaml`)

```yaml
version: 1

target:
  baseUrl: ${API_BASE_URL}
  environment: staging

safety:
  allowedHosts:
    - staging-api.internal.example
  allowPrivateNetworkHosts: false
  allowHttpInsecure: false
  allowMutations: false
  followRedirects: never
  maxRequests: 250
  concurrency: 4
  timeoutMs: 10000
  rateLimitRps: 20

roles:
  anonymous: {}
  user: {}
  admin:
    inherits: [user]

actors:
  anonymous:
    roles: [anonymous]
    auth:
      type: none
  userA:
    roles: [user]
    tenant: tenant-1
    auth:
      type: bearer
      tokenEnv: USER_A_TOKEN
  userB:
    roles: [user]
    tenant: tenant-1
    auth:
      type: bearer
      tokenEnv: USER_B_TOKEN
  tenant2Admin:
    roles: [admin]
    tenant: tenant-2
    auth:
      type: bearer
      tokenEnv: TENANT2_ADMIN_TOKEN

resources:
  invoiceA:
    operationId: getInvoice
    ownerActor: userA
    tenant: tenant-1
    parameters:
      path:
        invoiceId: ${INVOICE_A_ID}

policies:
  - id: inv-owner-allow
    actors: [userA]
    resources: [invoiceA]
    action: read
    expected: allow
    expectedStatus: [200]
    assertions:
      contentType: application/json
      forbiddenResponseFields: ['$.internalMargin']

  - id: inv-bola-deny
    actors: [userB]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403, 404]

  - id: inv-cross-tenant-admin-deny
    actors: [tenant2Admin]
    resources: [invoiceA]
    action: read
    expected: deny
    expectedStatus: [403, 404]
```

## CLI Usage

```text
authz-check init     [--openapi <spec>] [--output authz-policy.yaml] [--overwrite]
authz-check validate --policy <file> [--openapi <spec>] [--fail-on-uncovered-operations]
authz-check plan     --policy <file> [--openapi <spec>] [--format terminal|json|markdown]
authz-check run      --policy <file> [--openapi <spec>] [--format terminal|json|markdown|html]
```

### Exit Codes

| Code | Meaning                                                                                                                                |
| ---- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `0`  | Success (`validate` / `plan` passed, or `run` passed configured quality gates)                                                         |
| `1`  | Unexpected internal error                                                                                                              |
| `2`  | Authorization regression detected, uncovered OpenAPI routes (`--fail-on-uncovered-operations`), or execution error (`--fail-on-error`) |
| `3`  | CLI usage error, missing env vars, policy conflict/cycle, or safety guardrail refusal                                                  |
| `4`  | Malformed, missing, empty, or oversized policy / OpenAPI input file                                                                    |
| `5`  | Output write error (input self-overwrite guard, existing file without `--overwrite`, dangling symlink)                                 |

## GitHub Actions Integration (`action.yml`)

```yaml
- name: Run API Authorization Regression Gate
  uses: Palonziy/api-authz-regression@v0.1.0
  env:
    API_BASE_URL: http://127.0.0.1:4010
    USER_A_TOKEN: ${{ secrets.TEST_USER_A_TOKEN }}
    USER_B_TOKEN: ${{ secrets.TEST_USER_B_TOKEN }}
    TENANT2_ADMIN_TOKEN: ${{ secrets.TEST_T2_ADMIN_TOKEN }}
    INVOICE_A_ID: inv-1001
  with:
    policy-path: ./security/authz-policy.yaml
    openapi-path: ./openapi.yaml
    fail-on-uncovered-operations: true
    html-output: ./authz-report.html
```

## Documentation

- [Architecture & Module Design](docs/architecture.md)
- [Security & Coordinated Disclosure](SECURITY.md)
- [Contributing Guidelines](CONTRIBUTING.md)

## License

[MIT](LICENSE)
