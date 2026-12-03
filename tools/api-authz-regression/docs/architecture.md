# Architecture — API Authorization Regression Tester

## Pipeline Overview

```text
authz-policy.yaml (+ env vars) ──► policy-loader (Zod + secret check + no-prod check)
                                         │
openapi.yaml (@scalar/openapi-parser) ───┼──► matrix-builder (role DAG + BOLA/BFLA/tenant rules)
                                         │
                                         ▼
                               safety-guards (allowHosts, TLS, SSRF/DNS, mutation gate)
                                         │
                                         ▼
                        http-executor + auth-provider + assertions
                                         │
                                         ▼
                       report-builder + coverage audit + quality gate
                                         │
                                         ▼
                   Terminal | JSON (v1.0.0) | Markdown | HTML | GitHub Action
```

## Key Design Invariants

1. **Fail-Closed Validation:** Missing environment variables, duplicate/conflicting policy rules, cyclic roles, inline secret literals, production host markers, or unapproved mutation verbs halt execution pre-flight with exit code `3`.
2. **Memory-Only Secret Scope:** `auth-provider.ts` attaches credentials only inside volatile request headers; `ExecutedTestResult` and serialized reports only retain masked reproduction hints referencing `$ENV_VAR`.
3. **SSRF & Redirect Defense:** Hostnames are validated against `safety.allowedHosts` and DNS-resolved IPv4/IPv6 addresses before request dispatch and across any allowlisted redirect hop (`redirect: 'manual'`).
4. **AuthN vs. AuthZ & False-Pass Guards:** Separates `401` (AuthN) from `403`/`404` (AuthZ), flags `text/html` soft-200 login redirects on API endpoints, checks JSON property assertions, and verifies BOLA negative checks are paired with positive owner access baselines.
