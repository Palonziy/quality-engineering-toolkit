# Changelog

## 0.1.0

- Initial release of `api-authz-regression` (`authz-check`).
- Declarative YAML/JSON Actor-Resource-Action authorization policy engine with acyclic role inheritance (`inherits`), multi-role evaluation, explicit override rules, and strict duplicate/conflict validation.
- OpenAPI 3.0 & 3.1 parser (`@scalar/openapi-parser`, external `$ref` disabled offline) supporting `operationId` mapping, required parameter checks, `security` overrides, and uncovered-operation detection (`--fail-on-uncovered-operations`).
- Safe-by-default HTTP execution kernel enforcing explicit `allowedHosts`, blocking production markers, verifying TLS, preventing metadata/private-IP SSRF and cross-host credential redirects, limiting concurrency/rate/response size, and requiring double opt-in for write operations (`POST/PUT/PATCH/DELETE`).
- Semantic AuthN vs. AuthZ assertions supporting BOLA (API1:2023), BFLA (API5:2023), cross-tenant isolation, soft-200 HTML login traps, `forbiddenResponseFields` (API3:2023 BOPLA), and JSON equality checks.
- Terminal, JSON (`schemaVersion: "1.0.0"`), Markdown, and self-contained offline HTML reports plus GitHub Composite Action (`action.yml`).
