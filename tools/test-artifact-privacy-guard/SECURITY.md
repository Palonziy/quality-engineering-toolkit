# Security Policy

## Reporting a Vulnerability

Please report security issues privately through GitHub Security Advisories or directly to maintainers before public disclosure.

## Security Guarantees & Design Boundaries

- **Offline-only:** `artifact-guard` includes no HTTP client crates and performs zero outbound network requests. Never sends discovered credentials for remote verification.
- **No `unsafe` code:** Both workspace crates enforce `#![forbid(unsafe_code)]`.
- **Archive defenses:** Enforces strict Zip Slip rejection, compression inflation ratio limits, per-entry and total uncompressed size bounds, entry counts, and recursion depth caps.
- **XXE immunity:** JUnit XML parsing uses streaming `quick-xml`, which does not resolve external entities or expand DTD entity bombs.
- **Output isolation:** `sanitize` never modifies input artifacts in place and writes via `0o600` atomic staging outside input paths.
