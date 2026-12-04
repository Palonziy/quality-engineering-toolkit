# Security Policy

## Scope & Safeguards

`api-consistency-probe` executes user-configured HTTP requests strictly against explicitly allowlisted local, CI, or non-production staging targets. By design:

- Write triggers (`POST`/`PUT`/`PATCH`/`DELETE`) are disabled by default and require double opt-in (`scenario.write.enabled: true` and `--allow-writes`), with zero automatic write retries.
- Production environments and hostnames matching `prod`/`production` are blocked pre-flight.
- SSRF protections block metadata/private IPs (including IPv4-mapped IPv6 hex addresses) and pin DNS-resolved IPs directly to sockets.
- Cross-origin redirects are rejected, and conservative secret redaction strips tokens/credentials from reports. Automated redaction is best-effort rather than exhaustive.

## Reporting a Vulnerability

Please report security issues privately via GitHub Security Advisories on `Palonziy/quality-engineering-toolkit` rather than opening a public issue.
