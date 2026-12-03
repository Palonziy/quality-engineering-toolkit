# Security Policy

## Scope & Safe Execution Boundaries

`api-authz-regression` (`authz-check`) sends HTTP requests only to explicitly allowlisted non-production hosts defined in user configuration. It is designed strictly for authorized development, staging, and ephemeral CI environments.

- Credentials are read strictly from environment variables (`tokenEnv`, `keyEnv`, `usernameEnv`, `passwordEnv`) and never written into logs or reports.
- Literal token/JWT strings in policy YAML are rejected pre-flight.
- TLS certificate verification remains enabled by default.
- HTTP `3xx` redirects do not follow across unapproved hosts or leak `Authorization` headers across origins.
- Cloud metadata IPs (`169.254.169.254`, `fd00:ec2::254`) are blocked pre-connect.
- Automated redaction of response bodies/errors is conservative best-effort; teams should inspect generated artifacts before sharing outside private CI channels.

## Reporting Vulnerabilities

If you discover a security vulnerability in `authz-check` (such as SSRF bypass, secret leakage, unsafe file writes, or command/HTML injection), please open a private security advisory on GitHub rather than posting exploit payloads publicly.
