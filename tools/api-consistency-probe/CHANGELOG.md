# Changelog

## 0.1.0

- Initial release of `api-consistency-probe` (`consistency-probe`).
- Multi-surface deadline-bounded read-after-write consistency probing with monotonic timing (`process.hrtime.bigint()`).
- Two-tier SLO (`maxStalenessMs`) vs observation cutoff (`overallTimeoutMs`), response classification, monotonicity (`version`/`ETag`/`updatedAt`) regression detection, and post-convergence stability checks.
- NIST R-7 percentile aggregation (`min`, `P50`, `P90`, `P95`, `P99`, `max`) with sample-size guards and non-converged timeout isolation.
- Baseline vs current release comparison (`consistency-probe compare`).
- Safety guardrails (double opt-in writes, zero write retries, host allowlisting, IPv4/IPv6 SSRF + DNS IP pinning, TLS custom CA/mTLS, secret redaction).
- Terminal, JSON (`schemaVersion: "1.0.0"`), Markdown, standalone HTML timeline reports, and GitHub Composite Action (`action.yml`).
