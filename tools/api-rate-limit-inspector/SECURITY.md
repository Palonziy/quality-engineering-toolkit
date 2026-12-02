# Security Policy

## Local-First Operation

`api-rate-limit-inspector` runs offline against Postman CLI and Newman JSON execution report artifacts:

- Makes zero outbound HTTP/DNS requests during CLI or library analysis.
- Strips `response.stream` body buffers, `request.body`, `environment.values`, `globals`, and request auth objects before building outputs.
- Sanitizes C0/C1/CSI/OSC/DCS ANSI escape sequences across untrusted identifiers and error strings.
- Redacts common sensitive header names (`Authorization`, `Proxy-Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, `X-Auth-Token`) and conservative credential patterns in URLs and error text by default (`--no-redact` disables).

## Limitations

Automated redaction is best-effort and does not guarantee removal of every secret format. Always inspect diagnostic reports before uploading them to public build logs or pull request comments.

## Reporting a Vulnerability

Please open a private security advisory or confidential report on the repository issue tracker with steps to reproduce and affected versions. Do not attach live production credentials or customer payloads.
