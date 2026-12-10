# Privacy, Security Guarantees, and Limitations

## Offline & Privacy Guarantees

- **Zero Network Calls:** `artifact-guard` contains zero HTTP/network client dependencies and never verifies tokens against third-party APIs or uploads test artifacts.
- **No Raw Secrets in Outputs:** Findings, JSON/Markdown/HTML/SARIF reports, terminal logs, and `redaction-manifest.json` store masked previews or SHA-256 hashes only—never full plaintext credentials or complete PII.
- **Non-Destructive Sanitization:** `sanitize` writes exclusively to a separate `--output` directory outside all input paths and refuses overwrites unless `--overwrite` is passed.

## Coverage Accounting & Limitations

1. **Uninspected Binary Media:** Screenshots (`.png`, `.jpg`), videos (`.mp4`, `.webm`), PDFs, and arbitrary binary blobs are **not** OCR-decoded or scanned visually. They are explicitly surfaced under `coverage.uninspected` in reports (and can fail CI when `--fail-on-uninspected` is set).
2. **Deterministic PII Without Cloud/NLP Models:** Payment cards (Luhn), IBAN (MOD 97-10), emails, E.164/regional phone numbers, Uzbekistan PINFL (7-3-1), and Russian SNILS/INN are validated deterministically. Arbitrary unstructured human names or postal addresses in free-form prose cannot be detected reliably without heavyweight NLP/NER models and are scoped to structured field-name contexts in `v0.1`.
3. **Best-Effort Defense-in-Depth:** Automated sanitization does not replace source-level logging allowlists (OWASP Logging Cheat Sheet) or immediate credential rotation when an active token is exposed.
