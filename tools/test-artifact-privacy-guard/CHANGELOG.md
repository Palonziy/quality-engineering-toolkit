# Changelog

## 0.1.0

- Initial release of `test-artifact-privacy-guard` (`artifact-guard` CLI & `artifact-guard-core` library).
- Format-aware adapters for Playwright trace `.zip`, HAR 1.2, Newman/Postman JSON reports (including Node Buffer `stream` decoding), Allure results, JUnit XML (with `[[ATTACHMENT|...]]`), and streaming text/logs.
- Zero-network hybrid detection engine combining Aho-Corasick prefiltering, linear DFA regexes, contextual structural rules, Shannon entropy, and mathematical validators (JWT decode, Luhn PAN, ISO 13616 IBAN MOD-97, Uzbekistan PINFL 7-3-1, Russian SNILS & INN).
- Non-destructive copy sanitization preserving `.zip`, `.har`, JSON, and XML validity alongside `redaction-manifest.json` and explicit uninspected coverage accounting.
- Terminal, JSON, Markdown, SARIF 2.1.0, and HTML reporters with CI quality gates.
