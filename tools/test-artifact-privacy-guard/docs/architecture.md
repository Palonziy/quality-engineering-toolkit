# Architecture

## Crate Layout

- **`artifact-guard-core`** (`crates/artifact-guard-core`): Reusable library containing typed models, policy config loader, symlink-safe discovery walker, bounded archive reader (`SafeZipReader`), format adapter registry, hybrid detection engine, structure-preserving sanitizer, reporters, and CI quality gate.
- **`artifact-guard`** (`src/main.rs`): Thin CLI binary built on `clap` mapping domain errors deterministically to exit codes `0..5`.

## Processing Pipeline

1. **Discovery (`discovery/walker.rs`)**: Enumerates files under input paths using `ignore::WalkBuilder`, disabling symlink traversal by default and capping input file sizes pre-open via `metadata().len()`.
2. **Format Sniffing & Routing (`parsers/registry.rs`)**: Inspects extensions, JSON keys, XML root tags, and ZIP central directories (`*.trace` / `*.network`) to dispatch files to specialized format adapters:
   - `playwright_trace` (`.zip` NDJSON + `_sha1` `resources/`)
   - `har` (HAR 1.2 JSON, including base64 `response.content`)
   - `newman` (Newman/Postman execution reports, including `Buffer` byte-array `response.stream`)
   - `allure` (`*-result.json`, `*-container.json`, sibling attachments)
   - `junit_xml` (streaming `quick-xml` parser + `[[ATTACHMENT|...]]` references)
   - `text_log` (overlapping 4KB chunked streaming for large UTF-8/lossy logs + multiline PEM state)
   - Non-inspectable binary/media artifacts (`.png`, `.mp4`, `.pdf`, arbitrary binaries) are explicitly tracked as `CoverageStatus::Uninspected`.
3. **Hybrid Detection Engine (`detectors/`)**:
   - Stage 1: Structural context classifier (`Authorization`, `Cookie`, URL userinfo/query, sensitive field keys, DOM input values).
   - Stage 2: Aho-Corasick multi-literal prefilter paired with linear-time DFA `regex` rules and user custom regex rules.
   - Stage 3: Algorithmic validators (JWT JSON header decode, Luhn Mod-10 PAN, ISO 13616 IBAN MOD 97-10, Uzbekistan PINFL 7-3-1, Russian SNILS Mod-101, Russian INN Mod-11/Mod-10, Shannon entropy).
   - Stage 4: Confidence/severity scoring and mandatory `masked_preview` formatting (`>=75%` masked).
4. **Sanitization (`redaction/`)**: Non-destructive copy pipeline rewriting JSON ASTs, HAR arrays, Newman `Buffer` byte streams, XML events, Playwright `.zip` entries, and bounded text spans atomically into `--output`, emitting `redaction-manifest.json` with zero raw secrets stored.
5. **Gate & Reporting (`gate/`, `reporters/`)**: Evaluates policy severity thresholds and emits Terminal, JSON, Markdown, SARIF 2.1.0, or HTML reports with full ANSI/HTML escaping.
