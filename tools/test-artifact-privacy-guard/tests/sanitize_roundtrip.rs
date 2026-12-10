use std::fs;
use std::io::Write;
use std::path::PathBuf;

use artifact_guard_core::{PolicyConfig, sanitize_artifacts, scan_artifacts, validate_policy};
use proptest::prelude::*;
use tempfile::TempDir;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[test]
fn sanitize_preserves_originals_and_redacts_trace_har_junit()
-> Result<(), Box<dyn std::error::Error>> {
    let input_dir = TempDir::new()?;
    let output_dir = TempDir::new()?;
    let out_sub = output_dir.path().join("safe");

    // 1. HAR file
    let har_path = input_dir.path().join("api.har");
    let har_original = serde_json::to_string_pretty(&serde_json::json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "request": {
                    "method": "GET",
                    "url": "https://api.example.internal/users",
                    "headers": [{"name": "Authorization", "value": "Bearer fake_secret_token_alpha_123456"}]
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {"text": "{\"email\":\"alice.qa@acme-corp.internal\"}"}
                }
            }]
        }
    }))?;
    fs::write(&har_path, &har_original)?;

    // 2. JUnit XML file
    let xml_path = input_dir.path().join("results.xml");
    let xml_original = r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuite name="Suite" tests="1" failures="1">
  <testcase name="testAuth">
    <failure message="Auth failed for postgres://admin:supersecret@db.internal:5432/app">Check logs</failure>
  </testcase>
</testsuite>"#;
    fs::write(&xml_path, xml_original)?;

    // 3. Playwright trace.zip + screenshot png
    let trace_path = input_dir.path().join("trace.zip");
    {
        let f = fs::File::create(&trace_path)?;
        let mut writer = ZipWriter::new(f);
        let opts = SimpleFileOptions::default();
        writer.start_file("0-trace.network", opts)?;
        writer.write_all(
            b"{\"type\":\"resource-snapshot\",\"snapshot\":{\"request\":{\"method\":\"GET\",\"url\":\"https://api.example.internal\",\"headers\":[{\"name\":\"Authorization\",\"value\":\"Bearer fake_trace_secret_99887766\"}]}}}\n",
        )?;
        writer.start_file("resources/page.png", opts)?;
        writer.write_all(&[0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])?;
        writer.finish()?;
    }

    let policy = validate_policy(PolicyConfig::default())?;
    let roots = vec![PathBuf::from(input_dir.path())];
    let (report, manifest) = sanitize_artifacts(&roots, &out_sub, &policy, false)?;

    assert!(report.metrics.total_findings >= 3);
    assert_eq!(manifest.sanitized_files, 3);
    assert!(out_sub.join("redaction-manifest.json").exists());

    // Originals remain untouched
    assert_eq!(fs::read_to_string(&har_path)?, har_original);
    assert_eq!(fs::read_to_string(&xml_path)?, xml_original);

    // Sanitized outputs contain no raw secrets and remain valid JSON/XML/ZIP
    let safe_har = fs::read_to_string(out_sub.join("api.har"))?;
    assert!(!safe_har.contains("fake_secret_token_alpha_123456"));
    assert!(!safe_har.contains("alice.qa@acme-corp.internal"));
    let _: serde_json::Value = serde_json::from_str(&safe_har)?;

    let safe_xml = fs::read_to_string(out_sub.join("results.xml"))?;
    assert!(!safe_xml.contains("supersecret"));
    assert!(safe_xml.contains("[REDACTED]"));

    // Re-scanning sanitized output yields 0 findings
    let rescan = scan_artifacts(std::slice::from_ref(&out_sub), &policy)?;
    assert_eq!(rescan.metrics.total_findings, 0);

    // Manifest never stores raw secret values
    let manifest_raw = fs::read_to_string(out_sub.join("redaction-manifest.json"))?;
    assert!(!manifest_raw.contains("fake_secret_token_alpha_123456"));
    assert!(!manifest_raw.contains("supersecret"));
    assert!(!manifest_raw.contains("fake_trace_secret_99887766"));

    Ok(())
}

#[test]
fn sanitize_refuses_existing_nonempty_output_without_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let input_dir = TempDir::new()?;
    let output_dir = TempDir::new()?;
    fs::write(input_dir.path().join("app.log"), "hello world\n")?;
    fs::write(output_dir.path().join("existing.txt"), "keep me")?;

    let policy = validate_policy(PolicyConfig::default())?;
    let err = sanitize_artifacts(
        &[PathBuf::from(input_dir.path())],
        output_dir.path(),
        &policy,
        false,
    );
    assert!(err.is_err());
    Ok(())
}

proptest! {
    #[test]
    fn prop_redacted_text_never_leaks_bearer_token(token in "[A-Za-z0-9_\\-]{20,40}") {
        let dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let out_dir = TempDir::new().map_err(|e| TestCaseError::fail(e.to_string()))?;
        let out_sub = out_dir.path().join("out");
        let log_path = dir.path().join("prop.log");
        let line = format!("Authorization: Bearer {token}\n");
        fs::write(&log_path, &line).map_err(|e| TestCaseError::fail(e.to_string()))?;

        let policy = validate_policy(PolicyConfig::default())
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let (_rep, _man) = sanitize_artifacts(&[PathBuf::from(dir.path())], &out_sub, &policy, false)
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        let sanitized = fs::read_to_string(out_sub.join("prop.log"))
            .map_err(|e| TestCaseError::fail(e.to_string()))?;
        prop_assert!(!sanitized.contains(&token));
    }
}
