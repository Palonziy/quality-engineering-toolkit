use std::io::Write;
use std::path::Path;

use artifact_guard_core::config::{FormatTogglesConfig, ScanLimitsConfig};
use artifact_guard_core::model::{ArtifactFormat, FileCoverageStatus};
use artifact_guard_core::parsers::registry::{parse_artifact, sniff_format};
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

#[test]
fn har_parser_handles_base64_body_and_headers() -> Result<(), Box<dyn std::error::Error>> {
    let har = serde_json::json!({
        "log": {
            "version": "1.2",
            "entries": [{
                "request": {
                    "method": "POST",
                    "url": "https://api.example.internal/login?api_key=TEST_KEY_1234567890",
                    "headers": [{"name": "Authorization", "value": "Bearer fake_har_token_9876543210"}],
                    "cookies": [{"name": "sessionid", "value": "sess_abc123456789"}]
                },
                "response": {
                    "status": 200,
                    "headers": [],
                    "content": {
                        "mimeType": "application/json",
                        "encoding": "base64",
                        "text": "eyJlbWFpbCI6ImFsaWNlQGV4YW1wbGUuY29tIn0="
                    }
                }
            }]
        }
    });
    let bytes = serde_json::to_vec(&har)?;
    let formats = FormatTogglesConfig::default();
    let limits = ScanLimitsConfig::default();
    let fmt = sniff_format(Path::new("capture.har"), &bytes, &formats);
    assert_eq!(fmt, ArtifactFormat::Har);

    let parsed = parse_artifact(
        Path::new("capture.har"),
        Path::new("capture.har"),
        &bytes,
        fmt,
        &limits,
    )?;
    assert_eq!(parsed.status, FileCoverageStatus::Inspected);
    assert!(
        parsed
            .segments
            .iter()
            .any(|s| s.text.contains("fake_har_token_9876543210"))
    );
    assert!(
        parsed
            .segments
            .iter()
            .any(|s| s.text.contains("alice@example.com"))
    );
    Ok(())
}

#[test]
fn newman_parser_decodes_buffer_stream() -> Result<(), Box<dyn std::error::Error>> {
    let body_bytes = b"{\"jwt\":\"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U\"}";
    let newman = serde_json::json!({
        "run": {
            "executions": [{
                "item": { "name": "Get Token" },
                "request": {
                    "url": { "raw": "https://auth.example.internal/token" },
                    "header": [{ "key": "X-Api-Key", "value": "fake_newman_key_1234567890" }]
                },
                "response": {
                    "code": 200,
                    "header": [],
                    "stream": {
                        "type": "Buffer",
                        "data": body_bytes.to_vec()
                    }
                }
            }]
        }
    });
    let bytes = serde_json::to_vec(&newman)?;
    let formats = FormatTogglesConfig::default();
    let limits = ScanLimitsConfig::default();
    let fmt = sniff_format(Path::new("newman-report.json"), &bytes, &formats);
    assert_eq!(fmt, ArtifactFormat::NewmanReport);

    let parsed = parse_artifact(
        Path::new("newman-report.json"),
        Path::new("newman-report.json"),
        &bytes,
        fmt,
        &limits,
    )?;
    assert_eq!(parsed.status, FileCoverageStatus::Inspected);
    assert!(
        parsed
            .segments
            .iter()
            .any(|s| s.text.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"))
    );
    Ok(())
}

#[test]
fn junit_xml_ignores_xxe_doctype_and_extracts_failure() -> Result<(), Box<dyn std::error::Error>> {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<testsuite name="AuthSuite" tests="1" failures="1">
  <testcase classname="AuthTest" name="login">
    <failure message="Failed with Bearer fake_junit_token_123456">Trace: &xxe; email=bob@example.com</failure>
  </testcase>
</testsuite>"#;
    let formats = FormatTogglesConfig::default();
    let limits = ScanLimitsConfig::default();
    let fmt = sniff_format(Path::new("junit.xml"), xml, &formats);
    assert_eq!(fmt, ArtifactFormat::JunitXml);

    let parsed = parse_artifact(
        Path::new("junit.xml"),
        Path::new("junit.xml"),
        xml,
        fmt,
        &limits,
    )?;
    assert_eq!(parsed.status, FileCoverageStatus::Inspected);
    assert!(
        parsed
            .segments
            .iter()
            .any(|s| s.text.contains("fake_junit_token_123456"))
    );
    assert!(
        parsed
            .segments
            .iter()
            .any(|s| s.text.contains("bob@example.com"))
    );
    Ok(())
}

#[test]
fn playwright_zip_blocks_zip_slip_entry() -> Result<(), Box<dyn std::error::Error>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts = SimpleFileOptions::default();
        writer.start_file("trace.trace", opts)?;
        writer.write_all(b"{\"type\":\"context-options\"}\n")?;
        writer.start_file("../evil.txt", opts)?;
        writer.write_all(b"traversal")?;
        writer.finish()?;
    }
    let bytes = cursor.into_inner();
    let limits = ScanLimitsConfig::default();
    let res = parse_artifact(
        Path::new("evil-trace.zip"),
        Path::new("evil-trace.zip"),
        &bytes,
        ArtifactFormat::PlaywrightTraceZip,
        &limits,
    );
    assert!(res.is_err());
    Ok(())
}

#[test]
fn playwright_zip_blocks_zip_bomb_ratio() -> Result<(), Box<dyn std::error::Error>> {
    let mut cursor = std::io::Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        let opts =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("trace.trace", opts)?;
        // 512 KB of zeroes compresses to < 1 KB (ratio > 100:1)
        let zeros = vec![b'a'; 512 * 1024];
        writer.write_all(&zeros)?;
        writer.finish()?;
    }
    let bytes = cursor.into_inner();
    let limits = ScanLimitsConfig {
        max_compression_ratio: 20,
        ..ScanLimitsConfig::default()
    };
    let res = parse_artifact(
        Path::new("bomb-trace.zip"),
        Path::new("bomb-trace.zip"),
        &bytes,
        ArtifactFormat::PlaywrightTraceZip,
        &limits,
    );
    assert!(res.is_err());
    Ok(())
}
