#![allow(clippy::expect_used)]

use std::fs;
use std::path::PathBuf;

use artifact_guard_core::{PolicyConfig, scan_artifacts, validate_policy};
use criterion::{Criterion, criterion_group, criterion_main};
use tempfile::TempDir;

fn bench_scan_har_and_logs(c: &mut Criterion) {
    let dir = TempDir::new().expect("tempdir");
    let log_path = dir.path().join("app.log");
    let mut log_body = String::new();
    for i in 0..500 {
        log_body.push_str(&format!(
            "2026-12-10T10:00:00Z INFO request_id={i} user=alice@acme-corp.internal status=200\n"
        ));
    }
    fs::write(&log_path, log_body).expect("write log");

    let har_path = dir.path().join("capture.har");
    let har_body = r#"{
      "log": {
        "version": "1.2",
        "entries": [
          {
            "request": {
              "method": "GET",
              "url": "https://api.example.internal/v1/orders",
              "headers": [{"name": "Authorization", "value": "Bearer fake_bench_token_1234567890"}]
            },
            "response": {
              "status": 200,
              "headers": [],
              "content": {"text": "{\"ok\":true}"}
            }
          }
        ]
      }
    }"#;
    fs::write(&har_path, har_body).expect("write har");

    let policy = validate_policy(PolicyConfig::default()).expect("default policy");
    let roots = vec![PathBuf::from(dir.path())];

    c.bench_function("scan_har_and_500_line_log", |b| {
        b.iter(|| {
            let report = scan_artifacts(&roots, &policy).expect("scan");
            assert!(report.metrics.total_findings >= 2);
        });
    });
}

criterion_group!(benches, bench_scan_har_and_logs);
criterion_main!(benches);
