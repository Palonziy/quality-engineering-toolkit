use std::fmt::Write as _;

use crate::model::{ScanReport, Severity};

use super::strip_control_chars;

#[must_use]
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} v{} (offline_only={})",
        report.tool_name, report.tool_version, report.offline_only
    );
    let _ = writeln!(
        out,
        "Coverage: discovered={}, inspected={}, partial={}, uninspected={}, skipped={}, errors={}",
        report.coverage.total_discovered,
        report.coverage.inspected_files,
        report.coverage.partially_inspected_files,
        report.coverage.uninspected_files,
        report.coverage.skipped_files,
        report.coverage.error_files
    );
    let _ = writeln!(
        out,
        "Findings: total={} (critical={}, high={}, medium={}, low={}, info={}), suppressed={}, duration={}ms",
        report.metrics.total_findings,
        report
            .metrics
            .counts_by_severity
            .get(&Severity::Critical)
            .copied()
            .unwrap_or(0),
        report
            .metrics
            .counts_by_severity
            .get(&Severity::High)
            .copied()
            .unwrap_or(0),
        report
            .metrics
            .counts_by_severity
            .get(&Severity::Medium)
            .copied()
            .unwrap_or(0),
        report
            .metrics
            .counts_by_severity
            .get(&Severity::Low)
            .copied()
            .unwrap_or(0),
        report
            .metrics
            .counts_by_severity
            .get(&Severity::Info)
            .copied()
            .unwrap_or(0),
        report.metrics.suppressed_count,
        report.metrics.duration_ms
    );

    if !report.findings.is_empty() {
        let _ = writeln!(out, "\nFindings:");
        for f in &report.findings {
            let path = strip_control_chars(&f.artifact_path.display().to_string());
            let loc = strip_control_chars(&f.internal_location.describe());
            let preview = strip_control_chars(&f.masked_preview);
            let _ = writeln!(
                out,
                "  [{}|{}] {} | {} | {} | preview={} | id={}",
                f.severity.as_str().to_uppercase(),
                f.confidence.as_str(),
                f.rule_id,
                path,
                loc,
                preview,
                f.finding_id
            );
        }
    }

    if !report.coverage.uninspected_details.is_empty() {
        let _ = writeln!(out, "\nUninspected / Skipped / Error Artifacts:");
        for u in &report.coverage.uninspected_details {
            let _ = writeln!(
                out,
                "  - {} ({:?}): {}",
                strip_control_chars(&u.path.display().to_string()),
                u.status,
                strip_control_chars(&u.reason)
            );
        }
    }

    if report.gate.configured {
        let _ = writeln!(
            out,
            "\nQuality Gate: {}",
            if report.gate.passed {
                "PASSED"
            } else {
                "FAILED"
            }
        );
        for c in &report.gate.checks {
            let _ = writeln!(
                out,
                "  [{}] {}: {}",
                if c.passed { "PASS" } else { "FAIL" },
                c.rule,
                strip_control_chars(&c.message)
            );
        }
    }

    let _ = writeln!(out, "\nNotice: {}", report.limitations_notice);
    out
}
