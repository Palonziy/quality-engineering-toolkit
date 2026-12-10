use std::fmt::Write as _;

use crate::model::{ScanReport, Severity};

use super::strip_control_chars;

fn md_cell(input: &str) -> String {
    strip_control_chars(input)
        .replace('|', "\\|")
        .replace('`', "\\`")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

#[must_use]
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# Test Artifact Privacy Guard Report\n");
    let _ = writeln!(
        out,
        "- **Tool:** `{}` v`{}` (`offline_only={}`)",
        report.tool_name, report.tool_version, report.offline_only
    );
    let _ = writeln!(
        out,
        "- **Coverage:** {} discovered | {} inspected | {} partial | {} uninspected | {} skipped | {} error(s)",
        report.coverage.total_discovered,
        report.coverage.inspected_files,
        report.coverage.partially_inspected_files,
        report.coverage.uninspected_files,
        report.coverage.skipped_files,
        report.coverage.error_files
    );
    let _ = writeln!(
        out,
        "- **Findings:** {} total (Critical: {}, High: {}, Medium: {}, Low: {}, Info: {}) | Suppressed: {}\n",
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
        report.metrics.suppressed_count
    );

    if report.findings.is_empty() {
        let _ = writeln!(
            out,
            "No sensitive data findings detected in inspected artifacts.\n"
        );
    } else {
        let _ = writeln!(out, "## Findings\n");
        let _ = writeln!(
            out,
            "| Severity | Confidence | Rule | Artifact | Location | Masked Preview |"
        );
        let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
        for f in &report.findings {
            let _ = writeln!(
                out,
                "| `{}` | `{}` | `{}` | `{}` | {} | `{}` |",
                f.severity.as_str(),
                f.confidence.as_str(),
                md_cell(&f.rule_id),
                md_cell(&f.artifact_path.display().to_string()),
                md_cell(&f.internal_location.describe()),
                md_cell(&f.masked_preview),
            );
        }
        let _ = writeln!(out);
    }

    if !report.coverage.uninspected_details.is_empty() {
        let _ = writeln!(out, "## Coverage Limitations & Uninspected Artifacts\n");
        for u in &report.coverage.uninspected_details {
            let _ = writeln!(
                out,
                "- `{}` (`{:?}`): {}",
                md_cell(&u.path.display().to_string()),
                u.status,
                md_cell(&u.reason)
            );
        }
        let _ = writeln!(out);
    }

    if report.gate.configured {
        let _ = writeln!(
            out,
            "## Quality Gate: **{}**\n",
            if report.gate.passed {
                "PASSED"
            } else {
                "FAILED"
            }
        );
        for c in &report.gate.checks {
            let _ = writeln!(
                out,
                "- `{}`: {} (`actual={}`, `threshold={}`)",
                c.rule,
                md_cell(&c.message),
                md_cell(&c.actual),
                md_cell(&c.threshold)
            );
        }
        let _ = writeln!(out);
    }

    let _ = writeln!(out, "> **Limitations:** {}", report.limitations_notice);
    out
}
