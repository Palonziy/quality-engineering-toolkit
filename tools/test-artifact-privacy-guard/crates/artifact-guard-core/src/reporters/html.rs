use std::fmt::Write as _;

use crate::model::{ScanReport, Severity};

use super::strip_control_chars;

fn escape_html(input: &str) -> String {
    let clean = strip_control_chars(input);
    let mut out = String::with_capacity(clean.len());
    for ch in clean.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

#[must_use]
pub fn render(report: &ScanReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Test Artifact Privacy Guard Report</title>"
    );
    let _ = writeln!(
        out,
        "<style>body{{font-family:system-ui,-apple-system,sans-serif;margin:2rem;color:#111}}table{{border-collapse:collapse;width:100%;margin-top:1rem}}th,td{{border:1px solid #ddd;padding:8px;text-align:left;font-size:14px}}th{{background:#f5f5f5}}code{{background:#f0f0f0;padding:2px 4px;border-radius:3px}}.notice{{margin-top:1.5rem;padding:12px;background:#fff8e1;border-left:4px solid #f59e0b}}</style>"
    );
    let _ = writeln!(out, "</head><body>");
    let _ = writeln!(out, "<h1>Test Artifact Privacy Guard Report</h1>");
    let _ = writeln!(
        out,
        "<p><strong>Tool:</strong> {} v{} | <strong>Offline Only:</strong> {} | <strong>Total Findings:</strong> {}</p>",
        escape_html(&report.tool_name),
        escape_html(&report.tool_version),
        report.offline_only,
        report.metrics.total_findings
    );
    let _ = writeln!(
        out,
        "<p><strong>Severity Breakdown:</strong> Critical: {}, High: {}, Medium: {}, Low: {}, Info: {}</p>",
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
            .unwrap_or(0)
    );

    if !report.findings.is_empty() {
        let _ = writeln!(
            out,
            "<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Confidence</th><th>Rule</th><th>Artifact</th><th>Location</th><th>Masked Preview</th></tr></thead><tbody>"
        );
        for f in &report.findings {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td><td><code>{}</code></td></tr>",
                escape_html(f.severity.as_str()),
                escape_html(f.confidence.as_str()),
                escape_html(&f.rule_id),
                escape_html(&f.artifact_path.display().to_string()),
                escape_html(&f.internal_location.describe()),
                escape_html(&f.masked_preview),
            );
        }
        let _ = writeln!(out, "</tbody></table>");
    }

    if !report.coverage.uninspected_details.is_empty() {
        let _ = writeln!(out, "<h2>Uninspected / Skipped Artifacts</h2><ul>");
        for u in &report.coverage.uninspected_details {
            let _ = writeln!(
                out,
                "<li><code>{}</code> ({:?}): {}</li>",
                escape_html(&u.path.display().to_string()),
                u.status,
                escape_html(&u.reason)
            );
        }
        let _ = writeln!(out, "</ul>");
    }

    let _ = writeln!(
        out,
        "<div class=\"notice\"><strong>Limitations:</strong> {}</div>",
        escape_html(&report.limitations_notice)
    );
    let _ = writeln!(out, "</body></html>");
    out
}
