use crate::config::GovernancePolicyConfig;
use crate::model::{GateCheck, GateResult, ScanReport, Severity};

#[must_use]
pub fn evaluate_gate(
    report: &ScanReport,
    governance: &GovernancePolicyConfig,
    fail_on_override: Option<&[Severity]>,
    fail_on_uninspected_override: Option<bool>,
) -> GateResult {
    let mut checks = Vec::new();

    let fail_severities: &[Severity] = fail_on_override.unwrap_or(&governance.fail_on);
    if !fail_severities.is_empty() {
        let min_rank = fail_severities
            .iter()
            .map(|s| s.rank())
            .min()
            .unwrap_or(Severity::High.rank());
        let matching = report
            .findings
            .iter()
            .filter(|f| f.severity.rank() >= min_rank || fail_severities.contains(&f.severity))
            .count();

        let threshold_names: Vec<&str> = fail_severities.iter().map(|s| s.as_str()).collect();
        checks.push(GateCheck {
            rule: "fail_on_severity".to_string(),
            passed: matching == 0,
            actual: matching.to_string(),
            threshold: format!("0 findings at [{}]", threshold_names.join(", ")),
            message: if matching == 0 {
                "No findings matched fail_on severity policy".to_string()
            } else {
                format!("{matching} finding(s) matched fail_on severity policy")
            },
        });
    }

    if governance.fail_on_parse_error {
        let errors = report.coverage.error_files;
        checks.push(GateCheck {
            rule: "fail_on_parse_error".to_string(),
            passed: errors == 0,
            actual: errors.to_string(),
            threshold: "0 error files".to_string(),
            message: if errors == 0 {
                "All discovered artifacts parsed without fatal errors".to_string()
            } else {
                format!("{errors} artifact(s) failed to parse")
            },
        });
    }

    let fail_uninspected =
        fail_on_uninspected_override.unwrap_or(governance.fail_on_uninspected_media);
    if fail_uninspected {
        let count = report.coverage.uninspected_files + report.coverage.partially_inspected_files;
        checks.push(GateCheck {
            rule: "fail_on_uninspected_media".to_string(),
            passed: count == 0,
            actual: count.to_string(),
            threshold: "0 uninspected/partially inspected artifacts".to_string(),
            message: if count == 0 {
                "No uninspected media artifacts encountered".to_string()
            } else {
                format!("{count} uninspected or partially inspected artifact(s) found")
            },
        });
    }

    let passed = checks.iter().all(|c| c.passed);
    GateResult {
        configured: !checks.is_empty(),
        passed,
        checks,
    }
}
