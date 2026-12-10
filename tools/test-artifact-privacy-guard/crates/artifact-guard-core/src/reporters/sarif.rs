use std::collections::BTreeMap;

use serde_json::{Value, json};

use crate::error::GuardError;
use crate::model::{ScanReport, Severity, TOOL_NAME, TOOL_VERSION};

use super::strip_control_chars;

fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low | Severity::Info => "note",
    }
}

pub fn render(report: &ScanReport) -> Result<String, GuardError> {
    let mut rules_map: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        rules_map.entry(f.rule_id.clone()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "shortDescription": {
                    "text": strip_control_chars(&f.evidence_description)
                },
                "defaultConfiguration": {
                    "level": sarif_level(f.severity)
                },
                "properties": {
                    "category": f.category,
                    "severity": f.severity.as_str()
                }
            })
        });

        let uri = strip_control_chars(&f.artifact_path.to_string_lossy().replace('\\', "/"));
        let mut phys = json!({
            "artifactLocation": { "uri": uri }
        });
        if let Some(line) = f.line {
            let mut region = json!({ "startLine": line.max(1) });
            if let Some(col) = f.column {
                region["startColumn"] = json!(col.max(1));
            }
            phys["region"] = region;
        }

        results.push(json!({
            "ruleId": f.rule_id,
            "level": sarif_level(f.severity),
            "message": {
                "text": format!(
                    "{} at {} (preview: {})",
                    strip_control_chars(&f.evidence_description),
                    strip_control_chars(&f.internal_location.describe()),
                    strip_control_chars(&f.masked_preview)
                )
            },
            "locations": [{
                "physicalLocation": phys
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": f.finding_id
            },
            "properties": {
                "confidence": f.confidence.as_str(),
                "format": f.format.as_str(),
                "fieldPath": f.field_path,
                "suggestedAction": f.suggested_action,
                "sanitized": f.sanitized
            }
        }));
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    let sarif_doc = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": TOOL_NAME,
                    "version": TOOL_VERSION,
                    "informationUri": "https://github.com/quality-engineering-toolkit/test-artifact-privacy-guard",
                    "rules": rules
                }
            },
            "results": results,
            "properties": {
                "offlineOnly": report.offline_only,
                "coverage": report.coverage,
                "limitationsNotice": report.limitations_notice
            }
        }]
    });

    serde_json::to_string_pretty(&sarif_doc)
        .map_err(|e| GuardError::Internal(format!("Failed to serialize SARIF report: {e}")))
}
