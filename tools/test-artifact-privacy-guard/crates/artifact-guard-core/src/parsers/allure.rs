use std::path::{Component, Path, PathBuf};

use serde_json::Value;

use crate::error::GuardError;
use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::InspectableSegment;
use super::ParsedArtifact;
use super::json_walk::collect_json_segments;

fn safe_relative_child(parent_dir: &Path, raw_rel: &str) -> Option<PathBuf> {
    if raw_rel.is_empty() || raw_rel.contains('\0') {
        return None;
    }
    let rel_path = Path::new(raw_rel);
    for c in rel_path.components() {
        match c {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(parent_dir.join(rel_path))
}

fn collect_attachments_recursive(
    node: &Value,
    parent_dir: &Path,
    depth: usize,
    out: &mut Vec<PathBuf>,
    warnings: &mut Vec<String>,
) {
    if depth > 64 {
        return;
    }
    if let Some(atts) = node.get("attachments").and_then(Value::as_array) {
        for att in atts {
            if let Some(src) = att.get("source").and_then(Value::as_str) {
                if let Some(joined) = safe_relative_child(parent_dir, src) {
                    out.push(joined);
                } else {
                    warnings.push(format!("Blocked unsafe Allure attachment path '{src}'"));
                }
            }
        }
    }
    for key in ["steps", "befores", "afters"] {
        if let Some(arr) = node.get(key).and_then(Value::as_array) {
            for child in arr {
                collect_attachments_recursive(child, parent_dir, depth + 1, out, warnings);
            }
        }
    }
}

pub fn parse_allure(
    raw: &str,
    file_path: &Path,
    record_type: &str,
) -> Result<ParsedArtifact, GuardError> {
    let root: Value = serde_json::from_str(raw).map_err(|e| GuardError::InputParse {
        path: file_path.display().to_string(),
        detail: format!("Invalid Allure JSON: {e}"),
    })?;

    let mut segments = Vec::new();
    let mut warnings = Vec::new();
    let mut discovered_attachments = Vec::new();

    let test_name = root
        .get("name")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    if let Some(params) = root.get("parameters").and_then(Value::as_array) {
        for (idx, p) in params.iter().enumerate() {
            let pname = p.get("name").and_then(Value::as_str);
            if let Some(pval) = p.get("value").and_then(Value::as_str) {
                segments.push(InspectableSegment {
                    location: ArtifactLocation::AllureRecord {
                        record_type: record_type.to_string(),
                        section: "parameters".to_string(),
                        test_name: test_name.clone(),
                    },
                    field_name: pname.map(ToString::to_string),
                    field_path: Some(format!("$.parameters[{idx}].value")),
                    text: pval.to_string(),
                    line_offset: 1,
                    is_sensitive_context: false,
                    skip_generic_entropy: false,
                });
            }
        }
    }

    let loc_fn = || ArtifactLocation::AllureRecord {
        record_type: record_type.to_string(),
        section: "body".to_string(),
        test_name: test_name.clone(),
    };
    for key in ["statusDetails", "steps", "befores", "afters", "description"] {
        if let Some(section_val) = root.get(key) {
            collect_json_segments(
                section_val,
                &format!("$.{key}"),
                None,
                0,
                &loc_fn,
                &mut segments,
            );
        }
    }

    if let Some(parent_dir) = file_path.parent() {
        collect_attachments_recursive(
            &root,
            parent_dir,
            0,
            &mut discovered_attachments,
            &mut warnings,
        );
    }

    Ok(ParsedArtifact {
        format: ArtifactFormat::AllureResult,
        status: if warnings.is_empty() {
            FileCoverageStatus::Inspected
        } else {
            FileCoverageStatus::PartiallyInspected
        },
        segments,
        warnings,
        discovered_attachments,
        uninspected_reason: None,
    })
}
