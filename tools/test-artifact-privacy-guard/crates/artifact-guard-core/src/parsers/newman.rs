use serde_json::Value;

use crate::error::GuardError;
use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::InspectableSegment;
use super::ParsedArtifact;
use super::json_walk::{
    collect_json_segments, is_sensitive_header_name, maybe_extract_nested_json_or_raw,
};

fn inspect_postman_key_value_vars(
    arr: Option<&Vec<Value>>,
    section_name: &str,
    segments: &mut Vec<InspectableSegment>,
) {
    let Some(items) = arr else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let key = item.get("key").and_then(Value::as_str);
        if let Some(val) = item.get("value").and_then(Value::as_str)
            && !val.is_empty()
        {
            segments.push(InspectableSegment {
                location: ArtifactLocation::NewmanExecution {
                    execution_index: None,
                    section: section_name.to_string(),
                    item_name: key.map(ToString::to_string),
                },
                field_name: key.map(ToString::to_string),
                field_path: Some(format!("$.{section_name}.values[{idx}].value")),
                text: val.to_string(),
                line_offset: 1,
                is_sensitive_context: false,
                skip_generic_entropy: false,
            });
        }
    }
}

fn inspect_newman_headers(
    arr: Option<&Vec<Value>>,
    exec_idx: usize,
    section_name: &str,
    item_name: Option<String>,
    segments: &mut Vec<InspectableSegment>,
) {
    let Some(items) = arr else {
        return;
    };
    for (idx, h) in items.iter().enumerate() {
        let key = h.get("key").and_then(Value::as_str);
        let val = h.get("value").and_then(Value::as_str);
        if let (Some(k), Some(v)) = (key, val)
            && !v.is_empty()
        {
            segments.push(InspectableSegment {
                location: ArtifactLocation::NewmanExecution {
                    execution_index: Some(exec_idx),
                    section: section_name.to_string(),
                    item_name: item_name.clone(),
                },
                field_name: Some(k.to_string()),
                field_path: Some(format!(
                    "$.run.executions[{exec_idx}].{section_name}[{idx}].value"
                )),
                text: v.to_string(),
                line_offset: 1,
                is_sensitive_context: is_sensitive_header_name(k),
                skip_generic_entropy: false,
            });
        }
    }
}

pub fn decode_node_buffer_stream(stream_val: &Value, max_bytes: usize) -> Option<Vec<u8>> {
    let type_tag = stream_val.get("type").and_then(Value::as_str)?;
    if type_tag != "Buffer" {
        return None;
    }
    let data = stream_val.get("data").and_then(Value::as_array)?;
    if data.len() > max_bytes {
        return None;
    }
    let mut bytes = Vec::with_capacity(data.len());
    for v in data {
        let b = v.as_u64()?;
        if b > 255 {
            return None;
        }
        bytes.push(b as u8);
    }
    Some(bytes)
}

pub fn parse_newman(
    raw: &str,
    file_path: &str,
    max_stream_bytes: usize,
) -> Result<ParsedArtifact, GuardError> {
    let root: Value = serde_json::from_str(raw).map_err(|e| GuardError::InputParse {
        path: file_path.to_string(),
        detail: format!("Invalid Newman JSON: {e}"),
    })?;

    let mut segments = Vec::new();
    let mut warnings = Vec::new();

    inspect_postman_key_value_vars(
        root.pointer("/environment/values")
            .and_then(Value::as_array),
        "environment",
        &mut segments,
    );
    inspect_postman_key_value_vars(
        root.pointer("/globals/values").and_then(Value::as_array),
        "globals",
        &mut segments,
    );

    if let Some(executions) = root.pointer("/run/executions").and_then(Value::as_array) {
        for (idx, exec) in executions.iter().enumerate() {
            let item_name = exec
                .pointer("/item/name")
                .and_then(Value::as_str)
                .map(ToString::to_string);

            if let Some(req) = exec.get("request") {
                if let Some(url_raw) = req.pointer("/url/raw").and_then(Value::as_str) {
                    segments.push(InspectableSegment {
                        location: ArtifactLocation::NewmanExecution {
                            execution_index: Some(idx),
                            section: "request.url".to_string(),
                            item_name: item_name.clone(),
                        },
                        field_name: Some("url".to_string()),
                        field_path: Some(format!("$.run.executions[{idx}].request.url.raw")),
                        text: url_raw.to_string(),
                        line_offset: 1,
                        is_sensitive_context: false,
                        skip_generic_entropy: false,
                    });
                }

                inspect_newman_headers(
                    req.get("header").and_then(Value::as_array),
                    idx,
                    "request.header",
                    item_name.clone(),
                    &mut segments,
                );

                if let Some(body) = req.get("body") {
                    let loc_body = || ArtifactLocation::NewmanExecution {
                        execution_index: Some(idx),
                        section: "request.body".to_string(),
                        item_name: item_name.clone(),
                    };
                    if let Some(raw_body) = body.get("raw").and_then(Value::as_str) {
                        maybe_extract_nested_json_or_raw(
                            raw_body,
                            &format!("$.run.executions[{idx}].request.body.raw"),
                            Some("request_body"),
                            false,
                            &loc_body,
                            &mut segments,
                        );
                    } else {
                        collect_json_segments(
                            body,
                            &format!("$.run.executions[{idx}].request.body"),
                            None,
                            0,
                            &loc_body,
                            &mut segments,
                        );
                    }
                }
            }

            if let Some(resp) = exec.get("response") {
                inspect_newman_headers(
                    resp.get("header").and_then(Value::as_array),
                    idx,
                    "response.header",
                    item_name.clone(),
                    &mut segments,
                );

                if let Some(stream) = resp.get("stream") {
                    if let Some(bytes) = decode_node_buffer_stream(stream, max_stream_bytes) {
                        let decoded = String::from_utf8_lossy(&bytes);
                        let loc_stream = || ArtifactLocation::NewmanExecution {
                            execution_index: Some(idx),
                            section: "response.stream".to_string(),
                            item_name: item_name.clone(),
                        };
                        maybe_extract_nested_json_or_raw(
                            &decoded,
                            &format!("$.run.executions[{idx}].response.stream"),
                            Some("response_body"),
                            false,
                            &loc_stream,
                            &mut segments,
                        );
                    } else {
                        warnings.push(format!(
                            "Newman execution #{idx} response.stream exceeded size cap or was malformed"
                        ));
                    }
                }
            }

            if let Some(assertions) = exec.get("assertions").and_then(Value::as_array) {
                let loc_assert = || ArtifactLocation::NewmanExecution {
                    execution_index: Some(idx),
                    section: "assertions".to_string(),
                    item_name: item_name.clone(),
                };
                collect_json_segments(
                    &Value::Array(assertions.clone()),
                    &format!("$.run.executions[{idx}].assertions"),
                    None,
                    0,
                    &loc_assert,
                    &mut segments,
                );
            }
        }
    }

    Ok(ParsedArtifact {
        format: ArtifactFormat::NewmanReport,
        status: if warnings.is_empty() {
            FileCoverageStatus::Inspected
        } else {
            FileCoverageStatus::PartiallyInspected
        },
        segments,
        warnings,
        discovered_attachments: Vec::new(),
        uninspected_reason: None,
    })
}
