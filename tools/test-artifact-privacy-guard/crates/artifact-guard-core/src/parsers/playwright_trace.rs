use std::collections::HashSet;
use std::io::Cursor;

use serde_json::Value;

use crate::archive::read_safe_zip_members;
use crate::config::ScanLimitsConfig;
use crate::error::GuardError;
use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::har::inspect_har_entry;
use super::json_walk::{collect_json_segments, maybe_extract_nested_json_or_raw};
use super::{InspectableSegment, MAX_NESTED_DEPTH, ParsedArtifact};

const BINARY_MEMBER_EXTS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".ico", ".woff", ".woff2", ".ttf", ".otf",
    ".eot", ".mp4", ".webm", ".mov", ".mp3", ".wav", ".ogg", ".pdf", ".zip", ".gz", ".wasm",
];

#[must_use]
pub fn is_ndjson_trace_member(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".trace") || lower.ends_with(".network") || lower.ends_with(".stacks")
}

#[must_use]
pub fn is_binary_member(name: &str, bytes: &[u8]) -> bool {
    let lower = name.to_ascii_lowercase();
    if BINARY_MEMBER_EXTS.iter().any(|ext| lower.ends_with(ext)) {
        return true;
    }
    let head = &bytes[..bytes.len().min(8192)];
    head.contains(&0) || std::str::from_utf8(bytes).is_err()
}

#[must_use]
pub fn is_static_asset_member(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".js")
        || lower.ends_with(".mjs")
        || lower.ends_with(".css")
        || lower.ends_with(".map")
}

fn collect_sha1_refs(snapshot: &Value, refs: &mut HashSet<String>) {
    for ptr in ["/request/postData/_sha1", "/response/content/_sha1"] {
        if let Some(s) = snapshot.pointer(ptr).and_then(Value::as_str) {
            refs.insert(s.to_string());
        }
    }
}

fn collect_password_inputs(
    value: &Value,
    depth: usize,
    path: &str,
    location: &ArtifactLocation,
    out: &mut Vec<InspectableSegment>,
) {
    if depth > MAX_NESTED_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            let is_password = map
                .get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("password"));
            if is_password {
                for key in ["value", "__playwright_value_"] {
                    if let Some(v) = map.get(key).and_then(Value::as_str)
                        && !v.is_empty()
                    {
                        out.push(InspectableSegment {
                            location: location.clone(),
                            field_name: Some("password".to_string()),
                            field_path: Some(format!("{path}.{key}")),
                            text: v.to_string(),
                            line_offset: 1,
                            is_sensitive_context: true,
                            skip_generic_entropy: true,
                        });
                    }
                }
            }
            for (k, v) in map {
                collect_password_inputs(v, depth + 1, &format!("{path}.{k}"), location, out);
            }
        }
        Value::Array(arr) => {
            for (i, v) in arr.iter().enumerate() {
                collect_password_inputs(v, depth + 1, &format!("{path}[{i}]"), location, out);
            }
        }
        _ => {}
    }
}

fn collect_fill_actions(
    value: &Value,
    location: &ArtifactLocation,
    out: &mut Vec<InspectableSegment>,
) {
    let Some(params) = value.get("params") else {
        return;
    };
    let selector = params
        .get("selector")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase();
    if (selector.contains("password") || selector.contains("passwd") || selector.contains("secret"))
        && let Some(v) = params.get("value").and_then(Value::as_str)
        && !v.is_empty()
    {
        out.push(InspectableSegment {
            location: location.clone(),
            field_name: Some("password".to_string()),
            field_path: Some("$.params.value".to_string()),
            text: v.to_string(),
            line_offset: 1,
            is_sensitive_context: true,
            skip_generic_entropy: true,
        });
    }
}

pub fn parse_playwright_trace(
    bytes: &[u8],
    label: &str,
    limits: &ScanLimitsConfig,
    max_decoded_bytes: usize,
) -> Result<ParsedArtifact, GuardError> {
    let summary = read_safe_zip_members(Cursor::new(bytes), label, limits)?;
    let mut segments: Vec<InspectableSegment> = Vec::new();
    let mut warnings = summary.warnings;
    let mut status = FileCoverageStatus::Inspected;
    let mut uninspected_members = 0usize;
    let mut sha1_refs = HashSet::new();
    let mut member_basenames = HashSet::new();
    let mut saw_trace_stream = false;

    for member in &summary.members {
        let name = member.name.clone();
        if let Some(base) = name.rsplit('/').next() {
            member_basenames.insert(base.to_string());
        }

        if is_ndjson_trace_member(&name) {
            saw_trace_stream = true;
            let text = String::from_utf8_lossy(&member.bytes);
            let mut network_index = 0usize;
            for (idx, raw_line) in text.lines().enumerate() {
                let line_no = idx + 1;
                let line = raw_line.trim();
                if line.is_empty() {
                    continue;
                }
                let parsed: Value = match serde_json::from_str(line) {
                    Ok(v) => v,
                    Err(_) => {
                        warnings.push(format!(
                            "{name}:{line_no} malformed NDJSON line inspected as raw text"
                        ));
                        status = FileCoverageStatus::PartiallyInspected;
                        segments.push(InspectableSegment {
                            location: ArtifactLocation::PlaywrightActionLog {
                                member: name.clone(),
                                line: line_no,
                            },
                            field_name: None,
                            field_path: None,
                            text: line.to_string(),
                            line_offset: line_no,
                            is_sensitive_context: false,
                            skip_generic_entropy: false,
                        });
                        continue;
                    }
                };

                let event_type = parsed.get("type").and_then(Value::as_str).unwrap_or("");
                match event_type {
                    "resource-snapshot" => {
                        if let Some(snapshot) = parsed.get("snapshot") {
                            collect_sha1_refs(snapshot, &mut sha1_refs);
                            let member_name = name.clone();
                            let entry_index = network_index;
                            inspect_har_entry(
                                snapshot,
                                entry_index,
                                max_decoded_bytes,
                                |section, method, url| ArtifactLocation::PlaywrightNetwork {
                                    member: member_name.clone(),
                                    entry_index,
                                    section: section.to_string(),
                                    method,
                                    url,
                                },
                                &mut segments,
                                &mut warnings,
                            );
                            network_index += 1;
                        }
                    }
                    "frame-snapshot" => {
                        let snapshot = parsed.get("snapshot").unwrap_or(&parsed);
                        let snapshot_id = snapshot
                            .get("snapshotName")
                            .or_else(|| snapshot.get("callId"))
                            .and_then(Value::as_str)
                            .map(ToString::to_string);
                        let location = ArtifactLocation::PlaywrightDomSnapshot {
                            member: name.clone(),
                            line: line_no,
                            snapshot_id,
                        };
                        let loc_clone = location.clone();
                        let loc_fn = || loc_clone.clone();
                        collect_json_segments(
                            snapshot,
                            "$.snapshot",
                            None,
                            0,
                            &loc_fn,
                            &mut segments,
                        );
                        collect_password_inputs(
                            snapshot,
                            0,
                            "$.snapshot",
                            &location,
                            &mut segments,
                        );
                    }
                    _ => {
                        let location = ArtifactLocation::PlaywrightActionLog {
                            member: name.clone(),
                            line: line_no,
                        };
                        collect_fill_actions(&parsed, &location, &mut segments);
                        let loc_fn = || location.clone();
                        collect_json_segments(&parsed, "$", None, 0, &loc_fn, &mut segments);
                    }
                }
            }
        } else if is_binary_member(&name, &member.bytes) {
            uninspected_members += 1;
        } else {
            let text = String::from_utf8_lossy(&member.bytes);
            let location = ArtifactLocation::PlaywrightResource {
                member: name.clone(),
            };
            let loc_fn = || location.clone();
            let start = segments.len();
            maybe_extract_nested_json_or_raw(&text, &name, None, false, &loc_fn, &mut segments);
            if is_static_asset_member(&name) {
                for seg in &mut segments[start..] {
                    seg.skip_generic_entropy = true;
                }
            }
        }
    }

    if !saw_trace_stream {
        warnings.push(
            "Archive contains no *.trace / *.network streams; inspected textual members generically"
                .to_string(),
        );
    }

    let mut missing = 0usize;
    for sha in &sha1_refs {
        if !member_basenames.contains(sha) {
            missing += 1;
        }
    }
    if missing > 0 {
        warnings.push(format!(
            "{missing} network body resource(s) referenced via _sha1 are missing from the archive"
        ));
        status = FileCoverageStatus::PartiallyInspected;
    }

    if uninspected_members > 0 {
        warnings.push(format!(
            "{uninspected_members} binary trace member(s) (screenshots/media/fonts) were not inspected"
        ));
        status = FileCoverageStatus::PartiallyInspected;
    }

    Ok(ParsedArtifact {
        format: ArtifactFormat::PlaywrightTraceZip,
        status,
        segments,
        warnings,
        discovered_attachments: Vec::new(),
        uninspected_reason: None,
    })
}
