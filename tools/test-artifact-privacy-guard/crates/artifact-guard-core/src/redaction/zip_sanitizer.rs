use std::io::{Cursor, Write};
use std::path::Path;

use serde_json::Value;
use zip::ZipWriter;
use zip::write::SimpleFileOptions;

use crate::archive::read_safe_zip_members;
use crate::config::{RedactionPolicyConfig, ScanLimitsConfig, UninspectedMediaMode};
use crate::detectors::DetectionEngine;
use crate::error::GuardError;
use crate::model::FieldRedactionEntry;
use crate::parsers::playwright_trace::{
    is_binary_member, is_ndjson_trace_member, is_static_asset_member,
};

use super::json_sanitizer::sanitize_json_bytes;
use super::policy::apply_redaction_to_text;

pub struct ZipSanitizeOutcome {
    pub bytes: Vec<u8>,
    pub entries: Vec<FieldRedactionEntry>,
    pub uninspected_members: Vec<String>,
    pub omitted_members: Vec<String>,
}

pub fn sanitize_playwright_zip(
    path: &Path,
    raw_bytes: &[u8],
    limits: &ScanLimitsConfig,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
) -> Result<ZipSanitizeOutcome, GuardError> {
    let zip_read =
        read_safe_zip_members(Cursor::new(raw_bytes), &path.display().to_string(), limits)?;
    let mut out_entries = Vec::new();
    let mut uninspected_members = Vec::new();
    let mut omitted_members = Vec::new();

    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);

    for member in zip_read.members {
        if is_binary_member(&member.name, &member.bytes) {
            match policy.uninspected_media {
                UninspectedMediaMode::Omit => {
                    omitted_members.push(member.name);
                    continue;
                }
                UninspectedMediaMode::CopyUninspected | UninspectedMediaMode::Fail => {
                    uninspected_members.push(member.name.clone());
                    writer.start_file(&member.name, options).map_err(|e| {
                        GuardError::OutputViolation {
                            path: path.display().to_string(),
                            detail: format!("ZIP write start_file '{}': {e}", member.name),
                        }
                    })?;
                    writer
                        .write_all(&member.bytes)
                        .map_err(|e| GuardError::OutputViolation {
                            path: path.display().to_string(),
                            detail: format!("ZIP write_all '{}': {e}", member.name),
                        })?;
                    continue;
                }
            }
        }

        let new_bytes = if is_ndjson_trace_member(&member.name) {
            sanitize_ndjson_member(
                &member.name,
                &member.bytes,
                engine,
                policy,
                salt,
                &mut out_entries,
            )
        } else if member.name.starts_with("resources/") && !is_static_asset_member(&member.name) {
            sanitize_resource_member(
                &member.name,
                &member.bytes,
                engine,
                policy,
                salt,
                &mut out_entries,
            )
        } else if let Ok(text) = std::str::from_utf8(&member.bytes) {
            let (rewritten, mut new_entries) =
                apply_redaction_to_text(text, engine, None, false, policy, salt, &member.name);
            out_entries.append(&mut new_entries);
            rewritten.into_bytes()
        } else {
            uninspected_members.push(member.name.clone());
            member.bytes
        };

        writer
            .start_file(&member.name, options)
            .map_err(|e| GuardError::OutputViolation {
                path: path.display().to_string(),
                detail: format!("ZIP write start_file '{}': {e}", member.name),
            })?;
        writer
            .write_all(&new_bytes)
            .map_err(|e| GuardError::OutputViolation {
                path: path.display().to_string(),
                detail: format!("ZIP write_all '{}': {e}", member.name),
            })?;
    }

    let cursor = writer.finish().map_err(|e| GuardError::OutputViolation {
        path: path.display().to_string(),
        detail: format!("ZIP finalize error: {e}"),
    })?;

    Ok(ZipSanitizeOutcome {
        bytes: cursor.into_inner(),
        entries: out_entries,
        uninspected_members,
        omitted_members,
    })
}

fn sanitize_ndjson_member(
    member_name: &str,
    bytes: &[u8],
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    entries: &mut Vec<FieldRedactionEntry>,
) -> Vec<u8> {
    let text = String::from_utf8_lossy(bytes);
    let mut out_lines = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            out_lines.push(String::new());
            continue;
        }
        let loc = format!("{member_name}:{}", idx + 1);
        if serde_json::from_str::<Value>(trimmed).is_ok()
            && let Ok((sanitized_json, mut new_entries)) =
                sanitize_json_bytes(trimmed.as_bytes(), engine, policy, salt, &loc)
        {
            if new_entries.is_empty() {
                out_lines.push(line.to_string());
            } else {
                entries.append(&mut new_entries);
                let compact = serde_json::from_slice::<Value>(&sanitized_json)
                    .and_then(|v| serde_json::to_string(&v))
                    .unwrap_or_else(|_| line.to_string());
                out_lines.push(compact);
            }
        } else {
            let (rewritten, mut new_entries) =
                apply_redaction_to_text(line, engine, None, false, policy, salt, &loc);
            entries.append(&mut new_entries);
            out_lines.push(rewritten);
        }
    }

    let mut joined = out_lines.join("\n");
    if text.ends_with('\n') {
        joined.push('\n');
    }
    joined.into_bytes()
}

fn sanitize_resource_member(
    member_name: &str,
    bytes: &[u8],
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    entries: &mut Vec<FieldRedactionEntry>,
) -> Vec<u8> {
    if bytes.starts_with(b"{")
        && let Ok((sanitized_json, mut new_entries)) =
            sanitize_json_bytes(bytes, engine, policy, salt, member_name)
    {
        entries.append(&mut new_entries);
        return sanitized_json;
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        let (rewritten, mut new_entries) =
            apply_redaction_to_text(text, engine, None, false, policy, salt, member_name);
        entries.append(&mut new_entries);
        return rewritten.into_bytes();
    }
    bytes.to_vec()
}
