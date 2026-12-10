use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::Value;

use crate::error::GuardError;
use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::InspectableSegment;
use super::ParsedArtifact;
use super::json_walk::{
    collect_json_segments, display_url, is_sensitive_header_name, maybe_extract_nested_json_or_raw,
};

fn push_kv_array<F>(
    arr: Option<&Vec<Value>>,
    key_field: &str,
    val_field: &str,
    base_path: &str,
    is_headers: bool,
    location_fn: &F,
    out: &mut Vec<InspectableSegment>,
) where
    F: Fn() -> ArtifactLocation,
{
    let Some(items) = arr else {
        return;
    };
    for (idx, item) in items.iter().enumerate() {
        let name = item.get(key_field).and_then(Value::as_str);
        let value = item.get(val_field).and_then(Value::as_str);
        if let (Some(k), Some(v)) = (name, value)
            && !v.is_empty()
        {
            out.push(InspectableSegment {
                location: location_fn(),
                field_name: Some(k.to_string()),
                field_path: Some(format!("{base_path}[{idx}].{val_field}")),
                text: v.to_string(),
                line_offset: 1,
                is_sensitive_context: !is_headers || is_sensitive_header_name(k),
                skip_generic_entropy: false,
            });
        }
    }
}

pub fn inspect_har_entry<F>(
    entry: &Value,
    entry_index: usize,
    max_decoded_bytes: usize,
    make_loc: F,
    segments: &mut Vec<InspectableSegment>,
    warnings: &mut Vec<String>,
) where
    F: Fn(&str, Option<String>, Option<String>) -> ArtifactLocation,
{
    let method = entry
        .pointer("/request/method")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let url = entry
        .pointer("/request/url")
        .and_then(Value::as_str)
        .map(display_url);

    if let Some(req) = entry.get("request") {
        if let Some(u) = req.get("url").and_then(Value::as_str) {
            segments.push(InspectableSegment {
                location: make_loc("request.url", method.clone(), url.clone()),
                field_name: Some("url".to_string()),
                field_path: Some(format!("$.log.entries[{entry_index}].request.url")),
                text: u.to_string(),
                line_offset: 1,
                is_sensitive_context: false,
                skip_generic_entropy: false,
            });
        }

        let loc_req_headers = || make_loc("request.headers", method.clone(), url.clone());
        push_kv_array(
            req.get("headers").and_then(Value::as_array),
            "name",
            "value",
            &format!("$.log.entries[{entry_index}].request.headers"),
            true,
            &loc_req_headers,
            segments,
        );

        let loc_req_cookies = || make_loc("request.cookies", method.clone(), url.clone());
        push_kv_array(
            req.get("cookies").and_then(Value::as_array),
            "name",
            "value",
            &format!("$.log.entries[{entry_index}].request.cookies"),
            false,
            &loc_req_cookies,
            segments,
        );

        let loc_req_qs = || make_loc("request.queryString", method.clone(), url.clone());
        push_kv_array(
            req.get("queryString").and_then(Value::as_array),
            "name",
            "value",
            &format!("$.log.entries[{entry_index}].request.queryString"),
            false,
            &loc_req_qs,
            segments,
        );

        if let Some(post_data) = req.get("postData") {
            if let Some(text) = post_data.get("text").and_then(Value::as_str) {
                let loc_body = || make_loc("request.postData.text", method.clone(), url.clone());
                maybe_extract_nested_json_or_raw(
                    text,
                    &format!("$.log.entries[{entry_index}].request.postData.text"),
                    Some("postData"),
                    false,
                    &loc_body,
                    segments,
                );
            }
            let loc_params = || make_loc("request.postData.params", method.clone(), url.clone());
            push_kv_array(
                post_data.get("params").and_then(Value::as_array),
                "name",
                "value",
                &format!("$.log.entries[{entry_index}].request.postData.params"),
                false,
                &loc_params,
                segments,
            );
        }
    }

    if let Some(resp) = entry.get("response") {
        let loc_resp_headers = || make_loc("response.headers", method.clone(), url.clone());
        push_kv_array(
            resp.get("headers").and_then(Value::as_array),
            "name",
            "value",
            &format!("$.log.entries[{entry_index}].response.headers"),
            true,
            &loc_resp_headers,
            segments,
        );

        let loc_resp_cookies = || make_loc("response.cookies", method.clone(), url.clone());
        push_kv_array(
            resp.get("cookies").and_then(Value::as_array),
            "name",
            "value",
            &format!("$.log.entries[{entry_index}].response.cookies"),
            false,
            &loc_resp_cookies,
            segments,
        );

        if let Some(redir) = resp.get("redirectURL").and_then(Value::as_str)
            && !redir.is_empty()
        {
            segments.push(InspectableSegment {
                location: make_loc("response.redirectURL", method.clone(), url.clone()),
                field_name: Some("redirectURL".to_string()),
                field_path: Some(format!("$.log.entries[{entry_index}].response.redirectURL")),
                text: redir.to_string(),
                line_offset: 1,
                is_sensitive_context: false,
                skip_generic_entropy: false,
            });
        }

        if let Some(content) = resp.get("content")
            && let Some(text) = content.get("text").and_then(Value::as_str)
            && !text.is_empty()
        {
            let encoding = content
                .get("encoding")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mime = content
                .get("mimeType")
                .and_then(Value::as_str)
                .unwrap_or("");

            if encoding.eq_ignore_ascii_case("base64") {
                if text.len() <= max_decoded_bytes.saturating_mul(2) {
                    match STANDARD.decode(text) {
                        Ok(raw_bytes) if raw_bytes.len() <= max_decoded_bytes => {
                            if let Ok(decoded_utf8) = String::from_utf8(raw_bytes) {
                                let loc_c = || {
                                    make_loc(
                                        "response.content.text(base64)",
                                        method.clone(),
                                        url.clone(),
                                    )
                                };
                                maybe_extract_nested_json_or_raw(
                                    &decoded_utf8,
                                    &format!("$.log.entries[{entry_index}].response.content.text"),
                                    Some("response_body"),
                                    false,
                                    &loc_c,
                                    segments,
                                );
                            }
                        }
                        Ok(_) => warnings.push(format!(
                            "HAR entry #{entry_index} base64 body exceeded decode budget"
                        )),
                        Err(_) => warnings.push(format!(
                            "HAR entry #{entry_index} invalid base64 response.content.text"
                        )),
                    }
                }
            } else {
                let skip_entropy = mime.contains("javascript") || mime.contains("css");
                let loc_c = || make_loc("response.content.text", method.clone(), url.clone());
                let start_len = segments.len();
                maybe_extract_nested_json_or_raw(
                    text,
                    &format!("$.log.entries[{entry_index}].response.content.text"),
                    Some("response_body"),
                    false,
                    &loc_c,
                    segments,
                );
                if skip_entropy {
                    for seg in &mut segments[start_len..] {
                        seg.skip_generic_entropy = true;
                    }
                }
            }
        }
    }
}

pub fn parse_har(
    raw: &str,
    file_path: &str,
    max_decoded_bytes: usize,
) -> Result<ParsedArtifact, GuardError> {
    let root: Value = serde_json::from_str(raw).map_err(|e| GuardError::InputParse {
        path: file_path.to_string(),
        detail: format!("Invalid HAR JSON: {e}"),
    })?;

    let mut segments = Vec::new();
    let mut warnings = Vec::new();
    let entries = root
        .pointer("/log/entries")
        .and_then(Value::as_array)
        .ok_or_else(|| GuardError::InputParse {
            path: file_path.to_string(),
            detail: "Missing log.entries array in HAR document".to_string(),
        })?;

    for (idx, entry) in entries.iter().enumerate() {
        inspect_har_entry(
            entry,
            idx,
            max_decoded_bytes,
            |section, method, url| ArtifactLocation::HarEntry {
                entry_index: idx,
                section: section.to_string(),
                method,
                url,
            },
            &mut segments,
            &mut warnings,
        );
    }

    if let Some(pages) = root.pointer("/log/pages").and_then(Value::as_array) {
        let loc_pages = || ArtifactLocation::HarEntry {
            entry_index: 0,
            section: "log.pages".to_string(),
            method: None,
            url: None,
        };
        for (idx, page) in pages.iter().enumerate() {
            collect_json_segments(
                page,
                &format!("$.log.pages[{idx}]"),
                None,
                0,
                &loc_pages,
                &mut segments,
            );
        }
    }

    Ok(ParsedArtifact {
        format: ArtifactFormat::Har,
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
