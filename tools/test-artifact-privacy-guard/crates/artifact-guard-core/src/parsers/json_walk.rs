use serde_json::Value;

use crate::model::ArtifactLocation;

use super::{InspectableSegment, MAX_NESTED_DEPTH};

/// Produces a report-safe URL label: strips userinfo, query string, and fragment so
/// that locations never echo credentials embedded in URLs.
#[must_use]
pub fn display_url(raw: &str) -> String {
    match url::Url::parse(raw) {
        Ok(mut parsed) => {
            let _ = parsed.set_username("");
            let _ = parsed.set_password(None);
            let had_query = parsed.query().is_some();
            parsed.set_query(None);
            parsed.set_fragment(None);
            let mut out = parsed.to_string();
            if had_query {
                out.push_str("?…");
            }
            out
        }
        Err(_) => {
            let cut = raw.find(['?', '#']).unwrap_or(raw.len());
            let base = raw.get(..cut).unwrap_or_default();
            let without_userinfo = base.rsplit('@').next().unwrap_or(base);
            without_userinfo.chars().take(200).collect()
        }
    }
}

pub fn is_sensitive_header_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "authorization"
            | "proxy-authorization"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "x-csrf-token"
            | "cookie"
            | "set-cookie"
            | "x-amz-security-token"
    )
}

pub fn collect_json_segments<F>(
    value: &Value,
    json_path: &str,
    field_key: Option<&str>,
    depth: usize,
    location_fn: &F,
    out: &mut Vec<InspectableSegment>,
) where
    F: Fn() -> ArtifactLocation,
{
    if depth > MAX_NESTED_DEPTH {
        return;
    }

    match value {
        Value::String(s) => {
            if !s.is_empty() {
                out.push(InspectableSegment {
                    location: location_fn(),
                    field_name: field_key.map(ToString::to_string),
                    field_path: Some(json_path.to_string()),
                    text: s.clone(),
                    line_offset: 1,
                    is_sensitive_context: false,
                    skip_generic_entropy: false,
                });
            }
        }
        Value::Array(arr) => {
            for (idx, item) in arr.iter().enumerate() {
                let child_path = format!("{json_path}[{idx}]");
                collect_json_segments(item, &child_path, field_key, depth + 1, location_fn, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let child_path = format!("{json_path}.{k}");
                collect_json_segments(
                    v,
                    &child_path,
                    Some(k.as_str()),
                    depth + 1,
                    location_fn,
                    out,
                );
            }
        }
        Value::Number(n) => {
            if let Some(fk) = field_key {
                let lower = fk.to_ascii_lowercase();
                if lower.contains("card")
                    || lower.contains("pan")
                    || lower.contains("pinfl")
                    || lower.contains("snils")
                    || lower.contains("inn")
                    || lower.contains("phone")
                    || lower.contains("tin")
                    || lower.contains("ssn")
                {
                    out.push(InspectableSegment {
                        location: location_fn(),
                        field_name: Some(fk.to_string()),
                        field_path: Some(json_path.to_string()),
                        text: n.to_string(),
                        line_offset: 1,
                        is_sensitive_context: true,
                        skip_generic_entropy: true,
                    });
                }
            }
        }
        Value::Bool(_) | Value::Null => {}
    }
}

pub fn maybe_extract_nested_json_or_raw<F>(
    raw: &str,
    base_path: &str,
    field_key: Option<&str>,
    sensitive_context: bool,
    location_fn: &F,
    out: &mut Vec<InspectableSegment>,
) where
    F: Fn() -> ArtifactLocation,
{
    let trimmed = raw.trim();
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && let Ok(parsed) = serde_json::from_str::<Value>(trimmed)
    {
        collect_json_segments(&parsed, base_path, field_key, 0, location_fn, out);
        return;
    }

    if !raw.is_empty() {
        out.push(InspectableSegment {
            location: location_fn(),
            field_name: field_key.map(ToString::to_string),
            field_path: Some(base_path.to_string()),
            text: raw.to_string(),
            line_offset: 1,
            is_sensitive_context: sensitive_context,
            skip_generic_entropy: false,
        });
    }
}
