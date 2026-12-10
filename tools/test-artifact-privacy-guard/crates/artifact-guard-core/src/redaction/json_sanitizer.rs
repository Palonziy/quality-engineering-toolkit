use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value};

use crate::config::{PolicyRedactionAction, RedactionPolicyConfig};
use crate::detectors::DetectionEngine;
use crate::error::GuardError;
use crate::model::FieldRedactionEntry;
use crate::parsers::MAX_NESTED_DEPTH;
use crate::parsers::json_walk::is_sensitive_header_name;

use super::policy::apply_redaction_to_text;

pub fn sanitize_json_bytes(
    bytes: &[u8],
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    path_prefix: &str,
) -> Result<(Vec<u8>, Vec<FieldRedactionEntry>), GuardError> {
    let mut root: Value = serde_json::from_slice(bytes).map_err(|e| GuardError::InputParse {
        path: path_prefix.to_string(),
        detail: format!("Invalid JSON during sanitization: {e}"),
    })?;
    let mut entries = Vec::new();
    sanitize_value(
        &mut root,
        None,
        path_prefix,
        engine,
        policy,
        salt,
        0,
        &mut entries,
    );
    let out = serde_json::to_vec_pretty(&root).map_err(|e| GuardError::OutputViolation {
        path: path_prefix.to_string(),
        detail: format!("Failed to serialize sanitized JSON: {e}"),
    })?;
    Ok((out, entries))
}

#[allow(clippy::too_many_arguments)]
fn sanitize_value(
    val: &mut Value,
    field_name: Option<&str>,
    json_path: &str,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    depth: usize,
    entries: &mut Vec<FieldRedactionEntry>,
) {
    if depth >= MAX_NESTED_DEPTH {
        return;
    }

    match val {
        Value::String(s) => {
            if let Some(rewritten) =
                try_sanitize_nested_json_str(s, json_path, engine, policy, salt, depth + 1, entries)
            {
                *s = rewritten;
                return;
            }
            let (rewritten, mut new_entries) =
                apply_redaction_to_text(s, engine, field_name, false, policy, salt, json_path);
            if !new_entries.is_empty() {
                *s = rewritten;
                entries.append(&mut new_entries);
            }
        }
        Value::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_path = format!("{json_path}[{idx}]");
                sanitize_value(
                    item,
                    field_name,
                    &child_path,
                    engine,
                    policy,
                    salt,
                    depth + 1,
                    entries,
                );
            }
        }
        Value::Object(map) => {
            // Handle HAR base64 content: { "text": "...", "encoding": "base64" }
            if map.get("encoding").and_then(Value::as_str) == Some("base64")
                && let Some(Value::String(b64)) = map.get_mut("text")
                && let Ok(decoded) = STANDARD.decode(b64.as_bytes())
                && let Ok(text) = String::from_utf8(decoded)
            {
                let loc = format!("{json_path}.text(base64)");
                let (rewritten, mut new_entries) =
                    sanitize_embedded_text(&text, &loc, engine, policy, salt, depth + 1);
                if !new_entries.is_empty() {
                    *b64 = STANDARD.encode(rewritten.as_bytes());
                    entries.append(&mut new_entries);
                }
            }

            // Handle Newman Node.js Buffer stream: { "type": "Buffer", "data": [ ... ] }
            if map.get("type").and_then(Value::as_str) == Some("Buffer")
                && let Some(Value::Array(arr)) = map.get_mut("data")
            {
                let mut raw_bytes = Vec::with_capacity(arr.len());
                let mut all_u8 = true;
                for item in arr.iter() {
                    if let Some(n) = item.as_u64()
                        && let Ok(b) = u8::try_from(n)
                    {
                        raw_bytes.push(b);
                    } else {
                        all_u8 = false;
                        break;
                    }
                }
                if all_u8 && let Ok(text) = String::from_utf8(raw_bytes) {
                    let loc = format!("{json_path}.data(buffer)");
                    let (rewritten, mut new_entries) =
                        sanitize_embedded_text(&text, &loc, engine, policy, salt, depth + 1);
                    if !new_entries.is_empty() {
                        *arr = rewritten
                            .as_bytes()
                            .iter()
                            .map(|b| Value::from(*b))
                            .collect();
                        entries.append(&mut new_entries);
                    }
                }
                return;
            }

            // Handle HAR/Newman header/cookie pairs: { "name": "Authorization", "value": "Bearer ..." }
            if let Some(name_str) = map
                .get("name")
                .or_else(|| map.get("key"))
                .and_then(Value::as_str)
                .map(str::to_string)
                && let Some(value_val) = map.get_mut("value")
            {
                let val_path = format!("{json_path}.value");
                let sensitive_header = is_sensitive_header_name(&name_str);
                if let Value::String(s) = value_val {
                    let (rewritten, mut new_entries) = apply_redaction_to_text(
                        s,
                        engine,
                        Some(&name_str),
                        false,
                        policy,
                        salt,
                        &val_path,
                    );
                    if !new_entries.is_empty() {
                        *s = rewritten;
                        entries.append(&mut new_entries);
                    } else if sensitive_header && !s.trim().is_empty() {
                        *s = policy.replacement.clone();
                        entries.push(FieldRedactionEntry {
                            rule_id: "context.sensitive_header".to_string(),
                            location: val_path,
                            action: crate::model::RedactionSuggestion::Replace,
                            count: 1,
                        });
                    }
                }
            }

            sanitize_object_keys(map, json_path, engine, policy, salt, depth, entries);
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

fn sanitize_object_keys(
    map: &mut Map<String, Value>,
    json_path: &str,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    depth: usize,
    entries: &mut Vec<FieldRedactionEntry>,
) {
    let keys: Vec<String> = map.keys().cloned().collect();
    let mut keys_to_drop = Vec::new();

    for key in keys {
        if key == "encoding" && map.get("encoding").and_then(Value::as_str) == Some("base64") {
            continue;
        }
        let child_path = format!("{json_path}.{key}");
        let before_len = entries.len();
        if let Some(child) = map.get_mut(&key) {
            sanitize_value(
                child,
                Some(&key),
                &child_path,
                engine,
                policy,
                salt,
                depth + 1,
                entries,
            );
        }
        if policy.default_action == PolicyRedactionAction::DropField && entries.len() > before_len {
            keys_to_drop.push(key);
        }
    }

    for k in keys_to_drop {
        map.remove(&k);
    }
}

fn try_sanitize_nested_json_str(
    s: &str,
    json_path: &str,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    depth: usize,
    entries: &mut Vec<FieldRedactionEntry>,
) -> Option<String> {
    let trimmed = s.trim_start();
    if !(trimmed.starts_with('{') || trimmed.starts_with('[')) {
        return None;
    }
    let mut nested: Value = serde_json::from_str(s).ok()?;
    let before = entries.len();
    sanitize_value(
        &mut nested,
        None,
        json_path,
        engine,
        policy,
        salt,
        depth,
        entries,
    );
    if entries.len() > before {
        serde_json::to_string(&nested).ok()
    } else {
        None
    }
}

fn sanitize_embedded_text(
    text: &str,
    loc: &str,
    engine: &DetectionEngine,
    policy: &RedactionPolicyConfig,
    salt: &str,
    depth: usize,
) -> (String, Vec<FieldRedactionEntry>) {
    let mut entries = Vec::new();
    if let Some(rewritten) =
        try_sanitize_nested_json_str(text, loc, engine, policy, salt, depth, &mut entries)
    {
        return (rewritten, entries);
    }
    apply_redaction_to_text(text, engine, None, false, policy, salt, loc)
}
