use std::collections::BTreeMap;

use crate::config::{PolicyRedactionAction, RedactionPolicyConfig};
use crate::detectors::{DetectionEngine, SpanMatch, hash_value, partial_mask};
use crate::model::{FieldRedactionEntry, FindingCategory, RedactionSuggestion};

#[must_use]
pub fn resolve_salt(policy: &RedactionPolicyConfig) -> String {
    if let Some(env_name) = &policy.hash_salt_env
        && let Ok(val) = std::env::var(env_name)
        && !val.is_empty()
    {
        return val;
    }
    "artifact-guard-ephemeral-default-salt".to_string()
}

#[must_use]
pub fn resolve_effective_action(
    policy: &RedactionPolicyConfig,
    span: &SpanMatch,
) -> RedactionSuggestion {
    match policy.default_action {
        PolicyRedactionAction::Replace => RedactionSuggestion::Replace,
        PolicyRedactionAction::Hash => RedactionSuggestion::Hash,
        PolicyRedactionAction::DropField => RedactionSuggestion::DropField,
        PolicyRedactionAction::PartialMask => match span.category {
            // Never partially reveal high-risk secrets or credentials.
            FindingCategory::Secret
            | FindingCategory::Credential
            | FindingCategory::NetworkExposure => RedactionSuggestion::Replace,
            FindingCategory::Pii | FindingCategory::Custom => RedactionSuggestion::PartialMask,
        },
    }
}

#[must_use]
pub fn format_replacement(
    raw_value: &str,
    span: &SpanMatch,
    action: RedactionSuggestion,
    policy: &RedactionPolicyConfig,
    salt: &str,
) -> String {
    match action {
        RedactionSuggestion::Replace | RedactionSuggestion::DropField => policy.replacement.clone(),
        RedactionSuggestion::PartialMask => partial_mask(raw_value, span.category),
        RedactionSuggestion::Hash => hash_value(raw_value, salt),
    }
}

pub fn apply_redaction_to_text(
    text: &str,
    engine: &DetectionEngine,
    field_name: Option<&str>,
    skip_entropy: bool,
    policy: &RedactionPolicyConfig,
    salt: &str,
    location_label: &str,
) -> (String, Vec<FieldRedactionEntry>) {
    let out = engine.detect(text, field_name, skip_entropy);
    if out.matches.is_empty() {
        return (text.to_string(), Vec::new());
    }

    let mut matches = out.matches;
    matches.sort_by_key(|m| (m.start, m.end));

    let mut rewritten = String::with_capacity(text.len());
    let mut cursor = 0usize;
    let mut counts: BTreeMap<(String, String), (RedactionSuggestion, usize)> = BTreeMap::new();

    for m in &matches {
        if m.start < cursor || m.end > text.len() || m.start >= m.end {
            continue;
        }
        if !text.is_char_boundary(m.start) || !text.is_char_boundary(m.end) {
            continue;
        }
        rewritten.push_str(&text[cursor..m.start]);
        let raw = &text[m.start..m.end];
        let action = resolve_effective_action(policy, m);
        let replacement = format_replacement(raw, m, action, policy, salt);
        rewritten.push_str(&replacement);
        cursor = m.end;

        let key = (m.rule_id.clone(), location_label.to_string());
        let entry = counts.entry(key).or_insert((action, 0));
        entry.1 += 1;
    }
    rewritten.push_str(&text[cursor..]);

    let entries = counts
        .into_iter()
        .map(
            |((rule_id, location), (action, count))| FieldRedactionEntry {
                rule_id,
                location,
                action,
                count,
            },
        )
        .collect();

    (rewritten, entries)
}
