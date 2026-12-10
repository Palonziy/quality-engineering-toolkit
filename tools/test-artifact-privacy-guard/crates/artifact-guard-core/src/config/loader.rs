use std::collections::HashMap;
use std::fs;
use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::{Regex, RegexBuilder};

use crate::error::GuardError;
use crate::model::{Confidence, FindingCategory, RedactionSuggestion, Severity};

use super::schema::{PolicyConfig, RuleSuppressionEntry};

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
const MAX_REGEX_SIZE_LIMIT: usize = 256 * 1024;

#[derive(Debug, Clone)]
pub struct CompiledCustomRule {
    pub id: String,
    pub description: String,
    pub regex: Regex,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub redact_action: RedactionSuggestion,
}

#[derive(Debug, Clone)]
pub struct CompiledValueAllowlist {
    pub regex: Regex,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub config: PolicyConfig,
    pub excluded_paths: GlobSet,
    pub allowlisted_values: Vec<CompiledValueAllowlist>,
    pub suppressed_rules: HashMap<String, String>,
    pub custom_rules: Vec<CompiledCustomRule>,
}

pub fn parse_policy_str(raw: &str, ext: &str) -> Result<PolicyConfig, GuardError> {
    let lower = ext.to_ascii_lowercase();
    let cfg: PolicyConfig = match lower.as_str() {
        "toml" => toml::from_str(raw)
            .map_err(|e| GuardError::PolicyValidation(format!("Invalid TOML policy: {e}")))?,
        "yaml" | "yml" | "" => serde_norway::from_str(raw)
            .map_err(|e| GuardError::PolicyValidation(format!("Invalid YAML policy: {e}")))?,
        other => {
            return Err(GuardError::PolicyValidation(format!(
                "Unsupported policy extension '{other}'; expected .yaml, .yml, or .toml"
            )));
        }
    };
    Ok(cfg)
}

pub fn load_policy_from_file(path: &Path) -> Result<CompiledPolicy, GuardError> {
    let raw_str_path = path.to_string_lossy();
    if raw_str_path.contains('\0') {
        return Err(GuardError::PolicyValidation(
            "Policy path contains null byte".to_string(),
        ));
    }
    let meta = fs::metadata(path).map_err(|e| {
        GuardError::PolicyValidation(format!("Cannot stat policy file '{}': {e}", path.display()))
    })?;
    if !meta.is_file() {
        return Err(GuardError::PolicyValidation(format!(
            "Policy path '{}' is not a regular file",
            path.display()
        )));
    }
    if meta.len() > MAX_POLICY_FILE_BYTES {
        return Err(GuardError::PolicyValidation(format!(
            "Policy file '{}' exceeds max allowed 1 MB limit",
            path.display()
        )));
    }
    let raw = fs::read_to_string(path).map_err(|e| {
        GuardError::PolicyValidation(format!("Cannot read policy file '{}': {e}", path.display()))
    })?;
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("yaml");
    let cfg = parse_policy_str(&raw, ext)?;
    validate_policy(cfg)
}

fn build_bounded_regex(pattern: &str, label: &str) -> Result<Regex, GuardError> {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_SIZE_LIMIT)
        .dfa_size_limit(MAX_REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| {
            GuardError::PolicyValidation(format!("Invalid regex in {label} '{pattern}': {e}"))
        })
}

fn looks_like_critical_rule(rule_id: &str) -> bool {
    rule_id.starts_with("secret.") || rule_id.starts_with("credential.")
}

pub fn validate_policy(config: PolicyConfig) -> Result<CompiledPolicy, GuardError> {
    if config.version != 1 {
        return Err(GuardError::PolicyValidation(format!(
            "Unsupported policy version {}; only version 1 is supported",
            config.version
        )));
    }

    if config.scan.max_file_mb == 0 || config.scan.max_file_mb > 2048 {
        return Err(GuardError::PolicyValidation(
            "scan.max_file_mb must be between 1 and 2048".to_string(),
        ));
    }
    if config.scan.max_entry_uncompressed_mb == 0
        || config.scan.max_total_uncompressed_mb == 0
        || config.scan.max_archive_entries == 0
        || config.scan.max_compression_ratio == 0
    {
        return Err(GuardError::PolicyValidation(
            "Archive size, entry count, and ratio limits must be positive integers".to_string(),
        ));
    }
    if config.scan.parallelism == 0 || config.scan.parallelism > 64 {
        return Err(GuardError::PolicyValidation(
            "scan.parallelism must be between 1 and 64".to_string(),
        ));
    }
    if config.redaction.replacement.trim().is_empty() {
        return Err(GuardError::PolicyValidation(
            "redaction.replacement must not be empty".to_string(),
        ));
    }

    let mut glob_builder = GlobSetBuilder::new();
    for raw_glob in &config.exclusions.paths {
        let glob = Glob::new(raw_glob).map_err(|e| {
            GuardError::PolicyValidation(format!("Invalid exclusion glob '{raw_glob}': {e}"))
        })?;
        glob_builder.add(glob);
    }
    let excluded_paths = glob_builder.build().map_err(|e| {
        GuardError::PolicyValidation(format!("Failed to build exclusion glob set: {e}"))
    })?;

    let mut allowlisted_values = Vec::with_capacity(config.exclusions.allowlisted_values.len());
    for entry in &config.exclusions.allowlisted_values {
        if entry.reason.trim().is_empty() {
            return Err(GuardError::PolicyValidation(
                "Every allowlisted_values entry must provide a non-empty reason".to_string(),
            ));
        }
        allowlisted_values.push(CompiledValueAllowlist {
            regex: build_bounded_regex(&entry.pattern, "exclusions.allowlisted_values")?,
            reason: entry.reason.clone(),
        });
    }

    let mut suppressed_rules = HashMap::new();
    for RuleSuppressionEntry { rule_id, reason } in &config.exclusions.allowlisted_rules {
        if reason.trim().is_empty() {
            return Err(GuardError::PolicyValidation(format!(
                "Suppression for rule '{rule_id}' must specify a non-empty reason"
            )));
        }
        if looks_like_critical_rule(rule_id) && !config.policy.allow_critical_suppression {
            return Err(GuardError::PolicyValidation(format!(
                "Cannot suppress secret/credential rule '{rule_id}' unless policy.allow_critical_suppression is true"
            )));
        }
        suppressed_rules.insert(rule_id.clone(), reason.clone());
    }

    let mut custom_rules = Vec::with_capacity(config.detectors.custom.len());
    for rule in &config.detectors.custom {
        if rule.id.trim().is_empty() {
            return Err(GuardError::PolicyValidation(
                "Custom rule id must not be empty".to_string(),
            ));
        }
        custom_rules.push(CompiledCustomRule {
            id: rule.id.clone(),
            description: rule.description.clone(),
            regex: build_bounded_regex(&rule.pattern, &format!("detectors.custom[{}]", rule.id))?,
            category: rule.category,
            severity: rule.severity,
            confidence: rule.confidence,
            redact_action: rule.redact_action.into(),
        });
    }

    Ok(CompiledPolicy {
        config,
        excluded_paths,
        allowlisted_values,
        suppressed_rules,
        custom_rules,
    })
}

#[must_use]
pub fn starter_policy_yaml() -> &'static str {
    r#"version: 1

scan:
  max_file_mb: 100
  max_entry_uncompressed_mb: 50
  max_total_uncompressed_mb: 500
  max_archive_entries: 5000
  max_compression_ratio: 100
  max_archive_depth: 1
  follow_symlinks: false
  parallelism: 4
  respect_ignore_files: true

detectors:
  # min_severity = lowest severity reported for the detector family
  secrets:
    enabled: true
    min_severity: low
  credentials:
    enabled: true
    min_severity: low
  pii:
    enabled: true
    min_severity: low
    regions: [intl, uz, ru, us]
    detect_ip_addresses: false
    allow_test_cards_as_low: true
  entropy:
    enabled: true
    min_shannon_bits_per_char: 4.3
    min_length: 20
    context_only: true
  custom: []

exclusions:
  paths:
    - "**/node_modules/**"
  allowlisted_values: []
  allowlisted_rules: []

policy:
  fail_on: [critical, high]
  fail_on_parse_error: false
  fail_on_uninspected_media: false
  allow_critical_suppression: false

redaction:
  mode: copy
  default_action: replace
  replacement: "[REDACTED]"
  uninspected_media: copy_uninspected
  emit_manifest: true
"#
}
