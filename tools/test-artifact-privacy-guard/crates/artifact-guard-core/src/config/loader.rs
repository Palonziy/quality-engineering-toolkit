use std::collections::HashMap;
use std::fs;
use std::path::Path;

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::{Regex, RegexBuilder};

use crate::detectors::rule_catalog;
use crate::error::GuardError;
use crate::model::{Confidence, FindingCategory, RedactionSuggestion, Severity};

use super::schema::{PolicyConfig, RuleSuppressionEntry};

const MAX_POLICY_FILE_BYTES: u64 = 1024 * 1024;
const MAX_REGEX_SIZE_LIMIT: usize = 256 * 1024;
const KNOWN_REGIONS: &[&str] = &["intl", "uz", "ru", "us"];
pub const MAX_ARCHIVE_DEPTH_LIMIT: usize = 8;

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
    if config.scan.max_archive_depth == 0 || config.scan.max_archive_depth > MAX_ARCHIVE_DEPTH_LIMIT
    {
        return Err(GuardError::PolicyValidation(format!(
            "scan.max_archive_depth must be between 1 and {MAX_ARCHIVE_DEPTH_LIMIT} (1 = do not open archives nested inside archives)"
        )));
    }
    for region in &config.detectors.pii.regions {
        if !KNOWN_REGIONS
            .iter()
            .any(|known| known.eq_ignore_ascii_case(region))
        {
            return Err(GuardError::PolicyValidation(format!(
                "Unknown detectors.pii.regions entry '{region}'; expected one of: {}",
                KNOWN_REGIONS.join(", ")
            )));
        }
    }
    let entropy = &config.detectors.entropy;
    if !entropy.min_shannon_bits_per_char.is_finite()
        || entropy.min_shannon_bits_per_char <= 0.0
        || entropy.min_shannon_bits_per_char > 8.0
    {
        return Err(GuardError::PolicyValidation(
            "detectors.entropy.min_shannon_bits_per_char must be a finite number in (0, 8]"
                .to_string(),
        ));
    }
    if entropy.min_length < 8 || entropy.min_length > 4096 {
        return Err(GuardError::PolicyValidation(
            "detectors.entropy.min_length must be between 8 and 4096".to_string(),
        ));
    }
    if let Some(env_name) = &config.redaction.hash_salt_env
        && (env_name.trim().is_empty() || env_name.contains('=') || env_name.contains('\0'))
    {
        return Err(GuardError::PolicyValidation(
            "redaction.hash_salt_env must be a non-empty environment variable name".to_string(),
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
        if entry.pattern.trim().is_empty() {
            return Err(GuardError::PolicyValidation(
                "Every allowlisted_values entry must provide a non-empty pattern".to_string(),
            ));
        }
        // Validate the user's pattern on its own first so the error names it verbatim,
        // then compile the anchored form: an allowlist entry must match the whole value.
        build_bounded_regex(&entry.pattern, "exclusions.allowlisted_values")?;
        let anchored = format!("^(?:{})$", entry.pattern);
        allowlisted_values.push(CompiledValueAllowlist {
            regex: build_bounded_regex(&anchored, "exclusions.allowlisted_values")?,
            reason: entry.reason.clone(),
        });
    }

    let builtin_ids: Vec<String> = rule_catalog().into_iter().map(|r| r.id).collect();
    let mut custom_ids: Vec<&str> = Vec::with_capacity(config.detectors.custom.len());
    for rule in &config.detectors.custom {
        let id = rule.id.trim();
        if id.is_empty() {
            return Err(GuardError::PolicyValidation(
                "Custom rule id must not be empty".to_string(),
            ));
        }
        if builtin_ids.iter().any(|b| b == id) {
            return Err(GuardError::PolicyValidation(format!(
                "Custom rule id '{id}' collides with a built-in rule id"
            )));
        }
        if custom_ids.contains(&id) {
            return Err(GuardError::PolicyValidation(format!(
                "Custom rule id '{id}' is defined more than once"
            )));
        }
        custom_ids.push(id);
    }

    let mut suppressed_rules = HashMap::new();
    for RuleSuppressionEntry { rule_id, reason } in &config.exclusions.allowlisted_rules {
        if reason.trim().is_empty() {
            return Err(GuardError::PolicyValidation(format!(
                "Suppression for rule '{rule_id}' must specify a non-empty reason"
            )));
        }
        if !builtin_ids.iter().any(|b| b == rule_id) && !custom_ids.contains(&rule_id.as_str()) {
            return Err(GuardError::PolicyValidation(format!(
                "exclusions.allowlisted_rules references unknown rule id '{rule_id}' (see `artifact-guard rules list`)"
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
        custom_rules.push(CompiledCustomRule {
            id: rule.id.trim().to_string(),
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
  # 1 = archives nested inside archives are reported as uninspected members (max 8)
  max_archive_depth: 1
  follow_symlinks: false
  parallelism: 4
  # .gitignore / .ignore / .artifactguardignore are honoured only when this is true;
  # files they hide are then listed as skipped in the coverage report
  respect_ignore_files: false

formats:
  playwright_trace: true
  har: true
  newman: true
  allure: true
  junit_xml: true
  logs_and_text: true
  generic_archives: false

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
  # fail closed: unreadable/corrupt/unsafe artifacts fail the gate
  fail_on_parse_error: true
  # fail closed: files skipped for exceeding scan.max_file_mb fail the gate
  fail_on_skipped: true
  # fail closed: scanning zero artifacts fails the gate (CLI opt-out: --allow-empty)
  fail_on_no_artifacts: true
  # strict coverage (also --fail-on-uninspected): uninspected or partially inspected
  # artifacts, unfollowed symlinks and files hidden by ignore rules fail the gate
  fail_on_uninspected_media: false
  allow_critical_suppression: false

redaction:
  mode: copy
  default_action: replace
  replacement: "[REDACTED]"
  # hash action needs a secret salt: set hash_salt_env to the NAME of an environment
  # variable; without it the hash action falls back to replace with a warning
  # hash_salt_env: ARTIFACT_GUARD_HASH_SALT
  # copy_uninspected | omit | fail
  uninspected_media: copy_uninspected
  # withhold | quarantine: what to do when a sanitized output still has findings
  on_residual: withhold
  emit_manifest: true
"#
}
