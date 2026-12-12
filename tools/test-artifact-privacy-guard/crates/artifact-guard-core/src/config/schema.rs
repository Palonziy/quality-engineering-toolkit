use serde::{Deserialize, Serialize};

use crate::model::{Confidence, FindingCategory, RedactionSuggestion, Severity};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub version: u32,
    pub scan: ScanLimitsConfig,
    pub formats: FormatTogglesConfig,
    pub detectors: DetectorsConfig,
    pub exclusions: ExclusionConfig,
    pub policy: GovernancePolicyConfig,
    pub redaction: RedactionPolicyConfig,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            version: 1,
            scan: ScanLimitsConfig::default(),
            formats: FormatTogglesConfig::default(),
            detectors: DetectorsConfig::default(),
            exclusions: ExclusionConfig::default(),
            policy: GovernancePolicyConfig::default(),
            redaction: RedactionPolicyConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanLimitsConfig {
    pub max_file_mb: u64,
    pub max_entry_uncompressed_mb: u64,
    pub max_total_uncompressed_mb: u64,
    pub max_archive_entries: usize,
    pub max_compression_ratio: u64,
    pub max_archive_depth: usize,
    pub follow_symlinks: bool,
    pub parallelism: usize,
    pub respect_ignore_files: bool,
}

impl Default for ScanLimitsConfig {
    fn default() -> Self {
        Self {
            max_file_mb: 100,
            max_entry_uncompressed_mb: 50,
            max_total_uncompressed_mb: 500,
            max_archive_entries: 5000,
            max_compression_ratio: 100,
            max_archive_depth: 1,
            follow_symlinks: false,
            parallelism: 4,
            // Ignore files are opt-in: an attacker-controlled `.ignore` must never hide
            // artifacts from a privacy gate by default.
            respect_ignore_files: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct FormatTogglesConfig {
    pub playwright_trace: bool,
    pub har: bool,
    pub newman: bool,
    pub allure: bool,
    pub junit_xml: bool,
    pub logs_and_text: bool,
    pub generic_archives: bool,
}

impl Default for FormatTogglesConfig {
    fn default() -> Self {
        Self {
            playwright_trace: true,
            har: true,
            newman: true,
            allure: true,
            junit_xml: true,
            logs_and_text: true,
            generic_archives: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SeverityThresholdConfig {
    pub enabled: bool,
    pub min_severity: Severity,
}

impl Default for SeverityThresholdConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_severity: Severity::Low,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PiiDetectorConfig {
    pub enabled: bool,
    pub min_severity: Severity,
    pub regions: Vec<String>,
    pub detect_ip_addresses: bool,
    pub allow_test_cards_as_low: bool,
}

impl Default for PiiDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_severity: Severity::Low,
            regions: vec![
                "intl".to_string(),
                "uz".to_string(),
                "ru".to_string(),
                "us".to_string(),
            ],
            detect_ip_addresses: false,
            allow_test_cards_as_low: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct EntropyDetectorConfig {
    pub enabled: bool,
    pub min_shannon_bits_per_char: f64,
    pub min_length: usize,
    pub context_only: bool,
}

impl Default for EntropyDetectorConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            min_shannon_bits_per_char: 4.3,
            min_length: 20,
            context_only: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomRuleConfig {
    pub id: String,
    #[serde(default)]
    pub description: String,
    pub pattern: String,
    #[serde(default = "default_custom_category")]
    pub category: FindingCategory,
    #[serde(default = "default_custom_severity")]
    pub severity: Severity,
    #[serde(default = "default_custom_confidence")]
    pub confidence: Confidence,
    #[serde(default = "default_custom_action")]
    pub redact_action: PolicyRedactionAction,
}

fn default_custom_category() -> FindingCategory {
    FindingCategory::Custom
}
fn default_custom_severity() -> Severity {
    Severity::High
}
fn default_custom_confidence() -> Confidence {
    Confidence::ConfirmedFormat
}
fn default_custom_action() -> PolicyRedactionAction {
    PolicyRedactionAction::Replace
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DetectorsConfig {
    pub secrets: SeverityThresholdConfig,
    pub credentials: SeverityThresholdConfig,
    pub pii: PiiDetectorConfig,
    pub entropy: EntropyDetectorConfig,
    pub custom: Vec<CustomRuleConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValueAllowlistEntry {
    pub pattern: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSuppressionEntry {
    pub rule_id: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ExclusionConfig {
    pub paths: Vec<String>,
    pub allowlisted_values: Vec<ValueAllowlistEntry>,
    pub allowlisted_rules: Vec<RuleSuppressionEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GovernancePolicyConfig {
    pub fail_on: Vec<Severity>,
    /// Fail when an artifact could not be read, parsed, or safely opened (default: true).
    pub fail_on_parse_error: bool,
    /// Strict coverage: fail on uninspected or partially inspected artifacts, unfollowed
    /// symlinks, and files hidden by ignore rules (default: false).
    pub fail_on_uninspected_media: bool,
    pub allow_critical_suppression: bool,
    /// Fail when a file was skipped because it exceeds `scan.max_file_mb` (default: true).
    pub fail_on_skipped: bool,
    /// Fail when the scan roots contain no artifacts at all (default: true).
    pub fail_on_no_artifacts: bool,
}

impl Default for GovernancePolicyConfig {
    fn default() -> Self {
        Self {
            fail_on: vec![Severity::Critical, Severity::High],
            fail_on_parse_error: true,
            fail_on_uninspected_media: false,
            allow_critical_suppression: false,
            fail_on_skipped: true,
            fail_on_no_artifacts: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyRedactionAction {
    Replace,
    PartialMask,
    Hash,
    DropField,
}

impl From<PolicyRedactionAction> for RedactionSuggestion {
    fn from(value: PolicyRedactionAction) -> Self {
        match value {
            PolicyRedactionAction::Replace => Self::Replace,
            PolicyRedactionAction::PartialMask => Self::PartialMask,
            PolicyRedactionAction::Hash => Self::Hash,
            PolicyRedactionAction::DropField => Self::DropField,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionMode {
    Copy,
    DryRun,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UninspectedMediaMode {
    CopyUninspected,
    Omit,
    Fail,
}

/// What to do with a sanitized output whose re-scan still reports findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResidualMode {
    /// Do not write the output at all (default).
    Withhold,
    /// Write the output under `<output>/_quarantine/` for manual review.
    Quarantine,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactionPolicyConfig {
    pub mode: RedactionMode,
    pub default_action: PolicyRedactionAction,
    pub replacement: String,
    pub hash_salt_env: Option<String>,
    pub uninspected_media: UninspectedMediaMode,
    pub emit_manifest: bool,
    pub on_residual: ResidualMode,
}

impl Default for RedactionPolicyConfig {
    fn default() -> Self {
        Self {
            mode: RedactionMode::Copy,
            default_action: PolicyRedactionAction::Replace,
            replacement: "[REDACTED]".to_string(),
            hash_salt_env: None,
            uninspected_media: UninspectedMediaMode::CopyUninspected,
            emit_manifest: true,
            on_residual: ResidualMode::Withhold,
        }
    }
}
