use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::finding::{ArtifactFormat, RedactionSuggestion, Severity};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOutcomeStatus {
    Sanitized,
    CopiedClean,
    CopiedUninspected,
    OmittedUninspected,
    Skipped,
    FailedToSanitize,
    /// Sanitized output still contained findings and was written to the quarantine
    /// directory instead of the output tree (`redaction.on_residual: quarantine`).
    Quarantined,
}

/// A finding that was still present when the sanitized output was re-scanned.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResidualFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub location: String,
    pub masked_preview: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FieldRedactionEntry {
    pub rule_id: String,
    pub location: String,
    pub action: RedactionSuggestion,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactChangeRecord {
    pub source_path: PathBuf,
    pub output_path: Option<PathBuf>,
    pub format: ArtifactFormat,
    pub status: ArtifactOutcomeStatus,
    pub total_redactions: usize,
    pub note: Option<String>,
    pub changes: Vec<FieldRedactionEntry>,
    /// True only when the output was written and its re-scan found nothing.
    #[serde(default)]
    pub verified_clean: bool,
    /// Findings still present in the sanitized output (empty when verified clean).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub residual_findings: Vec<ResidualFinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedactionManifest {
    pub schema_version: String,
    pub generated_at_unix_s: u64,
    pub tool_name: String,
    pub tool_version: String,
    pub output_root: PathBuf,
    pub semantic_equivalence_disclaimer: String,
    pub total_files_processed: usize,
    pub sanitized_files: usize,
    pub copied_clean_files: usize,
    pub uninspected_files: usize,
    pub failed_files: usize,
    pub entries: Vec<ArtifactChangeRecord>,
    /// Run-level notices (for example a hash action that fell back to replacement).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}
