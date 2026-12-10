use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use super::finding::{ArtifactFormat, RedactionSuggestion};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactOutcomeStatus {
    Sanitized,
    CopiedClean,
    CopiedUninspected,
    OmittedUninspected,
    Skipped,
    FailedToSanitize,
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
}
