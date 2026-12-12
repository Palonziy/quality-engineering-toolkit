use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::finding::{ArtifactFormat, Finding, Severity, SuppressedFinding};

pub const REPORT_SCHEMA_VERSION: &str = "1.0.0";
pub const TOOL_NAME: &str = "test-artifact-privacy-guard";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileCoverageStatus {
    Inspected,
    PartiallyInspected,
    Uninspected,
    Skipped,
    Error,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UninspectedArtifact {
    pub path: PathBuf,
    pub format: ArtifactFormat,
    pub status: FileCoverageStatus,
    pub reason: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoverageWarning {
    pub path: PathBuf,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CoverageSummary {
    pub total_discovered: usize,
    pub inspected_files: usize,
    pub partially_inspected_files: usize,
    pub uninspected_files: usize,
    pub skipped_files: usize,
    pub error_files: usize,
    pub uninspected_details: Vec<UninspectedArtifact>,
    pub warnings: Vec<CoverageWarning>,
    /// Files skipped because they exceed `scan.max_file_mb` (subset of `skipped_files`).
    #[serde(default)]
    pub oversize_files: usize,
    /// Files hidden by `.gitignore` / `.ignore` / `.artifactguardignore` rules when
    /// `scan.respect_ignore_files` is enabled (subset of `skipped_files`).
    #[serde(default)]
    pub ignored_files: usize,
    /// Files excluded by `exclusions.paths` (subset of `skipped_files`).
    #[serde(default)]
    pub excluded_files: usize,
    /// Symbolic links that were not followed (subset of `skipped_files`).
    #[serde(default)]
    pub symlink_files: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateCheck {
    pub rule: String,
    pub passed: bool,
    pub actual: String,
    pub threshold: String,
    pub message: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateResult {
    pub configured: bool,
    pub passed: bool,
    pub checks: Vec<GateCheck>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanMetrics {
    pub duration_ms: u64,
    pub total_bytes_inspected: u64,
    pub total_findings: usize,
    pub counts_by_severity: BTreeMap<Severity, usize>,
    pub suppressed_count: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanReport {
    pub schema_version: String,
    pub generated_at_unix_s: u64,
    pub tool_name: String,
    pub tool_version: String,
    pub offline_only: bool,
    pub scan_roots: Vec<PathBuf>,
    pub coverage: CoverageSummary,
    pub metrics: ScanMetrics,
    pub findings: Vec<Finding>,
    pub suppressed_findings: Vec<SuppressedFinding>,
    pub limitations_notice: String,
    pub gate: GateResult,
}
