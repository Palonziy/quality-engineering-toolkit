pub mod allure;
pub mod har;
pub mod json_walk;
pub mod junit_xml;
pub mod newman;
pub mod playwright_trace;
pub mod registry;
pub mod text_log;

use std::path::PathBuf;

use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

pub const MAX_NESTED_DEPTH: usize = 128;

#[derive(Debug, Clone)]
pub struct InspectableSegment {
    pub location: ArtifactLocation,
    pub field_name: Option<String>,
    pub field_path: Option<String>,
    pub text: String,
    pub line_offset: usize,
    pub is_sensitive_context: bool,
    pub skip_generic_entropy: bool,
}

#[derive(Debug, Clone)]
pub struct ParsedArtifact {
    pub format: ArtifactFormat,
    pub status: FileCoverageStatus,
    pub segments: Vec<InspectableSegment>,
    pub warnings: Vec<String>,
    pub discovered_attachments: Vec<PathBuf>,
    pub uninspected_reason: Option<String>,
}

impl ParsedArtifact {
    #[must_use]
    pub fn uninspected(format: ArtifactFormat, reason: impl Into<String>) -> Self {
        Self {
            format,
            status: FileCoverageStatus::Uninspected,
            segments: Vec::new(),
            warnings: Vec::new(),
            discovered_attachments: Vec::new(),
            uninspected_reason: Some(reason.into()),
        }
    }
}
