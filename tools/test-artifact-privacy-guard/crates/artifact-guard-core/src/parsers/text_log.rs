use crate::model::{ArtifactFormat, ArtifactLocation, FileCoverageStatus};

use super::{InspectableSegment, ParsedArtifact};

/// Line-oriented inspection of logs and plain text. Invalid UTF-8 is replaced lossily
/// (never silently dropped) and reported as a warning.
#[must_use]
pub fn parse_text(bytes: &[u8]) -> ParsedArtifact {
    let mut warnings = Vec::new();
    if std::str::from_utf8(bytes).is_err() {
        warnings.push(
            "Invalid UTF-8 byte sequences were replaced with U+FFFD before inspection".to_string(),
        );
    }
    let text = String::from_utf8_lossy(bytes);

    let segments = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(idx, line)| InspectableSegment {
            location: ArtifactLocation::TextSpan {
                line: idx + 1,
                column: 1,
                context_key: None,
            },
            field_name: None,
            field_path: None,
            text: line.to_string(),
            line_offset: idx + 1,
            is_sensitive_context: false,
            skip_generic_entropy: false,
        })
        .collect();

    ParsedArtifact {
        format: ArtifactFormat::TextLog,
        status: FileCoverageStatus::Inspected,
        segments,
        warnings,
        discovered_attachments: Vec::new(),
        uninspected_reason: None,
    }
}
