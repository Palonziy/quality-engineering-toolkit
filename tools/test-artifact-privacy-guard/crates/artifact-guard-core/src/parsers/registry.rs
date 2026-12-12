use std::io::Cursor;
use std::path::Path;

use crate::config::{FormatTogglesConfig, ScanLimitsConfig};
use crate::error::GuardError;
use crate::model::ArtifactFormat;

use super::{ParsedArtifact, allure, har, junit_xml, newman, playwright_trace, text_log};

const BINARY_EXTS: &[&str] = &[
    "png", "jpg", "jpeg", "gif", "webp", "bmp", "ico", "tif", "tiff", "mp4", "webm", "mov", "avi",
    "mkv", "mp3", "wav", "ogg", "flac", "pdf", "woff", "woff2", "ttf", "otf", "eot", "wasm", "gz",
    "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "exe", "dll", "so", "dylib", "bin", "class",
];

pub const BINARY_UNINSPECTED_REASON: &str = "Binary/media artifact (image, video, audio, PDF, font, archive, or executable) is not inspected; OCR and media analysis are out of scope";

#[must_use]
pub fn extension_lower(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase()
}

#[must_use]
pub fn is_zip_bytes(path: &Path, bytes: &[u8]) -> bool {
    extension_lower(path) == "zip" || bytes.starts_with(b"PK\x03\x04")
}

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Returns `Some(true)` for a readable archive containing Playwright trace streams,
/// `Some(false)` for a readable archive without them, and `None` if it cannot be opened.
fn zip_playwright_probe(bytes: &[u8]) -> Option<bool> {
    let archive = zip::ZipArchive::new(Cursor::new(bytes)).ok()?;
    Some(archive.file_names().any(|res| {
        res.as_deref()
            .is_ok_and(playwright_trace::is_ndjson_trace_member)
    }))
}

#[must_use]
pub fn sniff_format(path: &Path, bytes: &[u8], formats: &FormatTogglesConfig) -> ArtifactFormat {
    let ext = extension_lower(path);
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();

    if is_zip_bytes(path, bytes) {
        return match zip_playwright_probe(bytes) {
            Some(true) if formats.playwright_trace => ArtifactFormat::PlaywrightTraceZip,
            Some(_) if formats.generic_archives => ArtifactFormat::Unknown,
            Some(_) => ArtifactFormat::BinaryMedia,
            // Unreadable archive: route to the archive parser so the corruption is reported.
            None => ArtifactFormat::Unknown,
        };
    }

    if BINARY_EXTS.contains(&ext.as_str()) {
        return ArtifactFormat::BinaryMedia;
    }
    let head = &bytes[..bytes.len().min(8192)];
    if head.contains(&0) {
        return ArtifactFormat::BinaryMedia;
    }

    let head_text = String::from_utf8_lossy(&bytes[..bytes.len().min(64 * 1024)]);
    let trimmed = head_text.trim_start();
    let looks_json = trimmed.starts_with('{');

    if formats.allure
        && (file_name.ends_with("-result.json") || file_name.ends_with("-container.json"))
    {
        return ArtifactFormat::AllureResult;
    }
    if formats.har
        && (ext == "har"
            || (looks_json && head_text.contains("\"log\"") && head_text.contains("\"entries\"")))
    {
        return ArtifactFormat::Har;
    }
    if formats.newman
        && looks_json
        && contains_bytes(bytes, b"\"run\"")
        && contains_bytes(bytes, b"\"executions\"")
    {
        return ArtifactFormat::NewmanReport;
    }
    if formats.junit_xml
        && (ext == "xml" || trimmed.starts_with("<?xml") || trimmed.starts_with("<testsuite"))
        && (head_text.contains("<testsuites") || head_text.contains("<testsuite"))
    {
        return ArtifactFormat::JunitXml;
    }
    if formats.logs_and_text {
        return ArtifactFormat::TextLog;
    }
    ArtifactFormat::Unknown
}

pub fn parse_artifact(
    label_path: &Path,
    abs_path: &Path,
    bytes: &[u8],
    format: ArtifactFormat,
    limits: &ScanLimitsConfig,
) -> Result<ParsedArtifact, GuardError> {
    let label = label_path.display().to_string();
    let max_decoded = usize::try_from(limits.max_entry_uncompressed_mb.saturating_mul(1024 * 1024))
        .unwrap_or(usize::MAX);

    match format {
        ArtifactFormat::PlaywrightTraceZip => {
            playwright_trace::parse_playwright_trace(bytes, &label, limits, max_decoded)
        }
        ArtifactFormat::Har => har::parse_har(&String::from_utf8_lossy(bytes), &label, max_decoded),
        ArtifactFormat::NewmanReport => {
            newman::parse_newman(&String::from_utf8_lossy(bytes), &label, max_decoded)
        }
        ArtifactFormat::AllureResult => {
            let name = abs_path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_ascii_lowercase();
            let record_type = if name.ends_with("-container.json") {
                "container"
            } else {
                "result"
            };
            allure::parse_allure(&String::from_utf8_lossy(bytes), abs_path, record_type)
        }
        ArtifactFormat::JunitXml => junit_xml::parse_junit_xml(bytes, label_path),
        ArtifactFormat::Json => {
            let val: serde_json::Value =
                serde_json::from_slice(bytes).map_err(|e| GuardError::InputParse {
                    path: label.clone(),
                    detail: format!("Invalid JSON artifact: {e}"),
                })?;
            let mut segments = Vec::new();
            super::json_walk::collect_json_segments(
                &val,
                "$",
                None,
                0,
                &|| crate::model::ArtifactLocation::TextSpan {
                    line: 1,
                    column: 1,
                    context_key: None,
                },
                &mut segments,
            );
            Ok(ParsedArtifact {
                format: ArtifactFormat::Json,
                status: crate::model::FileCoverageStatus::Inspected,
                segments,
                warnings: Vec::new(),
                discovered_attachments: Vec::new(),
                uninspected_reason: None,
            })
        }
        ArtifactFormat::ZipArchive => {
            let mut parsed =
                playwright_trace::parse_playwright_trace(bytes, &label, limits, max_decoded)?;
            parsed.format = ArtifactFormat::ZipArchive;
            Ok(parsed)
        }
        ArtifactFormat::TextLog => Ok(text_log::parse_text(bytes)),
        ArtifactFormat::BinaryMedia => Ok(ParsedArtifact::uninspected(
            ArtifactFormat::BinaryMedia,
            BINARY_UNINSPECTED_REASON,
        )),
        ArtifactFormat::Unknown => {
            if is_zip_bytes(abs_path, bytes) {
                let mut parsed =
                    playwright_trace::parse_playwright_trace(bytes, &label, limits, max_decoded)?;
                parsed.format = ArtifactFormat::Unknown;
                Ok(parsed)
            } else {
                Ok(ParsedArtifact::uninspected(
                    ArtifactFormat::Unknown,
                    "Artifact format disabled by policy formats configuration",
                ))
            }
        }
    }
}
