use std::collections::HashSet;
use std::io::{Read, Seek};
use std::path::{Component, Path};

use zip::ZipArchive;

use crate::config::ScanLimitsConfig;
use crate::error::GuardError;

#[derive(Debug, Clone)]
pub struct ZipMemberData {
    pub index: usize,
    pub name: String,
    pub compression: zip::CompressionMethod,
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct ZipInspectionSummary {
    pub members: Vec<ZipMemberData>,
    pub duplicate_names: Vec<String>,
    pub warnings: Vec<String>,
}

/// Validates ZIP entry names strictly against Zip Slip (`../`, leading slashes, Windows drives, null bytes).
#[must_use]
pub fn is_safe_zip_entry_name(raw_name: &str) -> bool {
    if raw_name.is_empty() || raw_name.contains('\0') {
        return false;
    }
    if raw_name.starts_with('/') || raw_name.starts_with('\\') {
        return false;
    }
    let normalized = raw_name.replace('\\', "/");
    let p = Path::new(&normalized);
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    true
}

pub fn read_safe_zip_members<R: Read + Seek>(
    reader: R,
    archive_label: &str,
    limits: &ScanLimitsConfig,
) -> Result<ZipInspectionSummary, GuardError> {
    let mut archive = ZipArchive::new(reader).map_err(|e| GuardError::InputParse {
        path: archive_label.to_string(),
        detail: format!("Corrupt or unreadable ZIP archive: {e}"),
    })?;

    let entry_count = archive.len();
    if entry_count > limits.max_archive_entries {
        return Err(GuardError::SafetyLimitExceeded {
            path: archive_label.to_string(),
            limit: "max_archive_entries".to_string(),
            detail: format!(
                "Archive contains {entry_count} entries, exceeding limit {}",
                limits.max_archive_entries
            ),
        });
    }

    let max_entry_bytes = limits.max_entry_uncompressed_mb.saturating_mul(1024 * 1024);
    let max_total_bytes = limits.max_total_uncompressed_mb.saturating_mul(1024 * 1024);
    let mut total_uncompressed: u64 = 0;

    let mut seen_names = HashSet::with_capacity(entry_count);
    let mut duplicate_names = Vec::new();
    let mut warnings = Vec::new();
    let mut members = Vec::with_capacity(entry_count);

    for idx in 0..entry_count {
        let entry = archive.by_index(idx).map_err(|e| GuardError::InputParse {
            path: archive_label.to_string(),
            detail: format!("Failed to read ZIP entry #{idx}: {e}"),
        })?;

        let raw_name = entry
            .name()
            .map_err(|e| GuardError::InputParse {
                path: archive_label.to_string(),
                detail: format!("Invalid ZIP entry name at #{idx}: {e}"),
            })?
            .into_owned();
        if entry.enclosed_name().is_none() || !is_safe_zip_entry_name(&raw_name) {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "zip_slip_path_validation".to_string(),
                detail: format!("Unsafe archive member path detected: '{raw_name}'"),
            });
        }

        if entry.is_dir() {
            continue;
        }

        if !seen_names.insert(raw_name.clone()) {
            duplicate_names.push(raw_name.clone());
            warnings.push(format!(
                "Duplicate ZIP member path '{raw_name}' at index {idx}"
            ));
        }

        let declared_size = entry.size();
        if declared_size > max_entry_bytes {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "max_entry_uncompressed_mb".to_string(),
                detail: format!(
                    "Member '{raw_name}' declares {declared_size} bytes (> {} MB)",
                    limits.max_entry_uncompressed_mb
                ),
            });
        }

        let compressed_size = entry.compressed_size().max(1);
        if declared_size > 4096 && (declared_size / compressed_size) > limits.max_compression_ratio
        {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "max_compression_ratio".to_string(),
                detail: format!(
                    "Suspicious compression ratio ({}:1) on '{raw_name}'",
                    declared_size / compressed_size
                ),
            });
        }

        let remaining_budget = max_total_bytes.saturating_sub(total_uncompressed);
        let read_cap = max_entry_bytes.min(remaining_budget);
        let compression = entry.compression();

        let mut buf = Vec::with_capacity(declared_size.min(64 * 1024) as usize);
        let read_res = entry.take(read_cap.saturating_add(1)).read_to_end(&mut buf);
        read_res.map_err(|e| GuardError::InputParse {
            path: format!("{archive_label}!{raw_name}"),
            detail: format!("Decompression error: {e}"),
        })?;

        let actual_len = buf.len() as u64;
        if actual_len > max_entry_bytes {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "max_entry_uncompressed_mb".to_string(),
                detail: format!("Actual decompressed size of '{raw_name}' exceeded limit"),
            });
        }
        if actual_len > 4096 && (actual_len / compressed_size) > limits.max_compression_ratio {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "max_compression_ratio".to_string(),
                detail: format!(
                    "Actual decompression ratio ({}:1) of '{raw_name}' exceeded {} :1",
                    actual_len / compressed_size,
                    limits.max_compression_ratio
                ),
            });
        }

        total_uncompressed = total_uncompressed.saturating_add(actual_len);
        if total_uncompressed > max_total_bytes {
            return Err(GuardError::SafetyLimitExceeded {
                path: archive_label.to_string(),
                limit: "max_total_uncompressed_mb".to_string(),
                detail: format!(
                    "Total archive uncompressed size exceeded {} MB",
                    limits.max_total_uncompressed_mb
                ),
            });
        }

        members.push(ZipMemberData {
            index: idx,
            name: raw_name,
            compression,
            bytes: buf,
        });
    }

    Ok(ZipInspectionSummary {
        members,
        duplicate_names,
        warnings,
    })
}
