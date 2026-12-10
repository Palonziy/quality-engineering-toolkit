use std::fs;
use std::path::{Path, PathBuf};

use globset::GlobSet;
use ignore::WalkBuilder;

use crate::config::ScanLimitsConfig;
use crate::error::GuardError;
use crate::model::{ArtifactFormat, CoverageWarning, FileCoverageStatus, UninspectedArtifact};

#[derive(Debug, Clone)]
pub struct DiscoveredEntry {
    pub absolute_path: PathBuf,
    pub relative_path: PathBuf,
    pub size_bytes: u64,
}

#[derive(Debug, Default)]
pub struct DiscoveryResult {
    pub files: Vec<DiscoveredEntry>,
    pub skipped: Vec<UninspectedArtifact>,
    pub warnings: Vec<CoverageWarning>,
}

fn validate_input_path(path: &Path) -> Result<(), GuardError> {
    if path.to_string_lossy().contains('\0') {
        return Err(GuardError::InvalidArguments(format!(
            "Path contains disallowed null byte: '{}'",
            path.display()
        )));
    }
    if !path.exists() {
        return Err(GuardError::InputParse {
            path: path.display().to_string(),
            detail: "Input path does not exist".to_string(),
        });
    }
    Ok(())
}

pub fn discover_artifacts(
    roots: &[PathBuf],
    limits: &ScanLimitsConfig,
    excluded_globs: &GlobSet,
) -> Result<DiscoveryResult, GuardError> {
    let mut out = DiscoveryResult::default();
    let max_file_bytes = limits.max_file_mb.saturating_mul(1024 * 1024);

    for root in roots {
        validate_input_path(root)?;
        let meta = fs::symlink_metadata(root).map_err(|e| GuardError::Io {
            path: root.display().to_string(),
            detail: e.to_string(),
        })?;

        if meta.file_type().is_symlink() && !limits.follow_symlinks {
            out.skipped.push(UninspectedArtifact {
                path: root.clone(),
                format: ArtifactFormat::Unknown,
                status: FileCoverageStatus::Skipped,
                reason: "Symlink skipped (follow_symlinks=false)".to_string(),
                size_bytes: meta.len(),
            });
            continue;
        }

        if meta.is_file() {
            let rel = root.file_name().map_or_else(|| root.clone(), PathBuf::from);
            if excluded_globs.is_match(&rel) || excluded_globs.is_match(root) {
                out.skipped.push(UninspectedArtifact {
                    path: rel,
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Skipped,
                    reason: "Excluded by exclusions.paths policy".to_string(),
                    size_bytes: meta.len(),
                });
            } else if meta.len() > max_file_bytes {
                out.skipped.push(UninspectedArtifact {
                    path: rel,
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Skipped,
                    reason: format!(
                        "File size ({} bytes) exceeds scan.max_file_mb ({} MB)",
                        meta.len(),
                        limits.max_file_mb
                    ),
                    size_bytes: meta.len(),
                });
            } else {
                out.files.push(DiscoveredEntry {
                    absolute_path: root.clone(),
                    relative_path: rel,
                    size_bytes: meta.len(),
                });
            }
            continue;
        }

        let mut builder = WalkBuilder::new(root);
        builder
            .follow_links(limits.follow_symlinks)
            .hidden(false)
            .git_ignore(limits.respect_ignore_files)
            .git_global(false)
            .git_exclude(false);

        if limits.respect_ignore_files {
            builder.add_custom_ignore_filename(".artifactguardignore");
        }

        for entry_res in builder.build() {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    out.warnings.push(CoverageWarning {
                        path: root.clone(),
                        message: format!("Traversal warning: {err}"),
                    });
                    continue;
                }
            };

            let file_type = match entry.file_type() {
                Some(ft) => ft,
                None => continue,
            };

            if file_type.is_symlink() && !limits.follow_symlinks {
                let rel = entry
                    .path()
                    .strip_prefix(root)
                    .unwrap_or_else(|_| entry.path())
                    .to_path_buf();
                out.skipped.push(UninspectedArtifact {
                    path: rel,
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Skipped,
                    reason: "Symlink skipped (follow_symlinks=false)".to_string(),
                    size_bytes: 0,
                });
                continue;
            }

            if !file_type.is_file() {
                continue;
            }

            let abs = entry.path().to_path_buf();
            let rel = abs.strip_prefix(root).unwrap_or(&abs).to_path_buf();

            if excluded_globs.is_match(&rel) || excluded_globs.is_match(&abs) {
                out.skipped.push(UninspectedArtifact {
                    path: rel,
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Skipped,
                    reason: "Excluded by exclusions.paths policy".to_string(),
                    size_bytes: 0,
                });
                continue;
            }

            let file_meta = match fs::metadata(&abs) {
                Ok(m) => m,
                Err(err) => {
                    out.warnings.push(CoverageWarning {
                        path: rel,
                        message: format!("Failed to stat file: {err}"),
                    });
                    continue;
                }
            };

            if file_meta.len() > max_file_bytes {
                out.skipped.push(UninspectedArtifact {
                    path: rel,
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Skipped,
                    reason: format!(
                        "File size ({} bytes) exceeds scan.max_file_mb ({} MB)",
                        file_meta.len(),
                        limits.max_file_mb
                    ),
                    size_bytes: file_meta.len(),
                });
                continue;
            }

            out.files.push(DiscoveredEntry {
                absolute_path: abs,
                relative_path: rel,
                size_bytes: file_meta.len(),
            });
        }
    }

    out.files
        .sort_by(|a, b| a.relative_path.cmp(&b.relative_path));
    Ok(out)
}
