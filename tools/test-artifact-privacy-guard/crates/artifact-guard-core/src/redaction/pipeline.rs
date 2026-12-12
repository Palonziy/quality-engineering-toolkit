use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use rayon::ThreadPoolBuilder;
use rayon::prelude::*;
use tempfile::NamedTempFile;

use crate::config::{CompiledPolicy, RedactionMode, UninspectedMediaMode};
use crate::detectors::{DetectionEngine, fingerprint, mask_preview};
use crate::discovery::{DiscoveredEntry, discover_artifacts};
use crate::error::GuardError;
use crate::model::{
    ArtifactChangeRecord, ArtifactFormat, ArtifactLocation, ArtifactOutcomeStatus, CoverageSummary,
    CoverageWarning, FileCoverageStatus, Finding, GateResult, REPORT_SCHEMA_VERSION,
    RedactionManifest, ScanMetrics, ScanReport, Severity, SuppressedFinding, TOOL_NAME,
    TOOL_VERSION, UninspectedArtifact,
};
use crate::parsers::registry::{BINARY_UNINSPECTED_REASON, parse_artifact, sniff_format};

use super::json_sanitizer::sanitize_json_bytes;
use super::policy::{apply_redaction_to_text, resolve_effective_action, resolve_salt};
use super::xml_sanitizer::sanitize_junit_xml_bytes;
use super::zip_sanitizer::sanitize_playwright_zip;

pub const LIMITATIONS_NOTICE: &str = "This offline scanner inspects supported text and structured QA artifacts using deterministic pattern, checksum, and contextual rules. Binary/media artifacts (images, video, audio, PDFs) are NOT inspected unless OCR is explicitly added in a future version. A clean scan does not prove absence of sensitive data, nor does a pattern match prove that a credential is active.";

struct FileScanOutcome {
    findings: Vec<Finding>,
    suppressed: Vec<SuppressedFinding>,
    bytes_inspected: u64,
    status: FileCoverageStatus,
    format: ArtifactFormat,
    uninspected: Vec<UninspectedArtifact>,
    warnings: Vec<CoverageWarning>,
}

fn unix_timestamp_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn run_in_bounded_pool<T: Send>(
    parallelism: usize,
    op: impl FnOnce() -> T + Send,
) -> Result<T, GuardError> {
    let threads = parallelism.max(1);
    let pool = ThreadPoolBuilder::new()
        .num_threads(threads)
        .build()
        .map_err(|e| GuardError::Internal(format!("Failed to build rayon thread pool: {e}")))?;
    Ok(pool.install(op))
}

fn scan_single_entry(
    entry: &DiscoveredEntry,
    policy: &CompiledPolicy,
    engine: &DetectionEngine,
    sanitized_flag: bool,
) -> FileScanOutcome {
    let bytes = match fs::read(&entry.absolute_path) {
        Ok(b) => b,
        Err(e) => {
            return FileScanOutcome {
                findings: Vec::new(),
                suppressed: Vec::new(),
                bytes_inspected: 0,
                status: FileCoverageStatus::Error,
                format: ArtifactFormat::Unknown,
                uninspected: vec![UninspectedArtifact {
                    path: entry.relative_path.clone(),
                    format: ArtifactFormat::Unknown,
                    status: FileCoverageStatus::Error,
                    reason: format!("Failed to read artifact: {e}"),
                    size_bytes: entry.size_bytes,
                }],
                warnings: Vec::new(),
            };
        }
    };

    let format = sniff_format(&entry.relative_path, &bytes, &policy.config.formats);
    let parsed = match parse_artifact(
        &entry.relative_path,
        &entry.absolute_path,
        &bytes,
        format,
        &policy.config.scan,
    ) {
        Ok(p) => p,
        Err(e) => {
            return FileScanOutcome {
                findings: Vec::new(),
                suppressed: Vec::new(),
                bytes_inspected: bytes.len() as u64,
                status: FileCoverageStatus::Error,
                format,
                uninspected: vec![UninspectedArtifact {
                    path: entry.relative_path.clone(),
                    format,
                    status: FileCoverageStatus::Error,
                    reason: e.to_string(),
                    size_bytes: entry.size_bytes,
                }],
                warnings: Vec::new(),
            };
        }
    };

    let mut uninspected = Vec::new();
    if parsed.status == FileCoverageStatus::Uninspected {
        uninspected.push(UninspectedArtifact {
            path: entry.relative_path.clone(),
            format: parsed.format,
            status: FileCoverageStatus::Uninspected,
            reason: parsed
                .uninspected_reason
                .clone()
                .unwrap_or_else(|| BINARY_UNINSPECTED_REASON.to_string()),
            size_bytes: entry.size_bytes,
        });
    } else if parsed.status == FileCoverageStatus::PartiallyInspected {
        uninspected.push(UninspectedArtifact {
            path: entry.relative_path.clone(),
            format: parsed.format,
            status: FileCoverageStatus::PartiallyInspected,
            reason: parsed
                .uninspected_reason
                .clone()
                .unwrap_or_else(|| "Contains uninspected binary/media members".to_string()),
            size_bytes: entry.size_bytes,
        });
    }

    let warnings: Vec<CoverageWarning> = parsed
        .warnings
        .iter()
        .map(|w| CoverageWarning {
            path: entry.relative_path.clone(),
            message: w.clone(),
        })
        .collect();

    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    let rel_str = entry.relative_path.to_string_lossy().into_owned();

    for seg in &parsed.segments {
        let det = engine.detect(
            &seg.text,
            seg.field_name.as_deref(),
            seg.skip_generic_entropy,
        );
        for sup in det.suppressed {
            suppressed.push(SuppressedFinding {
                rule_id: sup.rule_id,
                severity: sup.severity,
                artifact_path: entry.relative_path.clone(),
                reason: sup.reason,
            });
        }

        for m in det.matches {
            let raw = seg.text.get(m.start..m.end).unwrap_or("");
            let preview = mask_preview(raw);
            let loc_desc = seg.location.describe();
            let prefix_end = seg.start_offset_line(m.start);
            let line = match &seg.location {
                ArtifactLocation::TextSpan { line, .. } => Some(line.saturating_add(prefix_end.0)),
                ArtifactLocation::JunitNode { line, .. } => {
                    line.map(|l| l.saturating_add(prefix_end.0))
                }
                ArtifactLocation::PlaywrightActionLog { line, .. }
                | ArtifactLocation::PlaywrightDomSnapshot { line, .. } => Some(*line),
                _ => None,
            };
            let column = match &seg.location {
                ArtifactLocation::TextSpan { .. } => Some(prefix_end.1),
                _ => None,
            };

            let suggested_action = resolve_effective_action(&policy.config.redaction, &m);
            let fid = fingerprint(&[
                &m.rule_id,
                &rel_str,
                &loc_desc,
                seg.field_path.as_deref().unwrap_or(""),
                &preview,
            ]);

            findings.push(Finding {
                finding_id: fid,
                rule_id: m.rule_id,
                category: m.category,
                severity: m.severity,
                confidence: m.confidence,
                artifact_path: entry.relative_path.clone(),
                internal_location: seg.location.clone(),
                format: parsed.format,
                field_path: seg.field_path.clone(),
                line,
                column,
                masked_preview: preview,
                evidence_description: m.description,
                recommendation: format!(
                    "Redact or remove sensitive value at {loc_desc} before publishing CI artifacts."
                ),
                suggested_action,
                sanitized: sanitized_flag,
            });
        }
    }

    FileScanOutcome {
        findings,
        suppressed,
        bytes_inspected: bytes.len() as u64,
        status: parsed.status,
        format: parsed.format,
        uninspected,
        warnings,
    }
}

trait SegmentLineHelper {
    fn start_offset_line(&self, byte_start: usize) -> (usize, usize);
}

impl SegmentLineHelper for crate::parsers::InspectableSegment {
    fn start_offset_line(&self, byte_start: usize) -> (usize, usize) {
        let prefix = self.text.get(..byte_start).unwrap_or("");
        let extra_lines = prefix.bytes().filter(|&b| b == b'\n').count();
        let col = prefix
            .rsplit_once('\n')
            .map_or(prefix.chars().count() + 1, |(_, tail)| {
                tail.chars().count() + 1
            });
        (extra_lines, col)
    }
}

pub fn scan_artifacts(
    roots: &[PathBuf],
    policy: &CompiledPolicy,
) -> Result<ScanReport, GuardError> {
    let started = Instant::now();
    let discovery = discover_artifacts(roots, &policy.config.scan, &policy.excluded_paths)?;
    let engine = DetectionEngine::new(policy)?;

    let outcomes: Vec<FileScanOutcome> =
        run_in_bounded_pool(policy.config.scan.parallelism, || {
            discovery
                .files
                .par_iter()
                .map(|entry| scan_single_entry(entry, policy, &engine, false))
                .collect()
        })?;

    Ok(assemble_report(
        roots,
        &discovery,
        outcomes,
        started.elapsed().as_millis() as u64,
    ))
}

fn assemble_report(
    roots: &[PathBuf],
    discovery: &crate::discovery::DiscoveryResult,
    outcomes: Vec<FileScanOutcome>,
    duration_ms: u64,
) -> ScanReport {
    let mut coverage = CoverageSummary {
        total_discovered: discovery.files.len() + discovery.skipped.len(),
        skipped_files: discovery.skipped.len(),
        uninspected_details: discovery.skipped.clone(),
        warnings: discovery.warnings.clone(),
        ..CoverageSummary::default()
    };

    let mut findings = Vec::new();
    let mut suppressed_findings = Vec::new();
    let mut total_bytes_inspected = 0u64;

    for mut out in outcomes {
        total_bytes_inspected = total_bytes_inspected.saturating_add(out.bytes_inspected);
        match out.status {
            FileCoverageStatus::Inspected => coverage.inspected_files += 1,
            FileCoverageStatus::PartiallyInspected => coverage.partially_inspected_files += 1,
            FileCoverageStatus::Uninspected => coverage.uninspected_files += 1,
            FileCoverageStatus::Skipped => coverage.skipped_files += 1,
            FileCoverageStatus::Error => coverage.error_files += 1,
        }
        coverage.uninspected_details.append(&mut out.uninspected);
        coverage.warnings.append(&mut out.warnings);
        findings.append(&mut out.findings);
        suppressed_findings.append(&mut out.suppressed);
    }

    findings.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.artifact_path.cmp(&b.artifact_path))
            .then_with(|| a.finding_id.cmp(&b.finding_id))
    });

    let mut counts_by_severity: BTreeMap<Severity, usize> = BTreeMap::new();
    for f in &findings {
        *counts_by_severity.entry(f.severity).or_insert(0) += 1;
    }

    let metrics = ScanMetrics {
        duration_ms,
        total_bytes_inspected,
        total_findings: findings.len(),
        counts_by_severity,
        suppressed_count: suppressed_findings.len(),
    };

    ScanReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        generated_at_unix_s: unix_timestamp_now(),
        tool_name: TOOL_NAME.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        offline_only: true,
        scan_roots: roots.to_vec(),
        coverage,
        metrics,
        findings,
        suppressed_findings,
        limitations_notice: LIMITATIONS_NOTICE.to_string(),
        gate: GateResult {
            configured: false,
            passed: true,
            checks: Vec::new(),
        },
    }
}

fn validate_output_directory(
    roots: &[PathBuf],
    output_dir: &Path,
    overwrite: bool,
) -> Result<(), GuardError> {
    if output_dir.to_string_lossy().contains('\0') {
        return Err(GuardError::InvalidArguments(
            "Output directory contains null byte".to_string(),
        ));
    }

    if output_dir.exists() {
        let mut entries = fs::read_dir(output_dir).map_err(|e| GuardError::OutputViolation {
            path: output_dir.display().to_string(),
            detail: format!("Cannot inspect output directory: {e}"),
        })?;
        if entries.next().is_some() && !overwrite {
            return Err(GuardError::OutputViolation {
                path: output_dir.display().to_string(),
                detail: "Output directory already exists and is non-empty; pass --overwrite to allow writing into it".to_string(),
            });
        }
    }

    let abs_out = if output_dir.exists() {
        fs::canonicalize(output_dir).ok()
    } else {
        fs::canonicalize(output_dir.parent().unwrap_or_else(|| Path::new(".")))
            .ok()
            .map(|p| p.join(output_dir.file_name().unwrap_or_default()))
    };

    if let Some(out_canon) = abs_out {
        for root in roots {
            if let Ok(root_canon) = fs::canonicalize(root)
                && (out_canon == root_canon
                    || out_canon.starts_with(&root_canon)
                    || root_canon.starts_with(&out_canon))
            {
                return Err(GuardError::OutputViolation {
                    path: output_dir.display().to_string(),
                    detail: format!(
                        "Refusing to write sanitized output into or overlapping input root '{}' (original artifacts must never be modified in place)",
                        root.display()
                    ),
                });
            }
        }
    }

    Ok(())
}

fn write_atomic_bytes(dest: &Path, bytes: &[u8]) -> Result<(), GuardError> {
    let parent = dest.parent().ok_or_else(|| GuardError::OutputViolation {
        path: dest.display().to_string(),
        detail: "Destination path has no parent directory".to_string(),
    })?;
    fs::create_dir_all(parent).map_err(|e| GuardError::OutputViolation {
        path: parent.display().to_string(),
        detail: format!("Failed to create output directory: {e}"),
    })?;

    let mut tmp = NamedTempFile::new_in(parent).map_err(|e| GuardError::OutputViolation {
        path: dest.display().to_string(),
        detail: format!("Failed to create temp file: {e}"),
    })?;
    tmp.write_all(bytes)
        .map_err(|e| GuardError::OutputViolation {
            path: dest.display().to_string(),
            detail: format!("Failed to write temp file: {e}"),
        })?;
    tmp.flush().map_err(|e| GuardError::OutputViolation {
        path: dest.display().to_string(),
        detail: format!("Failed to flush temp file: {e}"),
    })?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perms = fs::Permissions::from_mode(0o600);
        let _ = fs::set_permissions(tmp.path(), perms);
    }

    tmp.persist(dest).map_err(|e| GuardError::OutputViolation {
        path: dest.display().to_string(),
        detail: format!("Failed to persist sanitized file: {e}"),
    })?;
    Ok(())
}

pub fn sanitize_artifacts(
    roots: &[PathBuf],
    output_dir: &Path,
    policy: &CompiledPolicy,
    overwrite: bool,
) -> Result<(ScanReport, RedactionManifest), GuardError> {
    let started = Instant::now();
    let dry_run = policy.config.redaction.mode == RedactionMode::DryRun;
    if !dry_run {
        validate_output_directory(roots, output_dir, overwrite)?;
    }

    let discovery = discover_artifacts(roots, &policy.config.scan, &policy.excluded_paths)?;
    let engine = DetectionEngine::new(policy)?;
    let salt = resolve_salt(&policy.config.redaction);

    let mut outcomes = Vec::with_capacity(discovery.files.len());
    let mut artifact_records = Vec::new();
    let mut sanitized_files = 0usize;
    let mut copied_clean_files = 0usize;
    let mut uninspected_files = 0usize;
    let mut failed_files = 0usize;

    for skipped in &discovery.skipped {
        uninspected_files += 1;
        artifact_records.push(ArtifactChangeRecord {
            source_path: skipped.path.clone(),
            output_path: None,
            format: skipped.format,
            status: ArtifactOutcomeStatus::Skipped,
            total_redactions: 0,
            note: Some(skipped.reason.clone()),
            changes: Vec::new(),
            verified_clean: false,
            residual_findings: Vec::new(),
        });
    }

    for entry in &discovery.files {
        let mut scan_out = scan_single_entry(entry, policy, &engine, !dry_run);
        let raw_bytes = match fs::read(&entry.absolute_path) {
            Ok(b) => b,
            Err(e) => {
                failed_files += 1;
                artifact_records.push(ArtifactChangeRecord {
                    source_path: entry.relative_path.clone(),
                    output_path: None,
                    format: scan_out.format,
                    status: ArtifactOutcomeStatus::FailedToSanitize,
                    total_redactions: 0,
                    note: Some(format!("Failed to read source artifact: {e}")),
                    changes: Vec::new(),
                    verified_clean: false,
                    residual_findings: Vec::new(),
                });
                outcomes.push(scan_out);
                continue;
            }
        };

        let dest_rel = entry.relative_path.clone();
        let dest_abs = output_dir.join(&dest_rel);

        let record = match scan_out.format {
            ArtifactFormat::BinaryMedia => {
                uninspected_files += 1;
                match policy.config.redaction.uninspected_media {
                    UninspectedMediaMode::Omit => ArtifactChangeRecord {
                        source_path: entry.relative_path.clone(),
                        output_path: None,
                        format: scan_out.format,
                        status: ArtifactOutcomeStatus::OmittedUninspected,
                        total_redactions: 0,
                        note: Some(BINARY_UNINSPECTED_REASON.to_string()),
                        changes: Vec::new(),
                        verified_clean: false,
                        residual_findings: Vec::new(),
                    },
                    UninspectedMediaMode::CopyUninspected | UninspectedMediaMode::Fail => {
                        if !dry_run {
                            write_atomic_bytes(&dest_abs, &raw_bytes)?;
                        }
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: (!dry_run).then_some(dest_rel),
                            format: scan_out.format,
                            status: ArtifactOutcomeStatus::CopiedUninspected,
                            total_redactions: 0,
                            note: Some(BINARY_UNINSPECTED_REASON.to_string()),
                            changes: Vec::new(),
                            verified_clean: false,
                            residual_findings: Vec::new(),
                        }
                    }
                }
            }
            ArtifactFormat::Unknown => {
                failed_files += 1;
                ArtifactChangeRecord {
                    source_path: entry.relative_path.clone(),
                    output_path: None,
                    format: scan_out.format,
                    status: ArtifactOutcomeStatus::FailedToSanitize,
                    total_redactions: 0,
                    note: Some(
                        "Unsupported or corrupted artifact cannot be safely sanitized".to_string(),
                    ),
                    changes: Vec::new(),
                    verified_clean: false,
                    residual_findings: Vec::new(),
                }
            }
            ArtifactFormat::PlaywrightTraceZip | ArtifactFormat::ZipArchive => {
                match sanitize_playwright_zip(
                    &entry.relative_path,
                    &raw_bytes,
                    &policy.config.scan,
                    &engine,
                    &policy.config.redaction,
                    &salt,
                ) {
                    Ok(zip_out) => {
                        if !dry_run {
                            write_atomic_bytes(&dest_abs, &zip_out.bytes)?;
                        }
                        let total_redactions: usize = zip_out.entries.iter().map(|e| e.count).sum();
                        let status = if total_redactions > 0 {
                            sanitized_files += 1;
                            ArtifactOutcomeStatus::Sanitized
                        } else {
                            copied_clean_files += 1;
                            ArtifactOutcomeStatus::CopiedClean
                        };
                        let note = match (
                            zip_out.uninspected_members.is_empty(),
                            zip_out.omitted_members.is_empty(),
                        ) {
                            (true, true) => None,
                            (false, true) => Some(format!(
                                "{} uninspected binary/media member(s) copied",
                                zip_out.uninspected_members.len()
                            )),
                            (true, false) => Some(format!(
                                "Omitted {} uninspected media member(s)",
                                zip_out.omitted_members.len()
                            )),
                            (false, false) => Some(format!(
                                "{} uninspected member(s), omitted {} media member(s)",
                                zip_out.uninspected_members.len(),
                                zip_out.omitted_members.len()
                            )),
                        };
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: (!dry_run).then_some(dest_rel),
                            format: scan_out.format,
                            status,
                            total_redactions,
                            note,
                            changes: zip_out.entries,
                            verified_clean: !dry_run,
                            residual_findings: Vec::new(),
                        }
                    }
                    Err(e) => {
                        failed_files += 1;
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: None,
                            format: scan_out.format,
                            status: ArtifactOutcomeStatus::FailedToSanitize,
                            total_redactions: 0,
                            note: Some(e.to_string()),
                            changes: Vec::new(),
                            verified_clean: false,
                            residual_findings: Vec::new(),
                        }
                    }
                }
            }
            ArtifactFormat::Har
            | ArtifactFormat::NewmanReport
            | ArtifactFormat::AllureResult
            | ArtifactFormat::Json => {
                let prefix = scan_out.format.as_str();
                match sanitize_json_bytes(
                    &raw_bytes,
                    &engine,
                    &policy.config.redaction,
                    &salt,
                    prefix,
                ) {
                    Ok((out_bytes, entries)) => {
                        if !dry_run {
                            write_atomic_bytes(&dest_abs, &out_bytes)?;
                        }
                        let total_redactions: usize = entries.iter().map(|e| e.count).sum();
                        let status = if total_redactions > 0 {
                            sanitized_files += 1;
                            ArtifactOutcomeStatus::Sanitized
                        } else {
                            copied_clean_files += 1;
                            ArtifactOutcomeStatus::CopiedClean
                        };
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: (!dry_run).then_some(dest_rel),
                            format: scan_out.format,
                            status,
                            total_redactions,
                            note: None,
                            changes: entries,
                            verified_clean: !dry_run,
                            residual_findings: Vec::new(),
                        }
                    }
                    Err(e) => {
                        failed_files += 1;
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: None,
                            format: scan_out.format,
                            status: ArtifactOutcomeStatus::FailedToSanitize,
                            total_redactions: 0,
                            note: Some(e.to_string()),
                            changes: Vec::new(),
                            verified_clean: false,
                            residual_findings: Vec::new(),
                        }
                    }
                }
            }
            ArtifactFormat::JunitXml => {
                match sanitize_junit_xml_bytes(
                    &raw_bytes,
                    &engine,
                    &policy.config.redaction,
                    &salt,
                    &entry.relative_path.display().to_string(),
                ) {
                    Ok((out_bytes, entries)) => {
                        if !dry_run {
                            write_atomic_bytes(&dest_abs, &out_bytes)?;
                        }
                        let total_redactions: usize = entries.iter().map(|e| e.count).sum();
                        let status = if total_redactions > 0 {
                            sanitized_files += 1;
                            ArtifactOutcomeStatus::Sanitized
                        } else {
                            copied_clean_files += 1;
                            ArtifactOutcomeStatus::CopiedClean
                        };
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: (!dry_run).then_some(dest_rel),
                            format: scan_out.format,
                            status,
                            total_redactions,
                            note: None,
                            changes: entries,
                            verified_clean: !dry_run,
                            residual_findings: Vec::new(),
                        }
                    }
                    Err(e) => {
                        failed_files += 1;
                        ArtifactChangeRecord {
                            source_path: entry.relative_path.clone(),
                            output_path: None,
                            format: scan_out.format,
                            status: ArtifactOutcomeStatus::FailedToSanitize,
                            total_redactions: 0,
                            note: Some(e.to_string()),
                            changes: Vec::new(),
                            verified_clean: false,
                            residual_findings: Vec::new(),
                        }
                    }
                }
            }
            ArtifactFormat::TextLog => {
                let text = String::from_utf8_lossy(&raw_bytes);
                let (rewritten, entries) = apply_redaction_to_text(
                    &text,
                    &engine,
                    None,
                    false,
                    &policy.config.redaction,
                    &salt,
                    &entry.relative_path.display().to_string(),
                );
                if !dry_run {
                    write_atomic_bytes(&dest_abs, rewritten.as_bytes())?;
                }
                let total_redactions: usize = entries.iter().map(|e| e.count).sum();
                let status = if total_redactions > 0 {
                    sanitized_files += 1;
                    ArtifactOutcomeStatus::Sanitized
                } else {
                    copied_clean_files += 1;
                    ArtifactOutcomeStatus::CopiedClean
                };
                ArtifactChangeRecord {
                    source_path: entry.relative_path.clone(),
                    output_path: (!dry_run).then_some(dest_rel),
                    format: scan_out.format,
                    status,
                    total_redactions,
                    note: None,
                    changes: entries,
                    verified_clean: !dry_run,
                    residual_findings: Vec::new(),
                }
            }
        };

        if record.status == ArtifactOutcomeStatus::FailedToSanitize {
            for f in &mut scan_out.findings {
                f.sanitized = false;
            }
        }
        artifact_records.push(record);
        outcomes.push(scan_out);
    }

    let report = assemble_report(
        roots,
        &discovery,
        outcomes,
        started.elapsed().as_millis() as u64,
    );

    let total_files_processed = artifact_records.len();
    let manifest = RedactionManifest {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        generated_at_unix_s: unix_timestamp_now(),
        tool_name: TOOL_NAME.to_string(),
        tool_version: TOOL_VERSION.to_string(),
        output_root: output_dir.to_path_buf(),
        semantic_equivalence_disclaimer: format!(
            "Sanitized copies preserve container syntax where supported but do not guarantee semantic equivalence with original runtime behavior. {}",
            LIMITATIONS_NOTICE
        ),
        total_files_processed,
        sanitized_files,
        copied_clean_files,
        uninspected_files,
        failed_files,
        entries: artifact_records,
        warnings: Vec::new(),
    };

    if !dry_run && policy.config.redaction.emit_manifest {
        let manifest_path = output_dir.join("redaction-manifest.json");
        let json =
            serde_json::to_vec_pretty(&manifest).map_err(|e| GuardError::OutputViolation {
                path: manifest_path.display().to_string(),
                detail: format!("Failed to serialize redaction manifest: {e}"),
            })?;
        let mut f = File::create(&manifest_path).map_err(|e| GuardError::OutputViolation {
            path: manifest_path.display().to_string(),
            detail: format!("Failed to create redaction manifest: {e}"),
        })?;
        f.write_all(&json)
            .map_err(|e| GuardError::OutputViolation {
                path: manifest_path.display().to_string(),
                detail: format!("Failed to write redaction manifest: {e}"),
            })?;
    }

    Ok((report, manifest))
}
