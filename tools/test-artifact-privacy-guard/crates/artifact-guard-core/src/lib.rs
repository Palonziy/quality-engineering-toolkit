#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

pub mod archive;
pub mod config;
pub mod detectors;
pub mod discovery;
pub mod error;
pub mod gate;
pub mod model;
pub mod parsers;
pub mod redaction;
pub mod reporters;

pub use config::{
    CompiledPolicy, PolicyConfig, load_policy_from_file, parse_policy_str, starter_policy_yaml,
    validate_policy,
};
pub use detectors::{RuleInfo, rule_catalog};
pub use error::{ExitCode, GuardError};
pub use gate::evaluate_gate;
pub use model::{
    ArtifactFormat, Confidence, Finding, FindingCategory, GateResult, RedactionManifest,
    RedactionSuggestion, ScanReport, Severity,
};
pub use redaction::{sanitize_artifacts, scan_artifacts};
pub use reporters::{ReportFormat, render_report};
