#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode as StdExitCode;

use artifact_guard_core::{
    CompiledPolicy, ExitCode, GuardError, PolicyConfig, ReportFormat, Severity, evaluate_gate,
    load_policy_from_file, render_report, rule_catalog, scan_artifacts, starter_policy_yaml,
    validate_policy,
};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(
    name = "artifact-guard",
    version,
    about = "Offline privacy & secret scanner for software testing artifacts"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Clone, Copy, ValueEnum)]
enum CliSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl From<CliSeverity> for Severity {
    fn from(value: CliSeverity) -> Self {
        match value {
            CliSeverity::Info => Self::Info,
            CliSeverity::Low => Self::Low,
            CliSeverity::Medium => Self::Medium,
            CliSeverity::High => Self::High,
            CliSeverity::Critical => Self::Critical,
        }
    }
}

#[derive(Subcommand)]
enum Commands {
    /// Scan test artifacts for secrets, credentials, and PII without modifying inputs
    Scan {
        /// Paths to artifact files or directories
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Path to YAML or TOML policy configuration file
        #[arg(short, long)]
        policy: Option<PathBuf>,

        /// Output format: terminal, json, markdown, sarif, html
        #[arg(short, long, default_value = "terminal")]
        format: String,

        /// Write report to file instead of stdout
        #[arg(short, long)]
        out: Option<PathBuf>,

        /// Override fail_on severities (comma-separated or repeated)
        #[arg(long, value_delimiter = ',')]
        fail_on: Option<Vec<CliSeverity>>,

        /// Fail quality gate if uninspected or partially inspected media artifacts exist
        #[arg(long)]
        fail_on_uninspected: bool,

        /// Bounded worker thread count
        #[arg(long)]
        parallelism: Option<usize>,

        /// Enable CI mode (prints concise summary and enforces gate)
        #[arg(long)]
        ci: bool,
    },

    /// Produce sanitized copies of artifacts into a separate output directory
    Sanitize {
        /// Paths to artifact files or directories
        #[arg(required = true)]
        paths: Vec<PathBuf>,

        /// Output directory for sanitized artifacts (never overlaps inputs)
        #[arg(short, long)]
        output: PathBuf,

        /// Path to YAML or TOML policy configuration file
        #[arg(short, long)]
        policy: Option<PathBuf>,

        /// Allow writing into an existing non-empty output directory
        #[arg(long)]
        overwrite: bool,

        /// Preview sanitization without writing files
        #[arg(long)]
        dry_run: bool,

        /// Report output format: terminal, json, markdown, sarif, html
        #[arg(short, long, default_value = "terminal")]
        format: String,

        /// Write scan report to file instead of stdout
        #[arg(long)]
        out: Option<PathBuf>,

        /// Fail if uninspected media artifacts are encountered
        #[arg(long)]
        fail_on_uninspected: bool,

        /// Bounded worker thread count
        #[arg(long)]
        parallelism: Option<usize>,
    },

    /// Policy management commands
    Policy {
        #[command(subcommand)]
        action: PolicyCommands,
    },

    /// List built-in detector rules
    Rules {
        #[command(subcommand)]
        action: RulesCommands,
    },

    /// Print version and offline guarantee
    Version,
}

#[derive(Subcommand)]
enum PolicyCommands {
    /// Validate a YAML or TOML privacy policy file
    Validate {
        /// Path to policy file
        file: PathBuf,
    },
    /// Generate a starter privacy-policy.yaml file
    Init {
        /// Output file path (prints to stdout if omitted)
        #[arg(short, long)]
        out: Option<PathBuf>,

        /// Overwrite existing file
        #[arg(long)]
        overwrite: bool,
    },
}

#[derive(Subcommand)]
enum RulesCommands {
    /// List all built-in rules with severity and category
    List {
        /// Emit JSON array
        #[arg(long)]
        json: bool,
    },
}

fn load_or_default_policy(
    path: Option<&PathBuf>,
    parallelism: Option<usize>,
    dry_run: bool,
) -> Result<CompiledPolicy, GuardError> {
    let mut compiled = if let Some(p) = path {
        load_policy_from_file(p)?
    } else {
        validate_policy(PolicyConfig::default())?
    };

    if let Some(threads) = parallelism {
        if threads == 0 || threads > 64 {
            return Err(GuardError::InvalidArguments(
                "--parallelism must be between 1 and 64".to_string(),
            ));
        }
        compiled.config.scan.parallelism = threads;
    }

    if dry_run {
        compiled.config.redaction.mode = artifact_guard_core::config::RedactionMode::DryRun;
    }

    Ok(compiled)
}

fn write_report_output(rendered: &str, out_path: Option<&PathBuf>) -> Result<(), GuardError> {
    if let Some(dest) = out_path {
        fs::write(dest, rendered).map_err(|e| GuardError::OutputViolation {
            path: dest.display().to_string(),
            detail: format!("Failed to write report file: {e}"),
        })?;
    } else {
        println!("{rendered}");
    }
    Ok(())
}

fn run() -> Result<ExitCode, GuardError> {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!(
                "artifact-guard {} (offline_only=true, network_clients=none)",
                env!("CARGO_PKG_VERSION")
            );
            Ok(ExitCode::Success)
        }
        Commands::Rules { action } => match action {
            RulesCommands::List { json } => {
                let catalog = rule_catalog();
                if json {
                    let s = serde_json::to_string_pretty(&catalog)
                        .map_err(|e| GuardError::Internal(e.to_string()))?;
                    println!("{s}");
                } else {
                    for r in catalog {
                        println!(
                            "{:<34} | {:<8} | {:?} | {}",
                            r.id,
                            r.default_severity.as_str(),
                            r.category,
                            r.description
                        );
                    }
                }
                Ok(ExitCode::Success)
            }
        },
        Commands::Policy { action } => match action {
            PolicyCommands::Validate { file } => {
                let compiled = load_policy_from_file(&file)?;
                println!(
                    "Policy '{}' is valid (version={}, custom_rules={}, fail_on={:?})",
                    file.display(),
                    compiled.config.version,
                    compiled.custom_rules.len(),
                    compiled.config.policy.fail_on
                );
                Ok(ExitCode::Success)
            }
            PolicyCommands::Init { out, overwrite } => {
                let content = starter_policy_yaml();
                if let Some(dest) = out {
                    if dest.exists() && !overwrite {
                        return Err(GuardError::OutputViolation {
                            path: dest.display().to_string(),
                            detail: "Policy file already exists; pass --overwrite to replace it"
                                .to_string(),
                        });
                    }
                    fs::write(&dest, content).map_err(|e| GuardError::OutputViolation {
                        path: dest.display().to_string(),
                        detail: format!("Failed to write starter policy: {e}"),
                    })?;
                    println!("Wrote starter policy to '{}'", dest.display());
                } else {
                    print!("{content}");
                }
                Ok(ExitCode::Success)
            }
        },
        Commands::Scan {
            paths,
            policy,
            format,
            out,
            fail_on,
            fail_on_uninspected,
            parallelism,
            ci: _,
        } => {
            let report_format = ReportFormat::parse(&format)?;
            let compiled = load_or_default_policy(policy.as_ref(), parallelism, false)?;
            let mut report = scan_artifacts(&paths, &compiled)?;
            let fail_on_vec: Option<Vec<Severity>> =
                fail_on.map(|v| v.into_iter().map(Severity::from).collect());
            let gate = evaluate_gate(
                &report,
                &compiled.config.policy,
                fail_on_vec.as_deref(),
                fail_on_uninspected.then_some(true),
            );
            let gate_passed = gate.passed;
            report.gate = gate;

            let rendered = render_report(&report, report_format)?;
            write_report_output(&rendered, out.as_ref())?;

            if gate_passed {
                Ok(ExitCode::Success)
            } else {
                Ok(ExitCode::QualityGateFailed)
            }
        }
        Commands::Sanitize {
            paths,
            output,
            policy,
            overwrite,
            dry_run,
            format,
            out,
            fail_on_uninspected,
            parallelism,
        } => {
            let report_format = ReportFormat::parse(&format)?;
            let compiled = load_or_default_policy(policy.as_ref(), parallelism, dry_run)?;
            let (mut report, manifest) =
                artifact_guard_core::sanitize_artifacts(&paths, &output, &compiled, overwrite)?;
            let gate = evaluate_gate(
                &report,
                &compiled.config.policy,
                Some(&[]),
                fail_on_uninspected.then_some(true),
            );
            let gate_passed = gate.passed;
            report.gate = gate;

            let rendered = render_report(&report, report_format)?;
            write_report_output(&rendered, out.as_ref())?;

            if manifest.failed_files > 0 {
                return Ok(ExitCode::InputError);
            }
            if !gate_passed {
                return Ok(ExitCode::QualityGateFailed);
            }
            Ok(ExitCode::Success)
        }
    }
}

fn main() -> StdExitCode {
    match run() {
        Ok(code) => StdExitCode::from(code.as_u8()),
        Err(err) => {
            eprintln!("error: {err}");
            StdExitCode::from(err.exit_code().as_u8())
        }
    }
}
