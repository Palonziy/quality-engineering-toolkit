use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Low => 1,
            Self::Medium => 2,
            Self::High => 3,
            Self::Critical => 4,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Inconclusive,
    Possible,
    HighContext,
    ConfirmedFormat,
}

impl Confidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Inconclusive => "inconclusive",
            Self::Possible => "possible",
            Self::HighContext => "high_context",
            Self::ConfirmedFormat => "confirmed_format",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingCategory {
    Secret,
    Credential,
    Pii,
    NetworkExposure,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactFormat {
    PlaywrightTraceZip,
    Har,
    NewmanReport,
    AllureResult,
    JunitXml,
    TextLog,
    BinaryMedia,
    Unknown,
    /// Generic JSON document inspected with the key-aware JSON walker.
    Json,
    /// Generic ZIP archive (only inspected when `formats.generic_archives` is enabled).
    ZipArchive,
}

impl ArtifactFormat {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PlaywrightTraceZip => "playwright_trace",
            Self::Har => "har",
            Self::NewmanReport => "newman",
            Self::AllureResult => "allure",
            Self::JunitXml => "junit_xml",
            Self::TextLog => "text_log",
            Self::BinaryMedia => "binary_media",
            Self::Unknown => "unknown",
            Self::Json => "json",
            Self::ZipArchive => "zip_archive",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ArtifactLocation {
    PlaywrightNetwork {
        member: String,
        entry_index: usize,
        section: String,
        method: Option<String>,
        url: Option<String>,
    },
    PlaywrightDomSnapshot {
        member: String,
        line: usize,
        snapshot_id: Option<String>,
    },
    PlaywrightResource {
        member: String,
    },
    PlaywrightActionLog {
        member: String,
        line: usize,
    },
    HarEntry {
        entry_index: usize,
        section: String,
        method: Option<String>,
        url: Option<String>,
    },
    NewmanExecution {
        execution_index: Option<usize>,
        section: String,
        item_name: Option<String>,
    },
    AllureRecord {
        record_type: String,
        section: String,
        test_name: Option<String>,
    },
    JunitNode {
        suite: Option<String>,
        testcase: Option<String>,
        section: String,
        line: Option<usize>,
    },
    TextSpan {
        line: usize,
        column: usize,
        context_key: Option<String>,
    },
    /// Location inside a JSON document that is not covered by a more specific variant.
    JsonDocument {
        section: String,
    },
}

impl ArtifactLocation {
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::PlaywrightNetwork {
                member,
                entry_index,
                section,
                method,
                url,
            } => format!(
                "{member} entry #{entry_index} ({section}) {} {}",
                method.as_deref().unwrap_or(""),
                url.as_deref().unwrap_or("")
            )
            .trim()
            .to_string(),
            Self::PlaywrightDomSnapshot {
                member,
                line,
                snapshot_id,
            } => format!(
                "{member}:{line} dom snapshot {}",
                snapshot_id.as_deref().unwrap_or("")
            )
            .trim()
            .to_string(),
            Self::PlaywrightResource { member } => format!("trace resource {member}"),
            Self::PlaywrightActionLog { member, line } => {
                format!("{member}:{line} action/console")
            }
            Self::HarEntry {
                entry_index,
                section,
                method,
                url,
            } => format!(
                "HAR entry #{entry_index} ({section}) {} {}",
                method.as_deref().unwrap_or(""),
                url.as_deref().unwrap_or("")
            )
            .trim()
            .to_string(),
            Self::NewmanExecution {
                execution_index,
                section,
                item_name,
            } => match execution_index {
                Some(idx) => format!(
                    "Newman execution #{idx} ({section}) {}",
                    item_name.as_deref().unwrap_or("")
                )
                .trim()
                .to_string(),
                None => format!("Newman {section}"),
            },
            Self::AllureRecord {
                record_type,
                section,
                test_name,
            } => format!(
                "Allure {record_type} ({section}) {}",
                test_name.as_deref().unwrap_or("")
            )
            .trim()
            .to_string(),
            Self::JunitNode {
                suite,
                testcase,
                section,
                line,
            } => format!(
                "JUnit {}::{} ({section}){}",
                suite.as_deref().unwrap_or("suite"),
                testcase.as_deref().unwrap_or("*"),
                line.map_or_else(String::new, |l| format!(" line {l}"))
            ),
            Self::TextSpan {
                line,
                column,
                context_key,
            } => match context_key {
                Some(k) => format!("line {line}:{column} (key={k})"),
                None => format!("line {line}:{column}"),
            },
            Self::JsonDocument { section } => format!("JSON {section}"),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionSuggestion {
    Replace,
    PartialMask,
    Hash,
    DropField,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub finding_id: String,
    pub rule_id: String,
    pub category: FindingCategory,
    pub severity: Severity,
    pub confidence: Confidence,
    pub artifact_path: PathBuf,
    pub internal_location: ArtifactLocation,
    pub format: ArtifactFormat,
    pub field_path: Option<String>,
    pub line: Option<usize>,
    pub column: Option<usize>,
    pub masked_preview: String,
    pub evidence_description: String,
    pub recommendation: String,
    pub suggested_action: RedactionSuggestion,
    pub sanitized: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SuppressedFinding {
    pub rule_id: String,
    pub severity: Severity,
    pub artifact_path: PathBuf,
    pub reason: String,
}
