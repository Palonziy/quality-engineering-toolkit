pub mod html;
pub mod json;
pub mod markdown;
pub mod sarif;
pub mod terminal;

use crate::error::GuardError;
use crate::model::ScanReport;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Terminal,
    Json,
    Markdown,
    Sarif,
    Html,
}

impl ReportFormat {
    pub fn parse(s: &str) -> Result<Self, GuardError> {
        match s.to_ascii_lowercase().as_str() {
            "terminal" | "text" => Ok(Self::Terminal),
            "json" => Ok(Self::Json),
            "markdown" | "md" => Ok(Self::Markdown),
            "sarif" => Ok(Self::Sarif),
            "html" => Ok(Self::Html),
            other => Err(GuardError::InvalidArguments(format!(
                "Unsupported report format '{other}'; expected terminal, json, markdown, sarif, or html"
            ))),
        }
    }
}

pub fn render_report(report: &ScanReport, format: ReportFormat) -> Result<String, GuardError> {
    match format {
        ReportFormat::Terminal => Ok(terminal::render(report)),
        ReportFormat::Json => json::render(report),
        ReportFormat::Markdown => Ok(markdown::render(report)),
        ReportFormat::Sarif => sarif::render(report),
        ReportFormat::Html => Ok(html::render(report)),
    }
}

#[must_use]
pub fn strip_control_chars(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            // Strip ANSI CSI/OSC escape sequences.
            if matches!(chars.peek(), Some('[')) {
                let _ = chars.next();
                for inner in chars.by_ref() {
                    if ('@'..='~').contains(&inner) {
                        break;
                    }
                }
            }
            continue;
        }
        if c.is_control() {
            if c == '\n' || c == '\r' || c == '\t' {
                out.push(' ');
            }
            continue;
        }
        out.push(c);
    }
    out
}
