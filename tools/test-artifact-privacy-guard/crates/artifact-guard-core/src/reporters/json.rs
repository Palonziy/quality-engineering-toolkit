use crate::error::GuardError;
use crate::model::ScanReport;

pub fn render(report: &ScanReport) -> Result<String, GuardError> {
    serde_json::to_string_pretty(report)
        .map_err(|e| GuardError::Internal(format!("Failed to serialize JSON report: {e}")))
}
