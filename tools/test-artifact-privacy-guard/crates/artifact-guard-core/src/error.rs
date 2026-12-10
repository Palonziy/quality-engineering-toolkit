use thiserror::Error;

/// Toolkit-aligned deterministic CLI exit codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ExitCode {
    Success = 0,
    InternalError = 1,
    QualityGateFailed = 2,
    InvalidArguments = 3,
    InputError = 4,
    OutputError = 5,
}

impl ExitCode {
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Structured domain errors returned across parsing, detection, gating, and sanitization.
#[derive(Debug, Error)]
pub enum GuardError {
    #[error("Invalid arguments: {0}")]
    InvalidArguments(String),

    #[error("Policy validation failed: {0}")]
    PolicyValidation(String),

    #[error("Input parse error for {path}: {detail}")]
    InputParse { path: String, detail: String },

    #[error("Safety limit exceeded for {path} ({limit}): {detail}")]
    SafetyLimitExceeded {
        path: String,
        limit: String,
        detail: String,
    },

    #[error("Output violation for {path}: {detail}")]
    OutputViolation { path: String, detail: String },

    #[error("Quality gate failed: {0}")]
    QualityGateFailed(String),

    #[error("I/O error on {path}: {detail}")]
    Io { path: String, detail: String },

    #[error("Internal error: {0}")]
    Internal(String),
}

impl GuardError {
    #[must_use]
    pub const fn exit_code(&self) -> ExitCode {
        match self {
            Self::InvalidArguments(_) => ExitCode::InvalidArguments,
            Self::PolicyValidation(_)
            | Self::InputParse { .. }
            | Self::SafetyLimitExceeded { .. } => ExitCode::InputError,
            Self::OutputViolation { .. } | Self::Io { .. } => ExitCode::OutputError,
            Self::QualityGateFailed(_) => ExitCode::QualityGateFailed,
            Self::Internal(_) => ExitCode::InternalError,
        }
    }
}
