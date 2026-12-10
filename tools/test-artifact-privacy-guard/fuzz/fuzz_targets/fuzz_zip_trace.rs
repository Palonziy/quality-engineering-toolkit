#![no_main]

use std::path::Path;

use artifact_guard_core::config::{FormatTogglesConfig, ScanLimitsConfig};
use artifact_guard_core::model::ArtifactFormat;
use artifact_guard_core::parsers::registry::parse_artifact;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = ScanLimitsConfig::default();
    let formats = FormatTogglesConfig::default();
    let _ = parse_artifact(
        Path::new("fuzz-trace.zip"),
        data,
        ArtifactFormat::PlaywrightTraceZip,
        &limits,
        &formats,
    );
});
