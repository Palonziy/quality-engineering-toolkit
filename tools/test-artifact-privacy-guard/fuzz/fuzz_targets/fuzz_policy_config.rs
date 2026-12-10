#![no_main]

use artifact_guard_core::{parse_policy_str, validate_policy};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(cfg) = parse_policy_str(s, "yaml") {
            let _ = validate_policy(cfg);
        }
        if let Ok(cfg) = parse_policy_str(s, "toml") {
            let _ = validate_policy(cfg);
        }
    }
});
