use std::fs;
use std::process::Command;

use tempfile::TempDir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_artifact-guard")
}

#[test]
fn cli_scan_clean_and_dirty_exit_codes() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let clean_file = dir.path().join("clean.log");
    fs::write(&clean_file, "2026-12-10 INFO test passed in 12ms\n")?;

    let ok_out = Command::new(bin_path())
        .args(["scan", clean_file.to_str().unwrap_or("")])
        .output()?;
    assert_eq!(ok_out.status.code(), Some(0));

    let dirty_file = dir.path().join("dirty.log");
    fs::write(
        &dirty_file,
        "Authorization: Bearer fake_cli_secret_token_1234567890\n",
    )?;

    let fail_out = Command::new(bin_path())
        .args([
            "scan",
            dirty_file.to_str().unwrap_or(""),
            "--format",
            "sarif",
        ])
        .output()?;
    assert_eq!(fail_out.status.code(), Some(2));
    let stdout = String::from_utf8_lossy(&fail_out.stdout);
    let sarif: serde_json::Value = serde_json::from_str(&stdout)?;
    assert_eq!(sarif["version"], "2.1.0");
    assert!(!stdout.contains("fake_cli_secret_token_1234567890"));
    Ok(())
}

#[test]
fn cli_policy_init_and_validate() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let policy_path = dir.path().join("privacy-policy.yaml");

    let init_out = Command::new(bin_path())
        .args([
            "policy",
            "init",
            "--out",
            policy_path.to_str().unwrap_or(""),
        ])
        .output()?;
    assert_eq!(init_out.status.code(), Some(0));

    let val_out = Command::new(bin_path())
        .args(["policy", "validate", policy_path.to_str().unwrap_or("")])
        .output()?;
    assert_eq!(val_out.status.code(), Some(0));
    Ok(())
}

#[test]
fn cli_uninspected_media_fails_when_flag_set() -> Result<(), Box<dyn std::error::Error>> {
    let dir = TempDir::new()?;
    let png = dir.path().join("screenshot.png");
    fs::write(&png, [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])?;

    let out = Command::new(bin_path())
        .args(["scan", png.to_str().unwrap_or(""), "--fail-on-uninspected"])
        .output()?;
    assert_eq!(out.status.code(), Some(2));
    Ok(())
}

#[test]
fn cli_missing_input_returns_exit_code_4() -> Result<(), Box<dyn std::error::Error>> {
    let out = Command::new(bin_path())
        .args(["scan", "./does-not-exist-artifact-xyz-12345"])
        .output()?;
    assert_eq!(out.status.code(), Some(4));
    Ok(())
}
