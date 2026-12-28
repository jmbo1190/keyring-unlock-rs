//! Opt-in checks against the real user session. They are read-only: they never
//! send a password and never lock, reset or modify a keyring.
//!
//! Run with: `cargo test --test real_keyring -- --ignored`

use std::process::Command;

fn run(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_keyring-unlock-rs"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
#[ignore = "talks to the real user D-Bus session; run with --ignored"]
fn status_reports_a_lock_state() {
    let output = run(&["--status"]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    match output.status.code() {
        Some(0) => assert_eq!(stdout.trim(), "unlocked"),
        Some(7) => assert_eq!(stdout.trim(), "locked"),
        other => panic!(
            "status failed ({other:?}): {}",
            String::from_utf8_lossy(&output.stderr)
        ),
    }
}

#[test]
fn version_and_help_work_without_a_session() {
    let version = run(&["--version"]);
    assert!(version.status.success());
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("keyring-unlock-rs "));
    assert!(run(&["--help"]).status.success());
    assert_eq!(run(&["--bogus"]).status.code(), Some(2));
}
