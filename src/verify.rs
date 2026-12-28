//! Verifies the real lock state of the login collection through the Secret
//! Service (`org.freedesktop.secrets`) on the user D-Bus session.
//!
//! This shells out to `busctl` (systemd) with a fixed argument vector (never via
//! a shell) instead of linking a D-Bus library: it adds no dependencies and no
//! `unsafe`, and `busctl` is present wherever the systemd user session is.
//! The trade-offs are documented in the README.

use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crate::error::{Error, Phase};

/// Absolute locations tried for `busctl`, so `$PATH` cannot redirect the call.
pub const BUSCTL_PATHS: [&str; 2] = ["/usr/bin/busctl", "/bin/busctl"];

const COLLECTION_PATH: &str = "/org/freedesktop/secrets/collection/login";

pub const BUSCTL_ARGS: [&str; 6] = [
    "--user",
    "get-property",
    "org.freedesktop.secrets",
    COLLECTION_PATH,
    "org.freedesktop.Secret.Collection",
    "Locked",
];

const POLL_INTERVAL: Duration = Duration::from_millis(20);
/// How long to keep re-checking a collection that still reports `Locked`
/// after the control protocol succeeded.
const SETTLE_TIME: Duration = Duration::from_secs(3);

fn unavailable(msg: impl Into<String>) -> Error {
    Error::VerifyUnavailable(msg.into())
}

/// Parses `busctl get-property` output for a boolean property (`b true` / `b false`).
pub fn parse_locked(output: &str) -> Result<bool, Error> {
    match output.trim() {
        "b true" => Ok(true),
        "b false" => Ok(false),
        _ => Err(unavailable("unexpected reply from busctl")),
    }
}

/// Runs `program` with `args` (no shell), killing it after `timeout`.
/// Returns its stdout on success.
pub fn run_command(program: &Path, args: &[&str], timeout: Duration) -> Result<String, Error> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| unavailable(format!("cannot run {}: {e}", program.display())))?;

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Timeout(Phase::Verify, timeout.as_secs().max(1)));
            }
            Ok(None) => thread::sleep(POLL_INTERVAL),
            Err(e) => return Err(unavailable(format!("cannot wait for busctl: {e}"))),
        }
    };

    // Replies are tiny, so the pipes cannot fill up while we poll.
    let mut stdout = String::new();
    if let Some(mut pipe) = child.stdout.take() {
        let _ = pipe.read_to_string(&mut stdout);
    }
    if status.success() {
        return Ok(stdout);
    }
    let mut stderr = String::new();
    if let Some(mut pipe) = child.stderr.take() {
        let _ = pipe.read_to_string(&mut stderr);
    }
    let detail = stderr.trim();
    Err(unavailable(if detail.is_empty() {
        format!("busctl failed ({status})")
    } else {
        format!("busctl failed: {detail}")
    }))
}

/// Queries the `Locked` property once. `Ok(true)` means the collection is locked.
pub fn query_locked(program: &Path, timeout: Duration) -> Result<bool, Error> {
    parse_locked(&run_command(program, &BUSCTL_ARGS, timeout)?)
}

/// Finds an installed `busctl`.
pub fn find_busctl() -> Result<&'static Path, Error> {
    BUSCTL_PATHS
        .iter()
        .map(Path::new)
        .find(|path| path.is_file())
        .ok_or_else(|| unavailable("busctl not found (install systemd)"))
}

/// Queries the lock state with the system `busctl`.
pub fn query_system_locked(timeout: Duration) -> Result<bool, Error> {
    query_locked(find_busctl()?, timeout)
}

/// Succeeds only once `query` reports the collection unlocked. A collection that
/// still reports locked is re-checked for up to `settle`, then `StillLocked`.
pub fn confirm_unlocked(
    mut query: impl FnMut() -> Result<bool, Error>,
    settle: Duration,
    interval: Duration,
) -> Result<(), Error> {
    let deadline = Instant::now() + settle;
    loop {
        if !query()? {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(Error::StillLocked);
        }
        thread::sleep(interval);
    }
}

/// Confirms through D-Bus that the login collection is unlocked.
pub fn confirm_system_unlocked(timeout: Duration) -> Result<(), Error> {
    let busctl = find_busctl()?;
    confirm_unlocked(
        || query_locked(busctl, timeout),
        SETTLE_TIME.min(timeout),
        POLL_INTERVAL * 5,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SH: &str = "/bin/sh";

    fn sh(script: &str, timeout: Duration) -> Result<String, Error> {
        run_command(Path::new(SH), &["-c", script], timeout)
    }

    #[test]
    fn parses_busctl_booleans() {
        assert!(!parse_locked("b false\n").unwrap());
        assert!(parse_locked("b true\n").unwrap());
        assert!(matches!(
            parse_locked("s \"false\""),
            Err(Error::VerifyUnavailable(_))
        ));
        assert!(matches!(parse_locked(""), Err(Error::VerifyUnavailable(_))));
    }

    #[test]
    fn query_reports_unlocked_and_locked() {
        let secs = Duration::from_secs(5);
        let out = sh("echo 'b false'", secs).unwrap();
        assert!(!parse_locked(&out).unwrap());
        let out = sh("echo 'b true'", secs).unwrap();
        assert!(parse_locked(&out).unwrap());
    }

    #[test]
    fn arguments_are_passed_without_a_shell() {
        let out = run_command(
            Path::new("/bin/echo"),
            &["$(touch /tmp/x)", ";", "b false"],
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(out.trim(), "$(touch /tmp/x) ; b false");
        assert_eq!(BUSCTL_ARGS[3], "/org/freedesktop/secrets/collection/login");
        assert_eq!(BUSCTL_ARGS[4], "org.freedesktop.Secret.Collection");
        assert_eq!(BUSCTL_ARGS[5], "Locked");
    }

    #[test]
    fn failing_command_reports_stderr() {
        let err = sh("echo 'no such service' >&2; exit 1", Duration::from_secs(5)).unwrap_err();
        match err {
            Error::VerifyUnavailable(msg) => assert!(msg.contains("no such service"), "{msg}"),
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn missing_program_is_unavailable() {
        let err = run_command(
            Path::new("/nonexistent/busctl"),
            &[],
            Duration::from_secs(1),
        )
        .unwrap_err();
        assert!(matches!(err, Error::VerifyUnavailable(_)));
    }

    #[test]
    fn hung_command_times_out_and_is_killed() {
        let started = Instant::now();
        let err = sh("exec sleep 30", Duration::from_millis(100)).unwrap_err();
        assert!(matches!(err, Error::Timeout(Phase::Verify, _)));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn verification_succeeds_when_unlocked() {
        let result = confirm_unlocked(|| Ok(false), Duration::ZERO, Duration::ZERO);
        assert!(result.is_ok());
    }

    #[test]
    fn verification_waits_for_a_slow_unlock() {
        let mut calls = 0;
        let result = confirm_unlocked(
            || {
                calls += 1;
                Ok(calls < 3)
            },
            Duration::from_secs(5),
            Duration::from_millis(1),
        );
        assert!(result.is_ok());
        assert_eq!(calls, 3);
    }

    #[test]
    fn control_success_but_collection_still_locked_fails() {
        let result = confirm_unlocked(
            || Ok(true),
            Duration::from_millis(20),
            Duration::from_millis(1),
        );
        let err = result.unwrap_err();
        assert!(matches!(err, Error::StillLocked));
        assert_eq!(err.code(), crate::error::exit::STILL_LOCKED);
        assert!(err.to_string().contains("still"));
    }

    #[test]
    fn verification_failure_is_propagated() {
        let result = confirm_unlocked(
            || Err(unavailable("no bus")),
            Duration::from_secs(1),
            Duration::ZERO,
        );
        assert!(matches!(result, Err(Error::VerifyUnavailable(_))));
    }
}
