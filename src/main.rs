//! Unlocks the GNOME keyring login collection by sending a password to the
//! `gnome-keyring-daemon` control socket, then verifying the result over D-Bus.

mod error;
mod input;
mod protocol;
mod socket;
mod verify;

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;
use std::time::Duration;

use error::Error;

const HELP: &str = "\
Unlock the GNOME Keyring login collection from a terminal.

Usage:
  keyring-unlock-rs [--timeout SECS]   prompt for the password (or read it from stdin)
  keyring-unlock-rs --status           report whether the login collection is locked

The password is read from stdin: with a no-echo prompt on a terminal, otherwise
as raw bytes (nothing is trimmed). It is never accepted as an argument.

Options:
  --status          Do not ask for a password; only report the lock state
  --timeout SECS    Timeout for each step, 1-3600 seconds (default 10)
  -h, --help        Show this help
  -V, --version     Show the version

Exit codes:
  0    unlocked (or, with --status, already unlocked)
  1    other error
  2    usage error
  3    control socket not found
  4    control socket rejected (wrong owner, permissions, symlink, or peer)
  5    unlock denied (incorrect password)
  6    timeout
  7    collection is locked (also: control success but still locked)
  8    lock state could not be verified (D-Bus / busctl problem)
  9    no usable password (empty, too long, or end of input)
  130  interrupted
";

const DEFAULT_TIMEOUT_SECS: u64 = 10;
const MAX_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Help,
    Version,
    Status { timeout: Duration },
    Unlock { timeout: Duration },
}

fn parse_timeout(value: &str) -> Result<Duration, Error> {
    match value.parse::<u64>() {
        Ok(secs @ 1..=MAX_TIMEOUT_SECS) => Ok(Duration::from_secs(secs)),
        _ => Err(Error::Usage(format!(
            "invalid timeout '{value}' (expected 1-{MAX_TIMEOUT_SECS} seconds)"
        ))),
    }
}

fn parse_args(args: impl IntoIterator<Item = OsString>) -> Result<Command, Error> {
    let mut status = false;
    let mut timeout = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let Some(arg) = arg.to_str() else {
            return Err(Error::Usage("arguments must be valid UTF-8".into()));
        };
        match arg {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            "--status" => status = true,
            "--timeout" => {
                let value = args
                    .next()
                    .ok_or_else(|| Error::Usage("--timeout requires a value".into()))?;
                timeout = parse_timeout(value.to_str().unwrap_or_default())?;
            }
            _ if arg.starts_with("--timeout=") => {
                timeout = parse_timeout(&arg["--timeout=".len()..])?;
            }
            _ => {
                // Deliberately does not echo the argument: it could be a password.
                return Err(Error::Usage(
                    "unexpected argument (the password is read from stdin, never from arguments)"
                        .into(),
                ));
            }
        }
    }
    Ok(if status {
        Command::Status { timeout }
    } else {
        Command::Unlock { timeout }
    })
}

fn status(timeout: Duration) -> Result<(), Error> {
    if verify::query_system_locked(timeout)? {
        println!("locked");
        Err(Error::Locked)
    } else {
        println!("unlocked");
        Ok(())
    }
}

fn unlock(timeout: Duration) -> Result<(), Error> {
    // Find and vet the socket first so a missing daemon fails before prompting.
    let uid = socket::current_uid();
    let candidates = socket::control_socket_candidates(
        env::var_os("XDG_RUNTIME_DIR"),
        env::var_os("GNOME_KEYRING_CONTROL"),
        uid,
    );
    let path = socket::first_valid(&candidates, uid)?;

    let password = input::read_password("Keyring password: ")?;
    let secs = timeout.as_secs();

    let mut stream = socket::connect_authenticated(&path, uid, timeout)?;
    let result = protocol::unlock(&mut stream, &password);
    drop(password);
    result.map_err(|e| e.classify_timeout(secs))?;

    // A successful control exchange is not proof; ask the Secret Service.
    verify::confirm_system_unlocked(timeout)?;
    println!("Login collection unlocked");
    Ok(())
}

fn run() -> Result<(), Error> {
    match parse_args(env::args_os().skip(1))? {
        Command::Help => print!("{HELP}"),
        Command::Version => println!("keyring-unlock-rs {}", env!("CARGO_PKG_VERSION")),
        Command::Status { timeout } => status(timeout)?,
        Command::Unlock { timeout } => unlock(timeout)?,
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        // `--status` already printed its answer on stdout.
        Err(Error::Locked) => Error::Locked.exit_code(),
        Err(e) => {
            eprintln!("{e}");
            e.exit_code()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Command, Error> {
        parse_args(args.iter().map(OsString::from))
    }

    #[test]
    fn parses_commands() {
        let default = Duration::from_secs(DEFAULT_TIMEOUT_SECS);
        assert_eq!(parse(&[]).unwrap(), Command::Unlock { timeout: default });
        assert_eq!(parse(&["--help"]).unwrap(), Command::Help);
        assert_eq!(parse(&["-V"]).unwrap(), Command::Version);
        assert_eq!(
            parse(&["--status", "--timeout", "3"]).unwrap(),
            Command::Status {
                timeout: Duration::from_secs(3)
            }
        );
        assert_eq!(
            parse(&["--timeout=7"]).unwrap(),
            Command::Unlock {
                timeout: Duration::from_secs(7)
            }
        );
    }

    #[test]
    fn rejects_bad_arguments_without_echoing_them() {
        for args in [
            &["hunter2"][..],
            &["--timeout"],
            &["--timeout", "0"],
            &["--timeout=abc"],
            &["--timeout=99999"],
        ] {
            let err = parse(args).unwrap_err();
            assert!(matches!(err, Error::Usage(_)));
            assert!(!err.to_string().contains("hunter2"));
        }
    }
}
