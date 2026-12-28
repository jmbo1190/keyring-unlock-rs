//! Error type and process exit codes.

use std::error;
use std::fmt;
use std::io;
use std::path::PathBuf;
use std::process::ExitCode;

/// Process exit codes. Documented in the README; keep both in sync.
pub mod exit {
    pub const FAILURE: u8 = 1;
    pub const USAGE: u8 = 2;
    pub const SOCKET_NOT_FOUND: u8 = 3;
    pub const SOCKET_REJECTED: u8 = 4;
    pub const DENIED: u8 = 5;
    pub const TIMEOUT: u8 = 6;
    pub const STILL_LOCKED: u8 = 7;
    pub const VERIFY_UNAVAILABLE: u8 = 8;
    pub const NO_PASSWORD: u8 = 9;
    pub const INTERRUPTED: u8 = 130;
}

/// Phase of the exchange that timed out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Connect,
    Send,
    Receive,
    Verify,
}

impl fmt::Display for Phase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Connect => "connecting to the control socket",
            Self::Send => "sending the unlock request",
            Self::Receive => "waiting for the daemon's response",
            Self::Verify => "querying the Secret Service",
        })
    }
}

#[derive(Debug)]
pub enum Error {
    Usage(String),
    ReadPassword(io::Error),
    EmptyPassword,
    PasswordTooLong,
    /// Ctrl+C was typed at the password prompt.
    Interrupted,
    /// End of input (Ctrl+D) at the password prompt.
    EndOfInput,
    SocketNotFound,
    SocketRejected {
        path: PathBuf,
        reason: String,
    },
    PeerMismatch {
        expected_uid: u32,
        actual_uid: u32,
    },
    PeerCredentials(io::Error),
    Connect(io::Error),
    Send(io::Error),
    Receive(io::Error),
    Timeout(Phase, u64),
    InvalidResponseLength(u32),
    Denied,
    Failed,
    NoDaemon,
    UnknownResult(u32),
    /// The control protocol reported success but the collection is still locked.
    StillLocked,
    /// The collection is locked (used by `--status`).
    Locked,
    VerifyUnavailable(String),
}

impl Error {
    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.code())
    }

    pub fn code(&self) -> u8 {
        match self {
            Self::Usage(_) => exit::USAGE,
            Self::EmptyPassword | Self::EndOfInput | Self::PasswordTooLong => exit::NO_PASSWORD,
            Self::Interrupted => exit::INTERRUPTED,
            Self::SocketNotFound => exit::SOCKET_NOT_FOUND,
            Self::SocketRejected { .. } | Self::PeerMismatch { .. } | Self::PeerCredentials(_) => {
                exit::SOCKET_REJECTED
            }
            Self::Denied => exit::DENIED,
            Self::Timeout(..) => exit::TIMEOUT,
            Self::StillLocked | Self::Locked => exit::STILL_LOCKED,
            Self::VerifyUnavailable(_) => exit::VERIFY_UNAVAILABLE,
            _ => exit::FAILURE,
        }
    }
}

impl Error {
    /// Turns socket-timeout I/O errors into [`Error::Timeout`].
    #[must_use]
    pub fn classify_timeout(self, secs: u64) -> Self {
        match self {
            Self::Connect(e) if is_timeout(&e) => Self::Timeout(Phase::Connect, secs),
            Self::Send(e) if is_timeout(&e) => Self::Timeout(Phase::Send, secs),
            Self::Receive(e) if is_timeout(&e) => Self::Timeout(Phase::Receive, secs),
            other => other,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(msg) => write!(f, "{msg}\nTry 'keyring-unlock-rs --help'."),
            Self::ReadPassword(e) => write!(f, "Error reading password: {e}"),
            Self::EmptyPassword => f.write_str("Empty password; refusing to send it"),
            Self::PasswordTooLong => f.write_str("Password is too long"),
            Self::Interrupted => f.write_str("Interrupted"),
            Self::EndOfInput => f.write_str("No password entered (end of input)"),
            Self::SocketNotFound => f.write_str(
                "Unable to find the gnome-keyring control socket \
                 (checked $XDG_RUNTIME_DIR/keyring/control and $GNOME_KEYRING_CONTROL/control)",
            ),
            Self::SocketRejected { path, reason } => write!(
                f,
                "Refusing to use control socket {}: {reason}",
                path.display()
            ),
            Self::PeerMismatch {
                expected_uid,
                actual_uid,
            } => write!(
                f,
                "Refusing to send the password: the socket peer runs as uid {actual_uid}, \
                 expected uid {expected_uid}"
            ),
            Self::PeerCredentials(e) => write!(
                f,
                "Refusing to send the password: cannot verify the socket peer: {e}"
            ),
            Self::Connect(e) => write!(f, "Error connecting to control socket: {e}"),
            Self::Send(e) => write!(f, "Error sending data to gnome-keyring control: {e}"),
            Self::Receive(e) => write!(f, "Error reading response from gnome-keyring control: {e}"),
            Self::Timeout(phase, secs) => {
                write!(f, "Timed out after {secs}s while {phase}")
            }
            Self::InvalidResponseLength(len) => write!(f, "Invalid response length: {len}"),
            Self::Denied => f.write_str("Unlock denied by gnome-keyring (incorrect password?)"),
            Self::Failed => f.write_str("Unlock failed"),
            Self::NoDaemon => f.write_str("No gnome-keyring daemon"),
            Self::UnknownResult(code) => write!(f, "Unknown response: {code}"),
            Self::StillLocked => f.write_str(
                "The control protocol reported success, but the login collection is still \
                 locked. The password may not match the login keyring, or the control socket \
                 belongs to a different gnome-keyring-daemon than the one serving \
                 org.freedesktop.secrets",
            ),
            Self::Locked => f.write_str("The login collection is locked"),
            Self::VerifyUnavailable(msg) => write!(
                f,
                "Cannot verify the login collection state: {msg}. \
                 The unlock result is unconfirmed"
            ),
        }
    }
}

impl error::Error for Error {
    fn source(&self) -> Option<&(dyn error::Error + 'static)> {
        match self {
            Self::ReadPassword(e)
            | Self::Connect(e)
            | Self::Send(e)
            | Self::Receive(e)
            | Self::PeerCredentials(e) => Some(e),
            _ => None,
        }
    }
}

/// Whether an I/O error is a socket timeout (`SO_RCVTIMEO` reports `WouldBlock`).
pub fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}
