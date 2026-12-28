//! Locating, validating and connecting to the gnome-keyring control socket.
//!
//! The password is only ever sent over a stream whose peer was authenticated
//! with `SO_PEERCRED` *after* connecting. That check, not the path inspection
//! before it, is what protects against time-of-check/time-of-use races: if the
//! path is swapped for an attacker's socket between validation and `connect`,
//! the peer's uid will not match and nothing is transmitted.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use rustix::net::sockopt;

use crate::error::{is_timeout, Error, Phase};

/// Group- or world-writable permission bits.
const WRITABLE_BY_OTHERS: u32 = 0o022;

pub fn current_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Lists the possible control socket paths, in order of preference: the
/// per-user runtime directory first, then the session's `GNOME_KEYRING_CONTROL`.
pub fn control_socket_candidates(
    xdg_runtime_dir: Option<OsString>,
    gnome_keyring_control: Option<OsString>,
    uid: u32,
) -> Vec<PathBuf> {
    let runtime_dir = xdg_runtime_dir
        .filter(|dir| !dir.is_empty())
        .map_or_else(|| PathBuf::from(format!("/run/user/{uid}")), PathBuf::from);
    let mut candidates = vec![runtime_dir.join("keyring").join("control")];

    if let Some(dir) = gnome_keyring_control.filter(|dir| !dir.is_empty()) {
        let path = PathBuf::from(dir).join("control");
        if !candidates.contains(&path) {
            candidates.push(path);
        }
    }
    candidates
}

fn reject(path: &Path, reason: impl Into<String>) -> Error {
    Error::SocketRejected {
        path: path.to_owned(),
        reason: reason.into(),
    }
}

/// Checks `path` without following symlinks. `Ok(false)` means it does not exist.
///
/// The socket and its directory must be owned by `uid`, the directory must not
/// be writable by others, and neither may be a symlink.
pub fn validate_socket_path(path: &Path, uid: u32) -> Result<bool, Error> {
    if !path.is_absolute() {
        return Err(reject(path, "path is not absolute"));
    }

    if let Some(dir) = path.parent() {
        let meta = match fs::symlink_metadata(dir) {
            Ok(meta) => meta,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
            Err(e) => return Err(reject(dir, format!("cannot inspect directory: {e}"))),
        };
        if !meta.file_type().is_dir() {
            return Err(reject(dir, "not a directory (symlinks are not followed)"));
        }
        if meta.uid() != uid {
            return Err(reject(
                dir,
                format!("directory owned by uid {}", meta.uid()),
            ));
        }
        if meta.mode() & WRITABLE_BY_OTHERS != 0 {
            return Err(reject(dir, "directory is writable by group or others"));
        }
    }

    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(reject(path, format!("cannot inspect: {e}"))),
    };
    let file_type = meta.file_type();
    if file_type.is_symlink() {
        return Err(reject(path, "is a symlink"));
    }
    if !file_type.is_socket() {
        return Err(reject(path, "is not a Unix-domain socket"));
    }
    if meta.uid() != uid {
        return Err(reject(path, format!("owned by uid {}", meta.uid())));
    }
    // The daemon creates its socket with mode 0666, so the socket's own mode is
    // not checked: access is controlled by the directory above and by the
    // peer-credential check after connecting.
    Ok(true)
}

/// Returns the first candidate that exists. A candidate that exists but fails
/// validation is an error rather than being skipped.
pub fn first_valid(candidates: &[PathBuf], uid: u32) -> Result<PathBuf, Error> {
    for path in candidates {
        if validate_socket_path(path, uid)? {
            return Ok(path.clone());
        }
    }
    Err(Error::SocketNotFound)
}

/// Fails unless the process on the other end of `stream` runs as `uid`.
pub fn verify_peer(stream: &UnixStream, uid: u32) -> Result<(), Error> {
    let cred =
        sockopt::get_socket_peercred(stream).map_err(|e| Error::PeerCredentials(e.into()))?;
    let actual_uid = cred.uid.as_raw();
    if actual_uid == uid {
        Ok(())
    } else {
        Err(Error::PeerMismatch {
            expected_uid: uid,
            actual_uid,
        })
    }
}

/// Runs a blocking operation on a helper thread, giving up after `timeout`.
/// The thread is abandoned on timeout; the process is about to exit anyway.
fn with_timeout<T: Send + 'static>(
    timeout: Duration,
    phase: Phase,
    op: impl FnOnce() -> T + Send + 'static,
) -> Result<T, Error> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(op());
    });
    rx.recv_timeout(timeout)
        .map_err(|_| Error::Timeout(phase, timeout.as_secs().max(1)))
}

/// Connects to `path`, applies I/O timeouts and authenticates the peer.
/// Nothing is written to the socket before the peer check passes.
pub fn connect_authenticated(
    path: &Path,
    uid: u32,
    timeout: Duration,
) -> Result<UnixStream, Error> {
    let target = path.to_owned();
    let stream = with_timeout(timeout, Phase::Connect, move || UnixStream::connect(target))?
        .map_err(|e| {
            if is_timeout(&e) {
                Error::Timeout(Phase::Connect, timeout.as_secs().max(1))
            } else {
                Error::Connect(e)
            }
        })?;

    verify_peer(&stream, uid)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(Error::Connect)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(Error::Connect)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::os::unix::net::UnixListener;

    /// A private temporary directory (mode 0700) removed on drop.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir()
                .join(format!("keyring-unlock-rs-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
            Self(dir)
        }

        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn bind(path: &Path, mode: u32) -> UnixListener {
        let listener = UnixListener::bind(path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        listener
    }

    fn rejection(result: Result<bool, Error>) -> String {
        match result {
            Err(Error::SocketRejected { reason, .. }) => reason,
            other => panic!("expected rejection, got {other:?}"),
        }
    }

    #[test]
    fn prefers_runtime_dir_over_gnome_keyring_control() {
        let candidates =
            control_socket_candidates(Some("/run/user/7".into()), Some("/tmp/kr".into()), 7);
        assert_eq!(
            candidates,
            [
                PathBuf::from("/run/user/7/keyring/control"),
                PathBuf::from("/tmp/kr/control")
            ]
        );
    }

    #[test]
    fn derives_runtime_dir_from_uid_instead_of_hardcoding() {
        let expected = [PathBuf::from("/run/user/4242/keyring/control")];
        assert_eq!(control_socket_candidates(None, None, 4242), expected);
        assert_eq!(
            control_socket_candidates(Some("".into()), None, 4242),
            expected
        );
    }

    #[test]
    fn deduplicates_candidates() {
        let candidates = control_socket_candidates(
            Some("/run/user/7".into()),
            Some("/run/user/7/keyring".into()),
            7,
        );
        assert_eq!(candidates.len(), 1);
    }

    #[test]
    fn accepts_private_socket_owned_by_us() {
        let dir = TempDir::new("accept");
        let socket = dir.path("control");
        let _listener = bind(&socket, 0o700);
        assert!(validate_socket_path(&socket, current_uid()).unwrap());
        assert_eq!(
            first_valid(&[dir.path("missing"), socket.clone()], current_uid()).unwrap(),
            socket
        );
    }

    #[test]
    fn missing_socket_is_not_found() {
        let dir = TempDir::new("missing");
        let candidates = [dir.path("control"), dir.0.join("no-dir").join("control")];
        assert!(!validate_socket_path(&candidates[0], current_uid()).unwrap());
        assert!(matches!(
            first_valid(&candidates, current_uid()),
            Err(Error::SocketNotFound)
        ));
        assert!(matches!(
            first_valid(&[], current_uid()),
            Err(Error::SocketNotFound)
        ));
    }

    #[test]
    fn rejects_non_sockets_symlinks_and_relative_paths() {
        let dir = TempDir::new("reject");
        let file = dir.path("file");
        fs::write(&file, b"").unwrap();
        assert!(rejection(validate_socket_path(&file, current_uid())).contains("not a Unix"));

        let real = dir.path("real");
        let _listener = bind(&real, 0o700);
        let link = dir.path("link");
        symlink(&real, &link).unwrap();
        assert!(rejection(validate_socket_path(&link, current_uid())).contains("symlink"));

        assert!(rejection(validate_socket_path(
            Path::new("keyring/control"),
            current_uid()
        ))
        .contains("not absolute"));
    }

    #[test]
    fn rejects_symlinked_directory() {
        let dir = TempDir::new("dirlink");
        let real_dir = dir.path("real");
        fs::create_dir(&real_dir).unwrap();
        fs::set_permissions(&real_dir, fs::Permissions::from_mode(0o700)).unwrap();
        let _listener = bind(&real_dir.join("control"), 0o700);
        let link_dir = dir.path("link");
        symlink(&real_dir, &link_dir).unwrap();
        let reason = rejection(validate_socket_path(
            &link_dir.join("control"),
            current_uid(),
        ));
        assert!(reason.contains("not a directory"), "{reason}");
    }

    #[test]
    fn rejects_unexpected_owner() {
        let dir = TempDir::new("owner");
        let socket = dir.path("control");
        let _listener = bind(&socket, 0o700);
        let other_uid = current_uid() + 1;
        assert!(rejection(validate_socket_path(&socket, other_uid)).contains("owned by uid"));
    }

    #[test]
    fn rejects_permissive_modes() {
        let dir = TempDir::new("modes");
        let socket = dir.path("control");
        // The real daemon's socket is mode 0666 inside a private directory.
        let _listener = bind(&socket, 0o666);
        assert!(validate_socket_path(&socket, current_uid()).unwrap());

        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(rejection(validate_socket_path(&socket, current_uid()))
            .contains("directory is writable"));
    }

    #[test]
    fn unreadable_directory_is_a_permission_error() {
        if current_uid() == 0 {
            return; // root ignores directory permissions
        }
        let dir = TempDir::new("noaccess");
        let socket = dir.path("control");
        let _listener = bind(&socket, 0o700);
        fs::set_permissions(&dir.0, fs::Permissions::from_mode(0o000)).unwrap();
        let reason = rejection(validate_socket_path(&socket, current_uid()));
        assert!(reason.contains("cannot inspect"), "{reason}");
    }

    #[test]
    fn rejects_peer_with_unexpected_uid() {
        let dir = TempDir::new("peer");
        let socket = dir.path("control");
        let listener = bind(&socket, 0o700);
        let _server = thread::spawn(move || listener.accept().map(|(s, _)| s));

        let err =
            connect_authenticated(&socket, current_uid() + 1, Duration::from_secs(5)).unwrap_err();
        match err {
            Error::PeerMismatch {
                expected_uid,
                actual_uid,
            } => {
                assert_eq!(expected_uid, current_uid() + 1);
                assert_eq!(actual_uid, current_uid());
            }
            other => panic!("unexpected error: {other:?}"),
        }
    }

    #[test]
    fn connects_to_authenticated_peer_and_sets_timeouts() {
        let dir = TempDir::new("connect");
        let socket = dir.path("control");
        let listener = bind(&socket, 0o700);
        let _server = thread::spawn(move || listener.accept().map(|(s, _)| s));

        let timeout = Duration::from_secs(5);
        let stream = connect_authenticated(&socket, current_uid(), timeout).unwrap();
        assert_eq!(stream.read_timeout().unwrap(), Some(timeout));
        assert_eq!(stream.write_timeout().unwrap(), Some(timeout));
    }

    #[test]
    fn nothing_is_sent_to_a_rejected_peer() {
        let dir = TempDir::new("nosend");
        let socket = dir.path("control");
        let listener = bind(&socket, 0o700);
        let server = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            std::io::Read::read_to_end(&mut conn, &mut buf).unwrap();
            buf
        });

        assert!(connect_authenticated(&socket, current_uid() + 1, Duration::from_secs(5)).is_err());
        // The stream was dropped without any write, so the server sees EOF only.
        assert_eq!(server.join().unwrap(), Vec::<u8>::new());
    }

    #[test]
    fn connection_refused_is_a_connect_error() {
        let dir = TempDir::new("refused");
        let socket = dir.path("control");
        drop(bind(&socket, 0o700)); // the socket file remains, nobody listens
        let err =
            connect_authenticated(&socket, current_uid(), Duration::from_secs(5)).unwrap_err();
        assert!(matches!(err, Error::Connect(_)), "{err:?}");
    }

    #[test]
    fn slow_connect_times_out() {
        let result = with_timeout(Duration::from_millis(50), Phase::Connect, || {
            thread::sleep(Duration::from_secs(5));
        });
        assert!(matches!(result, Err(Error::Timeout(Phase::Connect, 1))));
    }
}
