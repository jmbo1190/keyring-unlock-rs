# keyring-unlock-rs

Unlock the GNOME Keyring **login collection** from a terminal, without X11,
Seahorse, SSH forwarding or replacing the running daemon. Rust rewrite of
[gnome-keyring-unlock](https://codeberg.org/umglurf/gnome-keyring-unlock).

```console
$ keyring-unlock-rs
Keyring password:
Login collection unlocked
```

It sends the password to the existing `gnome-keyring-daemon` over its control
socket, then **asks the Secret Service over D-Bus whether the collection is
really unlocked**. It never starts, restarts or replaces a daemon.

## Installation

Requirements: Linux, Rust 1.75 or newer (minimum supported: 1.75; CI also tests
current stable), and at runtime `systemd`'s `busctl` (package `systemd`, present
on Ubuntu) plus a running `gnome-keyring-daemon` (package `gnome-keyring`).

```sh
cargo build --release --locked
install -m 0755 target/release/keyring-unlock-rs ~/.local/bin/
# or: cargo install --path . --locked
```

`--locked` keeps the pinned dependency versions (`Cargo.lock` is format v3, readable by
Cargo 1.75). **Building downloads crates from crates.io** (`rustix`, `zeroize` and
their dependencies); the resulting binary does no network access.

## Usage

```sh
keyring-unlock-rs                         # prompts without echo on a terminal
printf '%s' "$PASSWORD" | keyring-unlock-rs   # raw bytes from stdin
keyring-unlock-rs < /path/to/password-file
keyring-unlock-rs --status                # lock state only, no password
keyring-unlock-rs --timeout 30            # per-step timeout (1-3600 s, default 10)
```

- **Terminal stdin:** prompts, disables echo, restores the terminal on success,
  error and Ctrl+C. The Enter key's terminator is removed; Backspace, Ctrl+U
  work; Ctrl+C / Ctrl+D (on an empty line) cancel.
- **Piped/redirected stdin:** the bytes are sent exactly as read: **nothing is
  trimmed, including a trailing newline** (use `printf '%s'`, not `echo`).
  Non-ASCII and non-UTF-8 bytes are preserved. Empty input is rejected.
- The password is never accepted as a command-line argument.

### Exit codes

| Code | Meaning |
|-----:|---------|
| 0 | Login collection is unlocked (verified) |
| 1 | Other error (I/O, daemon "failed", unknown reply) |
| 2 | Usage error |
| 3 | Control socket not found |
| 4 | Control socket rejected (owner, permissions, symlink, peer uid) |
| 5 | Unlock denied by the daemon (incorrect password) |
| 6 | Timeout (connect, send, receive, or D-Bus query) |
| 7 | Collection is locked (`--status`), or the daemon accepted the unlock but it is still locked |
| 8 | Lock state could not be verified (no D-Bus session, `busctl` missing, ...) |
| 9 | No usable password (empty, too long, end of input) |
| 130 | Interrupted (Ctrl+C at the prompt) |

`--status` prints `locked` or `unlocked` on stdout (exit 7 / 0).
Errors go to stderr; passwords and secrets are never printed.

## Security

**Password handling.** Read from stdin only, kept in zeroize-on-drop buffers
allocated once at full size (no reallocation copies), read from a duplicated
file descriptor to bypass `Stdin`'s internal buffer, and sent in a single
packet that is also zeroized. Never written to disk, argv, environment or logs.
Maximum length is 64 KiB.

**Socket validation.** The control socket is looked up first at
`$XDG_RUNTIME_DIR/keyring/control` (default `/run/user/<euid>/...`, derived from
the effective uid, never hardcoded), then `$GNOME_KEYRING_CONTROL/control`. The
path must be absolute; its directory and the socket must be real (not symlinks),
owned by the current user, and the directory must not be group/other-writable.
The socket's own mode is not checked because the daemon creates it `0666`
(access is gated by the private directory and the peer check). A candidate that
exists but fails validation is an error, not silently skipped.

**Peer authentication.** After `connect`, `SO_PEERCRED` must report the current
effective uid *before a single byte is sent*. This closes the time-of-check/
time-of-use window between path validation and connect: a swapped-in socket
owned by someone else receives nothing. This protects against other users, not
against another process of the same user (which could read the keyring anyway).

**Memory zeroization limits.** Zeroization is best-effort. Rust gives no
guarantee that no copy remains: the kernel's socket and terminal buffers, swap,
core dumps, the parent shell/`printf` that produced the password, and register
or stack spills are outside this program's control. Do not read the "zeroized"
buffers as a guarantee. Disable core dumps and use encrypted swap where it matters.
If the process is killed by SIGTERM/SIGKILL at the prompt, the terminal may stay
in no-echo mode (run `stty sane`).

**Verification.** Success is reported only when
`org.freedesktop.Secret.Collection.Locked` on
`/org/freedesktop/secrets/collection/login` is `false`. D-Bus is queried by
running `/usr/bin/busctl --user get-property ...` with a fixed argument vector
(no shell, absolute path, killed on timeout). Trade-off: a D-Bus library
(`zbus`, `dbus`) would avoid the subprocess but adds a large dependency tree
(or C bindings) and needs a newer compiler than 1.75; `busctl` adds nothing to
build and ships with the systemd user session this tool targets. It requires `busctl` at
runtime, and the Secret Service must be reachable on the user bus
(`DBUS_SESSION_BUS_ADDRESS`, or `$XDG_RUNTIME_DIR/bus`).

**Threat model.** In scope: other local users, stale/swapped sockets, mistyped
passwords, hung daemons, a false "success". Out of scope: malware running as
the same user, root, memory forensics.

**Risk of an unlocked Secret Service.** While unlocked, *any process of that
user with access to the session bus* can read every secret in the collection
(including notebook kernels). Unlock only where you accept that, and
lock again when done.

**Private protocol.** The control protocol is an undocumented, private
interface of GNOME Keyring (verified with 46.1). It may change; the code
checks response length and result codes and fails closed on anything unexpected.

## JupyterHub integration (Ubuntu 24.04, GNOME Keyring 46.1)

Setup that was verified: the systemd **user** manager runs `dbus` and the
`gnome-keyring-daemon` user service; the user bus is `unix:path=/run/user/<UID>/bus`;
the control socket is `/run/user/<UID>/keyring/control`.

1. Make sure the user session exists after login (`loginctl enable-linger <user>`
   if users must have one without a login session) and the keyring service runs
   (`systemctl --user status gnome-keyring-daemon.service`).
2. Give spawned servers a stable environment. In `jupyterhub_config.py`
   (edit it yourself; this tool never modifies JupyterHub), compute values
   per user rather than hardcoding a UID:

   ```python
   import pwd

   def user_env(spawner):
       uid = pwd.getpwnam(spawner.user.name).pw_uid
       runtime = f"/run/user/{uid}"
       return {
           "XDG_RUNTIME_DIR": runtime,
           "DBUS_SESSION_BUS_ADDRESS": f"unix:path={runtime}/bus",
       }

   # Spawner.environment accepts callables taking the spawner.
   c.Spawner.environment = user_env
   ```

   (This is also safe for multiple users: each server gets only its own user's paths.)
3. In a JupyterLab terminal run `keyring-unlock-rs` and type the password.
4. Verify from a notebook kernel:

   ```python
   import subprocess
   print(subprocess.run(
       ["busctl", "--user", "get-property", "org.freedesktop.secrets",
        "/org/freedesktop/secrets/collection/login",
        "org.freedesktop.Secret.Collection", "Locked"],
       capture_output=True, text=True).stdout)   # expect: b false
   ```
5. **After a reboot** the login collection is locked again (nothing unlocks it
   without a graphical or PAM login). Repeat step 3; there is no automatic unlock
   by design, and PAM is not touched.

## Troubleshooting

*Confirmed* = observed in the verified setup; *hypothesis* = plausible, not verified.

| Symptom | Notes |
|---|---|
| `busctl` fails / exit 8, "Failed to connect to bus" | **Confirmed:** no user D-Bus session visible to the process. Set `XDG_RUNTIME_DIR` and `DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$(id -u)/bus`. |
| `--status` says `locked` | **Confirmed** meaning. Unlock with this tool. |
| Competing daemons / "duplicate control sockets" | **Confirmed:** running `gnome-keyring-daemon --unlock` could start extra daemons that fought over the control socket; killing them also removed the socket path. This tool never starts a daemon. Keep a single systemd-managed daemon. |
| Exit 3, socket path missing | **Confirmed:** happens after the competing daemons were killed. Restoring the systemd socket and starting one daemon fixed it. Do not restart services from this tool; do it yourself (`systemctl --user restart gnome-keyring-daemon.socket gnome-keyring-daemon.service`). |
| Systemd socket activation | **Confirmed:** with the socket unit restored, one daemon served `org.freedesktop.secrets` and the control socket. Why exactly the socket vanished is a *hypothesis* (daemon cleanup on exit). |
| Exit 0 from the *old* utility but still locked | **Confirmed:** control-protocol success is not proof. This tool exits 7 in that case. *Hypotheses:* wrong password for that collection, or the control socket belongs to a different daemon than the bus one. |
| Seahorse needs a graphical prompt | **Confirmed:** unusable headless; that is the reason for this tool. |
| Independent check | `busctl --user get-property org.freedesktop.secrets /org/freedesktop/secrets/collection/login org.freedesktop.Secret.Collection Locked` → `b false`. |
| Exit 4 | Socket owned by another user, symlinked, or in a writable directory, or the peer uid differs. Investigate; do not bypass. |

## Development

```sh
cargo fmt --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

Unit tests use temporary Unix sockets, pseudo-terminals and `/bin/sh`
fixtures; none touch a real keyring. Read-only opt-in checks against the real
session (`--status` only; they never send a password or change a keyring):

```sh
cargo test --locked --test real_keyring -- --ignored
```

CI runs the four commands above on Rust 1.75 and stable.

## License

GPL-3.0-or-later, same as the original [gnome-keyring-unlock](https://codeberg.org/umglurf/gnome-keyring-unlock). See [LICENSE](LICENSE).
