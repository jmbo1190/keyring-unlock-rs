# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Overview

Rust rewrite of [gnome-keyring-unlock](https://codeberg.org/umglurf/gnome-keyring-unlock). Unlocks the GNOME keyring by reading a password from stdin and sending it to the gnome-keyring-daemon control socket via its binary protocol over a Unix domain socket.

## Build Commands

- `cargo build` — build debug binary
- `cargo build --release` — build release binary
- `cargo check` — type-check without producing a binary
- `cargo test` — run unit tests
- `cargo fmt` — format
- `cargo clippy --all-targets --locked -- -D warnings` — lint (CI fails on any warning)

## Architecture

Binary crate split into modules in `src/`: `main.rs` (CLI), `input.rs` (no-echo prompt / raw stdin, zeroized), `socket.rs` (candidate lookup, path validation, `SO_PEERCRED` peer check, connect timeout), `protocol.rs` (control protocol, generic over `Read + Write`, tested with `UnixStream::pair()`), `verify.rs` (Locked check through `busctl`, no shell), `error.rs` (`Error` enum + exit codes). Dependencies: `rustix` (safe termios / peercred / uid) and `zeroize`; `unsafe` is forbidden. Opt-in real-session checks live in `tests/real_keyring.rs` (`--ignored`, read-only).

The gnome-keyring control protocol is a big-endian binary format over a Unix socket:
1. Send a credentials byte (0x00)
2. Send packet: `[packet_length: u32][op_code: u32][password_length: u32][password_bytes]`
3. Read response: `[response_length: u32][result_code: u32]`

The password is sent only after the socket path is validated and the peer uid matches. Control-protocol success is never trusted alone; `verify.rs` confirms `Locked == false` over D-Bus. The real socket is mode 0666 in a 0700 directory, so only the directory mode is checked.

## Notes

- Rust edition 2021, MSRV 1.75 (`rust-version`); `Cargo.lock` must stay format v3 and dependencies must build on 1.75 (e.g. `zeroize` is held at 1.8.x)
- Lints are configured in `Cargo.toml` (`[lints]`): `clippy::pedantic` is on and `unsafe_code` is forbidden
- CI: `.github/workflows/ci.yml` (fmt, clippy, test, release build on 1.75 and stable)
- Linux-only (`std::os::unix`)
