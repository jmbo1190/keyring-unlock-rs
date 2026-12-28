//! Password input: a no-echo prompt on terminals, raw bytes otherwise.
//!
//! Passwords are held in [`Zeroizing`] buffers that are allocated once at their
//! maximum size, so growing them never leaves stale copies behind. Input is read
//! straight from a duplicate of the stdin file descriptor, bypassing the
//! process-wide buffered `Stdin` (whose internal buffer cannot be wiped).

use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};

use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use zeroize::Zeroizing;

use crate::error::Error;

/// Upper bound on the password size, in bytes.
pub const MAX_PASSWORD_LEN: usize = 64 * 1024;

pub type Password = Zeroizing<Vec<u8>>;

const ETX: u8 = 0x03;
const EOT: u8 = 0x04;
const BACKSPACE: u8 = 0x08;
const KILL_LINE: u8 = 0x15;
const DEL: u8 = 0x7f;

fn new_password() -> Password {
    Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_LEN))
}

/// Reads the password from stdin: a no-echo prompt if stdin is a terminal,
/// otherwise the exact bytes of the stream.
pub fn read_password(prompt: &str) -> Result<Password, Error> {
    let stdin = io::stdin();
    let is_tty = stdin.is_terminal();
    let fd = rustix::io::dup(&stdin).map_err(|e| Error::ReadPassword(e.into()))?;
    let mut file = File::from(fd);
    if is_tty {
        prompt_password(&mut file, &mut io::stderr(), prompt)
    } else {
        read_piped(&mut file)
    }
}

/// Reads the whole stream, preserving every byte (no trimming, no newline removal).
pub fn read_piped(reader: &mut impl Read) -> Result<Password, Error> {
    // One spare byte so the over-limit check never forces `read_to_end` to grow
    // (and thereby copy) the buffer or fall back to an unzeroized probe buffer.
    let mut password = Zeroizing::new(Vec::with_capacity(MAX_PASSWORD_LEN + 1));
    reader
        .take(MAX_PASSWORD_LEN as u64 + 1)
        .read_to_end(&mut password)
        .map_err(Error::ReadPassword)?;
    if password.len() > MAX_PASSWORD_LEN {
        return Err(Error::PasswordTooLong);
    }
    if password.is_empty() {
        return Err(Error::EmptyPassword);
    }
    Ok(password)
}

/// Restores the saved terminal attributes when dropped.
struct TerminalGuard<'a> {
    tty: &'a File,
    original: Termios,
}

impl<'a> TerminalGuard<'a> {
    /// Switches the terminal to no-echo, unbuffered mode. Signal generation is
    /// disabled too, so Ctrl+C reaches us as a byte and the terminal can be
    /// restored instead of the process dying with echo still off.
    fn new(tty: &'a File) -> Result<Self, Error> {
        let original = termios::tcgetattr(tty).map_err(|e| Error::ReadPassword(e.into()))?;
        let mut raw = original.clone();
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG);
        raw.special_codes[SpecialCodeIndex::VMIN] = 1;
        raw.special_codes[SpecialCodeIndex::VTIME] = 0;
        termios::tcsetattr(tty, OptionalActions::Drain, &raw)
            .map_err(|e| Error::ReadPassword(e.into()))?;
        Ok(Self { tty, original })
    }
}

impl Drop for TerminalGuard<'_> {
    fn drop(&mut self) {
        let _ = termios::tcsetattr(self.tty, OptionalActions::Now, &self.original);
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Key {
    Continue,
    Done,
    Interrupt,
    Eof,
}

/// Minimal line editor for the no-echo prompt.
struct LineEditor {
    buf: Password,
}

impl LineEditor {
    fn new() -> Self {
        Self {
            buf: new_password(),
        }
    }

    fn feed(&mut self, byte: u8) -> Result<Key, Error> {
        match byte {
            ETX => return Ok(Key::Interrupt),
            EOT if self.buf.is_empty() => return Ok(Key::Eof),
            b'\n' | b'\r' => return Ok(Key::Done),
            BACKSPACE | DEL => self.erase_char(),
            KILL_LINE => self.buf.clear(),
            // Ctrl+D with text entered, like other control bytes that the
            // terminal would otherwise echo, is ignored.
            EOT => {}
            _ => {
                if self.buf.len() >= MAX_PASSWORD_LEN {
                    return Err(Error::PasswordTooLong);
                }
                self.buf.push(byte);
            }
        }
        Ok(Key::Continue)
    }

    /// Removes the last UTF-8 character (or last byte if the input is not UTF-8).
    fn erase_char(&mut self) {
        while let Some(byte) = self.buf.pop() {
            if byte & 0xC0 != 0x80 {
                break;
            }
        }
    }
}

/// Prompts on `prompt_out` and reads one line from the terminal `tty` without echo.
pub fn prompt_password(
    tty: &mut File,
    prompt_out: &mut impl Write,
    prompt: &str,
) -> Result<Password, Error> {
    let guard = TerminalGuard::new(tty)?;
    let _ = write!(prompt_out, "{prompt}");
    let _ = prompt_out.flush();

    let result = read_line(&mut &*guard.tty);

    // The user's Enter was not echoed; move to the next line.
    let _ = writeln!(prompt_out);
    drop(guard);
    result
}

fn read_line(reader: &mut impl Read) -> Result<Password, Error> {
    let mut editor = LineEditor::new();
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut byte[..]) {
            Ok(0) => return Err(Error::EndOfInput),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::ReadPassword(e)),
        }
        match editor.feed(byte[0])? {
            Key::Continue => {}
            Key::Done => break,
            Key::Interrupt => return Err(Error::Interrupted),
            Key::Eof => return Err(Error::EndOfInput),
        }
    }
    if editor.buf.is_empty() {
        return Err(Error::EmptyPassword);
    }
    Ok(editor.buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustix::fs::{Mode, OFlags};
    use rustix::pty;

    #[test]
    fn piped_input_is_preserved_exactly() {
        for input in [
            &b"  lead and trail  "[..],
            b"two  words\ttab",
            "pässwörd-日本語-🔑".as_bytes(),
            b"with newline\n",
            b"line1\nline2\r\n",
            b"\xff\xfenot utf-8",
        ] {
            let password = read_piped(&mut &*input).unwrap();
            assert_eq!(&password[..], input);
        }
    }

    #[test]
    fn piped_empty_input_is_rejected() {
        assert!(matches!(
            read_piped(&mut &b""[..]),
            Err(Error::EmptyPassword)
        ));
    }

    #[test]
    fn piped_input_over_limit_is_rejected() {
        let input = vec![b'a'; MAX_PASSWORD_LEN + 1];
        assert!(matches!(
            read_piped(&mut &input[..]),
            Err(Error::PasswordTooLong)
        ));
        let input = vec![b'a'; MAX_PASSWORD_LEN];
        let password = read_piped(&mut &input[..]).unwrap();
        assert_eq!(password.len(), MAX_PASSWORD_LEN);
        assert!(password.capacity() > MAX_PASSWORD_LEN);
    }

    fn edit(input: &[u8]) -> Result<Password, Error> {
        read_line(&mut &*input)
    }

    #[test]
    fn interactive_input_drops_the_line_terminator_only() {
        assert_eq!(&edit(b" a b \n").unwrap()[..], b" a b ");
        assert_eq!(&edit(b"secret\r").unwrap()[..], b"secret");
        assert_eq!(&edit(b"x\r\nignored").unwrap()[..], b"x");
    }

    #[test]
    fn interactive_editing_keys() {
        assert_eq!(&edit(b"abx\x7fc\n").unwrap()[..], b"abc");
        assert_eq!(&edit("aé\x7f\x08b\n".as_bytes()).unwrap()[..], b"b");
        assert_eq!(
            &edit("日本\x7fx\n".as_bytes()).unwrap()[..],
            "日x".as_bytes()
        );
        assert_eq!(&edit(b"junk\x15good\n").unwrap()[..], b"good");
        assert_eq!(&edit(b"ab\x04c\n").unwrap()[..], b"abc");
    }

    #[test]
    fn interactive_interrupt_eof_and_empty() {
        assert!(matches!(edit(b"ab\x03cd\n"), Err(Error::Interrupted)));
        assert!(matches!(edit(b"\x04"), Err(Error::EndOfInput)));
        assert!(matches!(edit(b"abc"), Err(Error::EndOfInput)));
        assert!(matches!(edit(b"\n"), Err(Error::EmptyPassword)));
    }

    /// Opens a pseudo-terminal pair; the slave side is the "user's terminal".
    fn pty_pair() -> (File, File) {
        let master = pty::openpt(pty::OpenptFlags::RDWR | pty::OpenptFlags::NOCTTY).unwrap();
        pty::grantpt(&master).unwrap();
        pty::unlockpt(&master).unwrap();
        let name = pty::ptsname(&master, Vec::new()).unwrap();
        let slave = rustix::fs::open(&name, OFlags::RDWR | OFlags::NOCTTY, Mode::empty()).unwrap();
        (File::from(master), File::from(slave))
    }

    /// Types `input` on the master side once the prompt has put the terminal
    /// into no-echo mode, so the bytes are not mangled by the cooked line discipline.
    fn type_when_prompted(
        mut master: File,
        slave: &File,
        input: &'static [u8],
    ) -> std::thread::JoinHandle<File> {
        let slave = slave.try_clone().unwrap();
        std::thread::spawn(move || {
            for _ in 0..500 {
                let modes = termios::tcgetattr(&slave).unwrap().local_modes;
                if !modes.contains(LocalModes::ECHO) {
                    master.write_all(input).unwrap();
                    return master;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            // Unblock the reader so a failure shows up as an error, not a hang.
            let _ = master.write_all(b"\x03");
            master
        })
    }

    #[test]
    fn prompt_disables_echo_and_restores_terminal() {
        let (master, mut slave) = pty_pair();
        let before = termios::tcgetattr(&slave).unwrap();
        assert!(before.local_modes.contains(LocalModes::ECHO));

        let typist = type_when_prompted(master, &slave, "pa ss é\r".as_bytes());
        let mut prompt = Vec::new();
        let password = prompt_password(&mut slave, &mut prompt, "Password: ").unwrap();

        assert_eq!(&password[..], "pa ss é".as_bytes());
        let _master = typist.join().unwrap(); // keep the terminal open until now
        assert!(String::from_utf8(prompt).unwrap().starts_with("Password: "));
        let after = termios::tcgetattr(&slave).unwrap();
        assert_eq!(after.local_modes, before.local_modes);
    }

    #[test]
    fn prompt_restores_terminal_on_interrupt() {
        let (master, mut slave) = pty_pair();
        let before = termios::tcgetattr(&slave).unwrap();

        let typist = type_when_prompted(master, &slave, b"abc\x03");
        let result = prompt_password(&mut slave, &mut Vec::new(), "");

        let _master = typist.join().unwrap();
        assert!(matches!(result, Err(Error::Interrupted)));
        let after = termios::tcgetattr(&slave).unwrap();
        assert_eq!(after.local_modes, before.local_modes);
    }
}
