//! The gnome-keyring control protocol (a private, big-endian binary format).
//!
//! 1. Send a credentials byte (0x00).
//! 2. Send `[packet_length: u32][op_code: u32][password_length: u32][password]`.
//! 3. Read `[response_length: u32][result_code: u32]`.

use std::io::{Read, Write};

use zeroize::Zeroizing;

use crate::error::Error;

/// Control operation that unlocks the login keyring.
const CONTROL_OP_UNLOCK: u32 = 1;

const CONTROL_RESULT_OK: u32 = 0;
const CONTROL_RESULT_DENIED: u32 = 1;
const CONTROL_RESULT_FAILED: u32 = 2;
const CONTROL_RESULT_NO_DAEMON: u32 = 3;

/// Packet length field + op code field.
const PACKET_HEADER_LEN: u32 = 8;
/// Response length field + result code field.
const RESPONSE_LEN: u32 = 8;

/// Encodes an unlock packet. The result contains the password, so it is zeroized on drop.
fn encode_unlock_packet(password: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let password_len = u32::try_from(password.len()).map_err(|_| Error::PasswordTooLong)?;
    let packet_len = (PACKET_HEADER_LEN + 4)
        .checked_add(password_len)
        .ok_or(Error::PasswordTooLong)?;

    let mut packet = Zeroizing::new(Vec::with_capacity(12 + password.len()));
    packet.extend_from_slice(&packet_len.to_be_bytes());
    packet.extend_from_slice(&CONTROL_OP_UNLOCK.to_be_bytes());
    packet.extend_from_slice(&password_len.to_be_bytes());
    packet.extend_from_slice(password);
    Ok(packet)
}

fn read_u32(reader: &mut impl Read) -> Result<u32, Error> {
    let mut buf = [0u8; 4];
    reader.read_exact(&mut buf).map_err(Error::Receive)?;
    Ok(u32::from_be_bytes(buf))
}

/// Runs the unlock exchange with the daemon over an already connected stream.
///
/// `Ok` means only that the daemon accepted the request; callers must still
/// check the collection's actual state.
pub fn unlock(stream: &mut (impl Read + Write), password: &[u8]) -> Result<(), Error> {
    let packet = encode_unlock_packet(password)?;

    // The daemon expects a single NUL byte first, used to check peer credentials.
    stream.write_all(&[0]).map_err(Error::Send)?;
    stream.write_all(&packet).map_err(Error::Send)?;
    stream.flush().map_err(Error::Send)?;

    let response_len = read_u32(stream)?;
    if response_len != RESPONSE_LEN {
        return Err(Error::InvalidResponseLength(response_len));
    }

    match read_u32(stream)? {
        CONTROL_RESULT_OK => Ok(()),
        CONTROL_RESULT_DENIED => Err(Error::Denied),
        CONTROL_RESULT_FAILED => Err(Error::Failed),
        CONTROL_RESULT_NO_DAEMON => Err(Error::NoDaemon),
        code => Err(Error::UnknownResult(code)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Phase;
    use std::os::unix::net::UnixStream;
    use std::thread;
    use std::time::Duration;

    /// Plays the daemon side: reads the full request, then replies with `response`.
    fn fake_daemon(response: Vec<u8>) -> (UnixStream, thread::JoinHandle<Vec<u8>>) {
        let (client, mut server) = UnixStream::pair().unwrap();
        let handle = thread::spawn(move || {
            let mut credentials = [0u8; 1];
            server.read_exact(&mut credentials).unwrap();
            let packet_len = read_u32(&mut server).unwrap();
            let mut rest = vec![0u8; packet_len as usize - 4];
            server.read_exact(&mut rest).unwrap();
            server.write_all(&response).unwrap();

            let mut request = credentials.to_vec();
            request.extend_from_slice(&packet_len.to_be_bytes());
            request.extend_from_slice(&rest);
            request
        });
        (client, handle)
    }

    fn response(len: u32, code: u32) -> Vec<u8> {
        [len.to_be_bytes(), code.to_be_bytes()].concat()
    }

    #[test]
    fn encodes_unlock_packet() {
        let packet = encode_unlock_packet(b"hunter2").unwrap();
        let expected: Vec<u8> = [
            &19u32.to_be_bytes()[..],
            &CONTROL_OP_UNLOCK.to_be_bytes(),
            &7u32.to_be_bytes(),
            b"hunter2",
        ]
        .concat();
        assert_eq!(&packet[..], &expected[..]);
    }

    #[test]
    fn sends_credentials_byte_then_packet() {
        let (mut client, daemon) = fake_daemon(response(RESPONSE_LEN, CONTROL_RESULT_OK));
        unlock(&mut client, b"pw").unwrap();

        let request = daemon.join().unwrap();
        assert_eq!(request[0], 0);
        assert_eq!(request[1..], encode_unlock_packet(b"pw").unwrap()[..]);
    }

    fn unlock_with_response(response: Vec<u8>) -> Result<(), Error> {
        let (mut client, daemon) = fake_daemon(response);
        let result = unlock(&mut client, b"pw");
        daemon.join().unwrap();
        result
    }

    fn unlock_with_result(code: u32) -> Result<(), Error> {
        unlock_with_response(response(RESPONSE_LEN, code))
    }

    #[test]
    fn maps_result_codes() {
        assert!(unlock_with_result(CONTROL_RESULT_OK).is_ok());
        assert!(matches!(
            unlock_with_result(CONTROL_RESULT_DENIED),
            Err(Error::Denied)
        ));
        assert!(matches!(
            unlock_with_result(CONTROL_RESULT_FAILED),
            Err(Error::Failed)
        ));
        assert!(matches!(
            unlock_with_result(CONTROL_RESULT_NO_DAEMON),
            Err(Error::NoDaemon)
        ));
        assert!(matches!(
            unlock_with_result(42),
            Err(Error::UnknownResult(42))
        ));
    }

    #[test]
    fn rejects_unexpected_response_length() {
        let result = unlock_with_response(response(12, CONTROL_RESULT_OK));
        assert!(matches!(result, Err(Error::InvalidResponseLength(12))));
    }

    #[test]
    fn reports_truncated_response() {
        // The daemon closes its end after sending only the length field.
        let result = unlock_with_response(RESPONSE_LEN.to_be_bytes().to_vec());
        assert!(matches!(result, Err(Error::Receive(_))));
    }

    #[test]
    fn password_bytes_are_sent_verbatim() {
        for password in [
            &b"  padded  "[..],
            b"two  spaces\tand\ttabs",
            "pässwörd-日本語-🔑".as_bytes(),
            b"newline\n",
            b"",
        ] {
            let (mut client, daemon) = fake_daemon(response(RESPONSE_LEN, CONTROL_RESULT_OK));
            unlock(&mut client, password).unwrap();
            let request = daemon.join().unwrap();

            let len = u32::try_from(password.len()).unwrap();
            assert_eq!(request[1..5], (len + 12).to_be_bytes());
            assert_eq!(request[9..13], len.to_be_bytes());
            assert_eq!(&request[13..], password);
        }
    }

    #[test]
    fn incorrect_password_is_reported_as_denied() {
        let err = unlock_with_result(CONTROL_RESULT_DENIED).unwrap_err();
        assert!(err.to_string().contains("incorrect password"));
    }

    #[test]
    fn read_timeout_is_reported_when_daemon_is_silent() {
        let (mut client, _server) = UnixStream::pair().unwrap();
        client
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        // Writes succeed into the socket buffer; the response never arrives.
        let err = unlock(&mut client, b"pw").unwrap_err().classify_timeout(1);
        assert!(matches!(err, Error::Timeout(Phase::Receive, 1)), "{err:?}");
    }
}
