//! Minimal network clients shared by back-ends.

pub(crate) mod http;
pub(crate) mod ldap;
pub(crate) mod memcached;
pub(crate) mod resp;

use std::{
    io,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::net::TcpStream;

pub(crate) const BACKEND_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(crate) struct TlsTime;

impl rustls::time_provider::TimeProvider for TlsTime {
    fn current_time(&self) -> Option<rustls::pki_types::UnixTime> {
        checked_unix_time(SystemTime::now())
    }
}

fn checked_unix_time(now: SystemTime) -> Option<rustls::pki_types::UnixTime> {
    // Rustls's default provider unwraps this conversion. A broker booted
    // with a pre-epoch clock should fail TLS verification, not panic.
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(rustls::pki_types::UnixTime::since_unix_epoch)
}

async fn line(stream: &mut BufReader<TcpStream>, buffer: &mut Vec<u8>) -> io::Result<()> {
    buffer.clear();
    stream.read_until(b'\n', buffer).await?;
    if !buffer.ends_with(b"\r\n") {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "missing protocol line ending",
        ));
    }
    buffer.truncate(buffer.len() - 2);
    Ok(())
}

fn protocol_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid server response")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_time_fails_closed_before_the_epoch_and_recovers_after_clock_set() {
        assert_eq!(checked_unix_time(UNIX_EPOCH - Duration::from_secs(1)), None);
        let corrected = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
        assert_eq!(
            checked_unix_time(corrected).unwrap().as_secs(),
            1_800_000_000
        );
    }
}
