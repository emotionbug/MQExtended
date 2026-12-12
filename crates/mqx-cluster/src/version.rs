use std::io;

use bytes::Bytes;
use serde::Serialize;

use crate::{ClusterError, StateMachine};

// Reserved by MessagePack; all versioned payloads carry this tag.
const TAG: u8 = 0xc1;
pub(crate) fn split<'a>(
    body: &'a [u8],
    kind: &'static str,
) -> Result<(u16, &'a [u8]), ClusterError> {
    match body {
        [TAG, high, low, payload @ ..] => Ok((u16::from_be_bytes([*high, *low]), payload)),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("missing or truncated {kind} version"),
        )
        .into()),
    }
}

pub(crate) fn encode(value: &impl Serialize, version: u16) -> io::Result<Bytes> {
    let mut body = header(version);
    rmp_serde::encode::write_named(&mut body, value).map_err(crate::transport::invalid_data)?;
    Ok(body.into())
}

fn header(version: u16) -> Vec<u8> {
    let [high, low] = version.to_be_bytes();
    // Leave room for a small command or WAL record after the three-byte tag.
    let mut body = Vec::with_capacity(128);
    body.extend_from_slice(&[TAG, high, low]);
    body
}

pub(crate) fn encode_command<S: StateMachine>(
    command: &S::Command,
    version: u16,
) -> Result<Bytes, ClusterError> {
    let mut body = header(version);
    S::encode_command(version, command, &mut body)?;
    Ok(body.into())
}

pub(crate) fn check_app<S: StateMachine>(
    kind: &'static str,
    version: u16,
) -> Result<(), ClusterError> {
    if version != 0 && (S::READ_VERSION..=S::WRITE_VERSION).contains(&version) {
        Ok(())
    } else {
        Err(unsupported(
            kind,
            version,
            (S::READ_VERSION, S::WRITE_VERSION),
        ))
    }
}

pub(crate) fn unsupported(kind: &'static str, version: u16, range: (u16, u16)) -> ClusterError {
    ClusterError::UnsupportedVersion {
        kind,
        version,
        oldest: range.0,
        newest: range.1,
    }
}

pub(crate) type VersionMismatch = (&'static str, u16, u16, u16);

pub(crate) fn mismatch(error: &ClusterError) -> Option<VersionMismatch> {
    match error {
        ClusterError::UnsupportedVersion {
            kind,
            version,
            oldest,
            newest,
        } => Some((*kind, *version, *oldest, *newest)),
        _ => None,
    }
}

pub(crate) fn io_mismatch(error: &io::Error) -> Option<VersionMismatch> {
    mismatch(error.get_ref()?.downcast_ref::<ClusterError>()?)
}

pub(crate) fn from_io(error: io::Error) -> ClusterError {
    match io_mismatch(&error) {
        Some((kind, version, oldest, newest)) => unsupported(kind, version, (oldest, newest)),
        None => error.into(),
    }
}

pub(crate) fn command_version<S: StateMachine>(body: &[u8]) -> Result<(u16, &[u8]), ClusterError> {
    let (version, payload) = split(body, "application command")?;
    check_app::<S>("application command", version)?;
    Ok((version, payload))
}
