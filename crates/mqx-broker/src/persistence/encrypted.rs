//! Encrypted `.mqx` snapshot: header magic, state version, and 16 random
//! file-ID bytes, followed by frames. Each frame is a big-endian u32 plaintext
//! length (0..=64 KiB) and exactly that many bytes plus the DataKey overhead.
//! Each sealed frame authenticates the full header, its u64 big-endian index
//! (starting at 0), and its length. A sealed zero-length frame is mandatory at
//! EOF. No total snapshot size limit is added; the codec buffers at most one
//! sealed and one decrypted frame, plus ordinary file buffering. The terminal
//! frame detects truncation at a complete frame boundary.

use std::io::{self, Read, Write};

use mqx_atrest::{DataKey, OVERHEAD};

use super::{STATE_VERSION_BYTE, check_state_version};

const MAGIC: &[u8] = b"MQXPCRYPT\0";
const PREFIX_LEN: usize = MAGIC.len() + 1;
const HEADER_LEN: usize = PREFIX_LEN + 16;
const CHUNK: usize = 64 * 1024;

fn rejected(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, reason)
}

struct Stream<'a> {
    key: &'a DataKey,
    header: [u8; HEADER_LEN],
    index: u64,
}

impl Stream<'_> {
    fn aad(&self, len: [u8; 4]) -> [u8; HEADER_LEN + 12] {
        let mut aad = [0; HEADER_LEN + 12];
        aad[..HEADER_LEN].copy_from_slice(&self.header);
        aad[HEADER_LEN..HEADER_LEN + 8].copy_from_slice(&self.index.to_be_bytes());
        aad[HEADER_LEN + 8..].copy_from_slice(&len);
        aad
    }

    fn advance(&mut self) -> io::Result<()> {
        self.index = self
            .index
            .checked_add(1)
            .ok_or_else(|| rejected("encrypted persistence frame index exhausted"))?;
        Ok(())
    }

    fn write_frame(&mut self, output: &mut impl Write, data: &[u8]) -> io::Result<()> {
        let len = (data.len() as u32).to_be_bytes();
        let sealed = self.key.seal(&self.aad(len), data)?;
        if !data.is_empty() {
            self.advance()?;
        }
        output.write_all(&len)?;
        output.write_all(&sealed)
    }
}

pub(super) struct Writer<'a, W> {
    output: W,
    stream: Stream<'a>,
    pending: Vec<u8>,
}

impl<'a, W: Write> Writer<'a, W> {
    pub(super) fn new(mut output: W, key: &'a DataKey) -> io::Result<Self> {
        let mut header = [0; HEADER_LEN];
        header[..MAGIC.len()].copy_from_slice(MAGIC);
        header[MAGIC.len()] = STATE_VERSION_BYTE;
        getrandom::fill(&mut header[PREFIX_LEN..]).map_err(io::Error::other)?;
        output.write_all(&header)?;
        Ok(Self {
            output,
            stream: Stream {
                key,
                header,
                index: 0,
            },
            pending: Vec::with_capacity(CHUNK),
        })
    }

    pub(super) fn finish(mut self) -> io::Result<()> {
        self.flush_pending()?;
        self.stream.write_frame(&mut self.output, &[])
    }

    fn flush_pending(&mut self) -> io::Result<()> {
        if !self.pending.is_empty() {
            self.stream.write_frame(&mut self.output, &self.pending)?;
            self.pending.clear();
        }
        Ok(())
    }
}

impl<W: Write> Write for Writer<'_, W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.pending.is_empty() && data.len() >= CHUNK {
            self.stream.write_frame(&mut self.output, &data[..CHUNK])?;
            return Ok(CHUNK);
        }
        let count = data.len().min(CHUNK - self.pending.len());
        self.pending.extend_from_slice(&data[..count]);
        if self.pending.len() == CHUNK {
            self.flush_pending()?;
        }
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_pending()?;
        self.output.flush()
    }
}

pub(super) struct Reader<'a, R> {
    input: R,
    stream: Stream<'a>,
    sealed: Vec<u8>,
    plaintext: Vec<u8>,
    position: usize,
    status: Status,
}

enum Status {
    Reading,
    Finished,
    Failed,
}

impl<'a, R: Read> Reader<'a, R> {
    pub(super) fn new(mut input: R, key: &'a DataKey) -> io::Result<Self> {
        let mut header = [0; HEADER_LEN];
        read_exact(&mut input, &mut header[..PREFIX_LEN])?;
        let recognised = header.starts_with(MAGIC);
        if recognised {
            check_state_version(header[MAGIC.len()])?;
        }
        read_exact(&mut input, &mut header[PREFIX_LEN..])?;
        if !recognised {
            return Err(rejected(
                "expected an encrypted MQExtended persistence snapshot",
            ));
        }
        Ok(Self {
            input,
            stream: Stream {
                key,
                header,
                index: 0,
            },
            sealed: Vec::new(),
            plaintext: Vec::new(),
            position: 0,
            status: Status::Reading,
        })
    }

    fn next_frame(&mut self) -> io::Result<()> {
        let mut len = [0; 4];
        read_exact(&mut self.input, &mut len)?;
        let size = u32::from_be_bytes(len) as usize;
        if size > CHUNK {
            return Err(rejected("encrypted persistence frame exceeds 64 KiB"));
        }
        self.sealed.resize(size + OVERHEAD, 0);
        read_exact(&mut self.input, &mut self.sealed)?;
        self.plaintext = Vec::new();
        self.plaintext = self.stream.key.open(&self.stream.aad(len), &self.sealed)?;
        self.position = 0;
        if size == 0 {
            match self.input.read_exact(&mut [0]) {
                Ok(()) => {
                    return Err(rejected(
                        "data follows the encrypted persistence terminal frame",
                    ));
                }
                Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => {}
                Err(error) => return Err(error),
            }
            self.status = Status::Finished;
        } else {
            self.stream.advance()?;
        }
        Ok(())
    }
}

impl<R: Read> Read for Reader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        match self.status {
            Status::Finished => return Ok(0),
            Status::Failed => return Err(rejected("invalid encrypted persistence stream")),
            Status::Reading if output.is_empty() => return Ok(0),
            Status::Reading => {}
        }
        if self.position == self.plaintext.len()
            && let Err(error) = self.next_frame()
        {
            // A decoder must never be able to resume after a failed frame.
            self.status = Status::Failed;
            return Err(error);
        }
        let count = output.len().min(self.plaintext.len() - self.position);
        output[..count].copy_from_slice(&self.plaintext[self.position..self.position + count]);
        self.position += count;
        Ok(count)
    }
}

fn read_exact(reader: &mut impl Read, output: &mut [u8]) -> io::Result<()> {
    reader.read_exact(output).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            rejected("truncated encrypted persistence snapshot")
        } else {
            error
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_bind_file_identity_order_and_finality() {
        let key = DataKey::new(&[42; 32]);
        let seal = |data: &[u8]| {
            let mut bytes = Vec::new();
            let mut writer = Writer::new(&mut bytes, &key).unwrap();
            writer.write_all(data).unwrap();
            writer.finish().unwrap();
            bytes
        };
        let open = |bytes: &[u8]| -> io::Result<Vec<u8>> {
            let mut output = Vec::new();
            Reader::new(bytes, &key)?.read_to_end(&mut output)?;
            Ok(output)
        };
        let mut data = vec![0xa1; 2 * CHUNK + 5];
        data[CHUNK..2 * CHUNK].fill(0xb2);
        let original = seal(&data);
        let independent = seal(&data);
        assert_ne!(original[..HEADER_LEN], independent[..HEADER_LEN]);
        assert_eq!(open(&original).unwrap(), data);
        assert!(open(&seal(&[])).unwrap().is_empty());

        let first_end = HEADER_LEN + 4 + CHUNK + OVERHEAD;
        let second_end = first_end + 4 + CHUNK + OVERHEAD;
        let final_start = original.len() - 4 - OVERHEAD;
        let mut reordered = Vec::new();
        reordered.extend_from_slice(&original[..HEADER_LEN]);
        reordered.extend_from_slice(&original[first_end..second_end]);
        reordered.extend_from_slice(&original[HEADER_LEN..first_end]);
        reordered.extend_from_slice(&original[second_end..]);

        let mut spliced = original.clone();
        spliced[first_end..second_end].copy_from_slice(&independent[first_end..second_end]);
        let mut appended = original.clone();
        appended.push(0);
        let mut oversized = original.clone();
        oversized[HEADER_LEN..HEADER_LEN + 4].copy_from_slice(&((CHUNK + 1) as u32).to_be_bytes());

        for (why, bytes) in [
            ("different order", reordered.as_slice()),
            ("different file", spliced.as_slice()),
            ("missing terminal", &original[..final_start]),
            ("truncated terminal", &original[..original.len() - 1]),
            ("data after terminal", appended.as_slice()),
            ("oversized frame", oversized.as_slice()),
        ] {
            assert_eq!(
                open(bytes).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied,
                "{why}",
            );
        }
    }
}
