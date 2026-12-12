use std::fs::{self, File};
use std::io::{self, IoSlice, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::FileExt;

use bytes::Bytes;
use mqx_atrest::{DataKey, OVERHEAD};
use tempfile::TempPath;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::spawn_blocking;

use crate::at_rest::denied;
use crate::snapshot::SnapshotMeta;
use crate::transport::{MAX_CONTROL_FRAME, decode, encode, invalid_data};

const MAGIC: &[u8; 7] = b"MQXSNAP";
const FORMAT_VERSION: u8 = b'2';
// This section includes the permanent retired IDs as well as live leases.
const MEMBERSHIP_LIMIT: u64 = 256 * 1024 * 1024;
const TRANSFER_CHUNK: usize = 256 * 1024;
const ENCRYPTED_MAGIC: &[u8; 8] = b"MQXSENC1";
const SEALED_LENGTH: usize = 8 + OVERHEAD;
const ENCRYPTED_HEADER: usize = ENCRYPTED_MAGIC.len() + SEALED_LENGTH;
// Hold the slot through install, not just upload, to bound both staged disk use
// and the number of application snapshots materialized for StateMachine::restore.
static STAGING: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Debug)]
pub(crate) struct SnapshotData {
    file: Arc<SnapshotFile>,
    stage: Option<Arc<Staged>>,
    // Offsets refer to the logical wire image, independently of disk encoding.
    app_start: u64,
    pub(crate) app_version: u16,
    pub(crate) leases: Bytes,
}

pub(crate) enum SnapshotBody<'a> {
    Encoded(&'a [u8]),
    Previous(&'a SnapshotData),
}

impl SnapshotBody<'_> {
    fn len(&self) -> u64 {
        match self {
            Self::Encoded(body) => body.len() as u64,
            Self::Previous(old) => old.size() - old.app_start,
        }
    }

    fn write_to(&self, dst: &mut impl Write) -> io::Result<()> {
        match self {
            Self::Encoded(body) => dst.write_all(body),
            Self::Previous(old) => {
                let len = self.len();
                if io::copy(&mut old.file.reader(old.app_start), dst)? != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(())
            }
        }
    }

    fn write_plain_to(&self, dst: &mut File) -> io::Result<()> {
        if let Self::Previous(old) = self {
            if old.file.encrypted.is_some() {
                return Err(denied("cannot downgrade an encrypted cluster snapshot"));
            }
            // Preserve the standard library's file-to-file copy fast path.
            let len = self.len();
            return old.file.at(old.app_start, |src| {
                if io::copy(&mut src.take(len), dst)? != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(())
            });
        }
        self.write_to(dst)
    }

    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "sparc", target_arch = "sparc64"))
    ))]
    fn clone_extents(&self, dst: &File, app_start: u64) -> io::Result<bool> {
        use rustix::{fs::ioctl_ficlone, io::Errno};

        let Self::Previous(old) = self else {
            return Ok(false);
        };
        if old.file.encrypted.is_some() || old.app_start != app_start || self.len() < 64 * 1024 {
            return Ok(false);
        }
        match ioctl_ficlone(dst, &old.file.handle) {
            Ok(()) if dst.metadata()?.len() == old.size() => Ok(true),
            Ok(()) => Err(invalid_data("source snapshot size changed")),
            Err(
                Errno::OPNOTSUPP
                | Errno::NOTTY
                | Errno::INVAL
                | Errno::XDEV
                | Errno::NOSYS
                | Errno::PERM,
            ) => Ok(false),
            Err(err) => Err(err.into()),
        }
    }
}

#[derive(Debug)]
struct Staged {
    path: TempPath,
    _slot: SemaphorePermit<'static>,
}

impl SnapshotData {
    pub(crate) fn size(&self) -> u64 {
        self.file.size
    }

    pub(crate) fn disk_size(&self) -> u64 {
        if self.file.encrypted.is_some() {
            encrypted_size(self.size()).expect("encrypted snapshot size fits on disk")
        } else {
            self.size()
        }
    }

    pub(crate) fn open(file: File, key: Option<DataKey>) -> io::Result<(SnapshotMeta, Self)> {
        Self::open_logical(SnapshotFile::open(file, key)?)
    }

    fn open_logical(file: SnapshotFile) -> io::Result<(SnapshotMeta, Self)> {
        let size = file.size;
        let mut reader = file.reader(0);
        let mut magic = [0; MAGIC.len()];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(invalid_data("unknown snapshot format"));
        }
        let version = read_byte(&mut reader)?;
        if version != FORMAT_VERSION {
            if !version.is_ascii_digit() {
                return Err(invalid_data("invalid snapshot format version byte"));
            }
            let supported = u16::from(FORMAT_VERSION - b'0');
            return Err(io::Error::other(crate::version::unsupported(
                "snapshot format",
                u16::from(version - b'0'),
                (supported, supported),
            )));
        }
        let mut version = [0; 2];
        reader.read_exact(&mut version)?;
        let app_version = u16::from_be_bytes(version);
        let meta = decode(&read_bounded(&mut reader, MAX_CONTROL_FRAME as u64)?)?;
        let leases = read_bounded(&mut reader, MEMBERSHIP_LIMIT)?;
        let len = read_u64(&mut reader)?;
        let app_start = reader.offset;
        if app_start.checked_add(len) != Some(size) {
            return Err(invalid_data("wrong application data length in snapshot"));
        }
        Ok((
            meta,
            Self {
                file: Arc::new(file),
                stage: None,
                app_start,
                app_version,
                leases,
            },
        ))
    }

    pub(crate) fn build(
        dir: &Path,
        name: &str,
        meta: &SnapshotMeta,
        leases: Bytes,
        app: SnapshotBody<'_>,
        app_version: u16,
        key: Option<DataKey>,
    ) -> io::Result<Self> {
        let meta = encode(meta)?;
        let app_len = app.len();
        let app_version_bytes = app_version.to_be_bytes();
        let header: [&[u8]; 8] = [
            MAGIC,
            &[FORMAT_VERSION],
            &app_version_bytes,
            &checked_len(meta.len(), MAX_CONTROL_FRAME as u64)?.to_be_bytes(),
            &meta,
            &checked_len(leases.len(), MEMBERSHIP_LIMIT)?.to_be_bytes(),
            &leases,
            &app_len.to_be_bytes(),
        ];
        let app_start = header.iter().map(|part| part.len() as u64).sum();
        let size = app_start + app_len;
        let mut temp = crate::snapshot::private_tempfile(dir)?;
        let write = (|| {
            let file = temp.as_file_mut();
            let encrypted = EncryptedSnapshot::create(file, size, key)?;
            if let Some(crypto) = &encrypted {
                let mut writer = EncryptedWriter::new(file, crypto, size);
                for part in header {
                    writer.write_all(part)?;
                }
                app.write_to(&mut writer)?;
                writer.finish()?;
            } else {
                // If the old body already lies at the new offset, a reflink
                // leaves just the header blocks to rewrite.
                #[cfg(all(
                    target_os = "linux",
                    not(any(target_arch = "sparc", target_arch = "sparc64"))
                ))]
                let cloned = app.clone_extents(file, app_start)?;
                #[cfg(not(all(
                    target_os = "linux",
                    not(any(target_arch = "sparc", target_arch = "sparc64"))
                )))]
                let cloned = false;
                // One writev in the common case. Keep the reflink/copy_file_range
                // body path and sync only after the complete image was written.
                let mut parts = header.map(IoSlice::new);
                let mut remaining = &mut parts[..];
                while !remaining.is_empty() {
                    match file.write_vectored(remaining) {
                        Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                        Ok(written) => IoSlice::advance_slices(&mut remaining, written),
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error),
                    }
                }
                if !cloned {
                    app.write_plain_to(file)?;
                }
            }
            file.sync_all()?;
            Ok(encrypted)
        })();
        let encrypted = match write {
            Ok(encrypted) => encrypted,
            Err(error) => {
                // Retry a disk-full attempt only if cleanup actually succeeded.
                temp.close().map_err(io::Error::other)?;
                return Err(error);
            }
        };
        let file = match temp.persist(dir.join(name)) {
            Ok(file) => file,
            Err(error) => {
                error.file.close().map_err(io::Error::other)?;
                return Err(error.error);
            }
        };
        // A failed directory sync after rename is not a failed staging attempt.
        File::open(dir)
            .and_then(|directory| directory.sync_all())
            .map_err(io::Error::other)?;
        Ok(Self {
            file: Arc::new(SnapshotFile::new(file, size, encrypted)),
            stage: None,
            app_start,
            app_version,
            leases,
        })
    }

    pub(crate) async fn receive(
        stream: &mut (impl AsyncRead + Unpin),
        dir: PathBuf,
        max: u64,
        key: Option<DataKey>,
    ) -> io::Result<(SnapshotMeta, Self)> {
        let size = read_transfer_length(stream, max).await?;
        let slot = STAGING.try_acquire().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "cluster snapshot staging slots exhausted",
            )
        })?;
        let mut staged = spawn_blocking(move || {
            let mut temp = crate::snapshot::private_tempfile(&dir)?;
            let encrypted = EncryptedSnapshot::create(temp.as_file_mut(), size, key)?;
            Ok::<_, io::Error>((temp, slot, encrypted, Vec::new()))
        })
        .await
        .map_err(io::Error::other)??;
        let mut remaining = size;
        let mut index = 0;
        let mut buffer = vec![0; size.min(TRANSFER_CHUNK as u64) as usize];
        // Accumulate small socket/TLS reads in the disk buffer itself. Move the
        // staging permit with the file so cancellation cannot leave an
        // in-flight write using disk after its slot has been released.
        while remaining > buffer.len() as u64 {
            stream.read_exact(&mut buffer).await?;
            (staged, buffer) = spawn_blocking(move || {
                let (temp, _, encrypted, ciphertext) = &mut staged;
                write_chunk(
                    temp.as_file_mut(),
                    encrypted.as_ref(),
                    index,
                    &buffer,
                    ciphertext,
                )?;
                Ok::<_, io::Error>((staged, buffer))
            })
            .await
            .map_err(io::Error::other)??;
            remaining -= buffer.len() as u64;
            index += 1;
        }
        let remaining = remaining as usize;
        stream.read_exact(&mut buffer[..remaining]).await?;
        spawn_blocking(move || {
            let (temp, _, encrypted, ciphertext) = &mut staged;
            write_chunk(
                temp.as_file_mut(),
                encrypted.as_ref(),
                index,
                &buffer[..remaining],
                ciphertext,
            )?;
            // Until the final write succeeds, let the tuple drop its
            // temporary file before releasing its staging permit.
            let (temp, slot, encrypted, _) = staged;
            let (file, path) = temp.into_parts();
            let (meta, mut data) = Self::open_logical(SnapshotFile::new(file, size, encrypted))?;
            data.stage = Some(Arc::new(Staged { path, _slot: slot }));
            Ok((meta, data))
        })
        .await
        .map_err(io::Error::other)?
    }

    pub(crate) async fn send(
        &self,
        stream: &mut (impl AsyncWrite + Unpin),
        max: u64,
    ) -> io::Result<()> {
        let size = self.size();
        check_transfer_length(size, max)?;
        stream.write_u64(size).await?;
        let mut file = self.file.clone();
        let mut buffer = ChunkBuffer::default();
        for index in 0..size.div_ceil(TRANSFER_CHUNK as u64) {
            (file, buffer) = spawn_blocking(move || {
                buffer.load(&file, index)?;
                Ok::<_, io::Error>((file, buffer))
            })
            .await
            .map_err(io::Error::other)??;
            stream.write_all(buffer.bytes()).await?;
        }
        Ok(())
    }

    pub(crate) fn application(&self) -> io::Result<Vec<u8>> {
        // Use the validated length, not a growing buffer.
        let len = self.size() - self.app_start;
        let mut body = Vec::new();
        // Allocation stays fallible on platforms with a narrow address space.
        body.try_reserve_exact(usize::try_from(len).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
        if self
            .file
            .reader(self.app_start)
            .take(len)
            .read_to_end(&mut body)? as u64
            != len
        {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        Ok(body)
    }

    pub(crate) fn publish(mut self, dir: &Path, name: &str) -> io::Result<Self> {
        if let Some(staged) = self.stage.take() {
            self.file.handle.sync_all()?;
            fs::rename(staged.path.as_ref() as &Path, dir.join(name))?;
            File::open(dir)?.sync_all()?;
        }
        Ok(self)
    }
}

#[derive(Debug)]
struct SnapshotFile {
    handle: File,
    size: u64,
    encrypted: Option<EncryptedSnapshot>,
    cursor: Mutex<()>,
}

impl SnapshotFile {
    fn new(handle: File, size: u64, encrypted: Option<EncryptedSnapshot>) -> Self {
        Self {
            handle,
            size,
            encrypted,
            cursor: Mutex::new(()),
        }
    }

    fn open(mut handle: File, key: Option<DataKey>) -> io::Result<Self> {
        let disk_size = handle.metadata()?.len();
        handle.rewind()?;
        let mut magic = [0; ENCRYPTED_MAGIC.len()];
        handle.read_exact(&mut magic).map_err(|error| {
            if key.is_some() {
                truncated_ciphertext(error)
            } else {
                error
            }
        })?;
        if &magic != ENCRYPTED_MAGIC {
            if key.is_some() {
                return Err(denied(
                    "encrypted cluster store contains a non-encrypted snapshot",
                ));
            }
            return Ok(Self::new(handle, disk_size, None));
        }
        let key =
            key.ok_or_else(|| denied("encrypted cluster snapshot requires an at-rest key"))?;
        let mut sealed_length = [0; SEALED_LENGTH];
        handle
            .read_exact(&mut sealed_length)
            .map_err(truncated_ciphertext)?;
        let length = key.open(ENCRYPTED_MAGIC, &sealed_length)?;
        let size = u64::from_be_bytes(
            length
                .try_into()
                .map_err(|_| denied("invalid encrypted cluster snapshot length"))?,
        );
        if encrypted_size(size) != Some(disk_size) {
            return Err(denied("wrong encrypted cluster snapshot disk length"));
        }
        Ok(Self::new(
            handle,
            size,
            Some(EncryptedSnapshot { key, sealed_length }),
        ))
    }

    fn reader(&self, offset: u64) -> SnapshotReader<'_> {
        SnapshotReader {
            file: self,
            offset,
            buffer: ChunkBuffer::default(),
            loaded: None,
        }
    }

    fn at<T>(&self, offset: u64, read: impl FnOnce(&mut &File) -> io::Result<T>) -> io::Result<T> {
        let _cursor = self.cursor.lock().unwrap();
        let mut src = &self.handle;
        src.seek(SeekFrom::Start(offset))?;
        read(&mut src)
    }

    fn read_at(&self, buffer: &mut [u8], offset: u64) -> io::Result<()> {
        #[cfg(unix)]
        {
            // An existing transfer keeps its inode even if the path is replaced.
            // pread doesn't contend with another sender or the compaction cursor.
            self.handle.read_exact_at(buffer, offset)
        }
        #[cfg(not(unix))]
        {
            self.at(offset, |src| src.read_exact(buffer))
        }
    }
}

fn encrypted_size(size: u64) -> Option<u64> {
    (ENCRYPTED_HEADER as u64)
        .checked_add(size)?
        .checked_add(size.div_ceil(TRANSFER_CHUNK as u64) * OVERHEAD as u64)
}

// The authenticated length identifies this snapshot. Every fixed-size disk
// frame is bound to that exact header and its position, including the short
// final frame. No logical metadata or application content is left in clear.
#[derive(Debug)]
struct EncryptedSnapshot {
    key: DataKey,
    sealed_length: [u8; SEALED_LENGTH],
}

impl EncryptedSnapshot {
    fn create(file: &mut File, size: u64, key: Option<DataKey>) -> io::Result<Option<Self>> {
        let Some(key) = key else {
            return Ok(None);
        };
        encrypted_size(size).ok_or_else(|| invalid_data("encrypted snapshot size overflows"))?;
        let sealed_length = key.seal(ENCRYPTED_MAGIC, &size.to_be_bytes())?;
        file.write_all(ENCRYPTED_MAGIC)?;
        file.write_all(&sealed_length)?;
        Ok(Some(Self {
            key,
            sealed_length: sealed_length
                .try_into()
                .map_err(|_| denied("invalid encrypted cluster snapshot length"))?,
        }))
    }

    fn chunk_aad(&self, index: u64) -> [u8; ENCRYPTED_HEADER + 8] {
        let mut aad = [0; ENCRYPTED_HEADER + 8];
        aad[..ENCRYPTED_MAGIC.len()].copy_from_slice(ENCRYPTED_MAGIC);
        aad[ENCRYPTED_MAGIC.len()..ENCRYPTED_HEADER].copy_from_slice(&self.sealed_length);
        aad[ENCRYPTED_HEADER..].copy_from_slice(&index.to_be_bytes());
        aad
    }

    fn write_chunk(
        &self,
        file: &mut File,
        index: u64,
        bytes: &[u8],
        ciphertext: &mut Vec<u8>,
    ) -> io::Result<()> {
        self.key
            .seal_into(&self.chunk_aad(index), bytes, ciphertext)?;
        file.write_all(ciphertext)
    }
}

fn write_chunk(
    file: &mut File,
    crypto: Option<&EncryptedSnapshot>,
    index: u64,
    bytes: &[u8],
    ciphertext: &mut Vec<u8>,
) -> io::Result<()> {
    match crypto {
        Some(crypto) if !bytes.is_empty() => crypto.write_chunk(file, index, bytes, ciphertext),
        Some(_) => Ok(()),
        None => file.write_all(bytes),
    }
}

fn truncated_ciphertext(error: io::Error) -> io::Error {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        denied("truncated encrypted cluster snapshot")
    } else {
        error
    }
}

struct EncryptedWriter<'a> {
    file: &'a mut File,
    crypto: &'a EncryptedSnapshot,
    pending: Vec<u8>,
    ciphertext: Vec<u8>,
    index: u64,
}

impl<'a> EncryptedWriter<'a> {
    fn new(file: &'a mut File, crypto: &'a EncryptedSnapshot, size: u64) -> Self {
        Self {
            file,
            crypto,
            pending: Vec::with_capacity(size.min(TRANSFER_CHUNK as u64) as usize),
            ciphertext: Vec::new(),
            index: 0,
        }
    }

    fn finish(mut self) -> io::Result<()> {
        write_chunk(
            self.file,
            Some(self.crypto),
            self.index,
            &self.pending,
            &mut self.ciphertext,
        )
    }
}

impl Write for EncryptedWriter<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len();
        if !self.pending.is_empty() {
            let prefix = bytes.len().min(TRANSFER_CHUNK - self.pending.len());
            self.pending.extend_from_slice(&bytes[..prefix]);
            bytes = &bytes[prefix..];
            if self.pending.len() == TRANSFER_CHUNK {
                self.crypto.write_chunk(
                    self.file,
                    self.index,
                    &self.pending,
                    &mut self.ciphertext,
                )?;
                self.index += 1;
                self.pending.clear();
            }
        }
        let (chunks, tail) = bytes.as_chunks::<TRANSFER_CHUNK>();
        for chunk in chunks {
            self.crypto
                .write_chunk(self.file, self.index, chunk, &mut self.ciphertext)?;
            self.index += 1;
        }
        self.pending.extend_from_slice(tail);
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Only finish can commit a final frame shorter than TRANSFER_CHUNK.
        self.file.flush()
    }
}

#[derive(Default)]
struct ChunkBuffer {
    bytes: Vec<u8>,
    logical: Range<usize>,
}

impl ChunkBuffer {
    fn bytes(&self) -> &[u8] {
        &self.bytes[self.logical.clone()]
    }

    fn load(&mut self, file: &SnapshotFile, index: u64) -> io::Result<()> {
        let offset = index * TRANSFER_CHUNK as u64;
        let len = (file.size - offset).min(TRANSFER_CHUNK as u64) as usize;
        self.logical = if let Some(crypto) = &file.encrypted {
            self.bytes.resize(len + OVERHEAD, 0);
            let disk_offset = ENCRYPTED_HEADER as u64 + offset + index * OVERHEAD as u64;
            file.read_at(&mut self.bytes, disk_offset)
                .map_err(truncated_ciphertext)?;
            crypto
                .key
                .open_in_place(&crypto.chunk_aad(index), &mut self.bytes)?
        } else {
            self.bytes.resize(len, 0);
            file.read_at(&mut self.bytes, offset)?;
            0..len
        };
        Ok(())
    }
}

struct SnapshotReader<'a> {
    file: &'a SnapshotFile,
    offset: u64,
    buffer: ChunkBuffer,
    loaded: Option<u64>,
}

impl Read for SnapshotReader<'_> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let mut len = (self.file.size - self.offset).min(output.len() as u64) as usize;
        if len == 0 {
            return Ok(0);
        }
        if self.file.encrypted.is_some() {
            let index = self.offset / TRANSFER_CHUNK as u64;
            if self.loaded != Some(index) {
                self.buffer.load(self.file, index)?;
                self.loaded = Some(index);
            }
            let in_chunk = (self.offset % TRANSFER_CHUNK as u64) as usize;
            let remaining = &self.buffer.bytes()[in_chunk..];
            len = len.min(remaining.len());
            output[..len].copy_from_slice(&remaining[..len]);
        } else {
            self.file.read_at(&mut output[..len], self.offset)?;
        }
        self.offset += len as u64;
        Ok(len)
    }
}

async fn read_transfer_length(reader: &mut (impl AsyncRead + Unpin), max: u64) -> io::Result<u64> {
    let len = reader.read_u64().await?;
    check_transfer_length(len, max)?;
    Ok(len)
}

fn check_transfer_length(len: u64, max: u64) -> io::Result<()> {
    if len > max {
        return Err(invalid_data(format!(
            "cluster snapshot of {len} bytes exceeds the transfer limit of {max} bytes"
        )));
    }
    Ok(())
}

fn read_byte(reader: &mut impl Read) -> io::Result<u8> {
    let mut byte = [0];
    reader.read_exact(&mut byte)?;
    Ok(byte[0])
}

fn read_u64(reader: &mut impl Read) -> io::Result<u64> {
    let mut bytes = [0; 8];
    reader.read_exact(&mut bytes)?;
    Ok(u64::from_be_bytes(bytes))
}

fn read_bounded(reader: &mut SnapshotReader<'_>, limit: u64) -> io::Result<Bytes> {
    let len = read_u64(reader)?;
    if len > limit {
        return Err(invalid_data("snapshot metadata exceeds the size limit"));
    }
    if len > reader.file.size - reader.offset {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len as usize)
        .map_err(io::Error::other)?;
    bytes.resize(len as usize, 0);
    reader.read_exact(&mut bytes)?;
    Ok(bytes.into())
}

fn checked_len(len: usize, limit: u64) -> io::Result<u64> {
    let len = len as u64;
    if len > limit {
        return Err(invalid_data("snapshot metadata exceeds the size limit"));
    }
    Ok(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn transfer_frame(app: &[u8]) -> Vec<u8> {
        let meta = encode(&SnapshotMeta::default()).unwrap();
        let mut frame = vec![0; 8];
        frame.extend_from_slice(b"MQXSNAP2");
        frame.extend_from_slice(&1u16.to_be_bytes());
        for section in [meta.as_slice(), &[], app] {
            frame.extend_from_slice(&(section.len() as u64).to_be_bytes());
            frame.extend_from_slice(section);
        }
        let len = (frame.len() - 8) as u64;
        frame[..8].copy_from_slice(&len.to_be_bytes());
        frame
    }

    #[tokio::test]
    async fn snapshot_receive_rejects_short_frame_and_preserves_trailing_bytes() {
        let root = tempfile::tempdir().unwrap();
        let app = vec![0x37; TRANSFER_CHUNK + 19];
        let frame = transfer_frame(&app);
        let max = crate::DEFAULT_MAX_SNAPSHOT_SIZE;
        let mut short = &frame[..frame.len() - 1];
        let result = SnapshotData::receive(&mut short, root.path().to_path_buf(), max, None).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(root.path().read_dir().unwrap().count(), 0);

        let (mut reader, mut writer) = tokio::io::duplex(4093);
        let upload = async {
            writer.write_all(&frame).await.unwrap();
            writer.write_u8(0x81).await.unwrap();
        };
        let download = async {
            let (meta, data) =
                SnapshotData::receive(&mut reader, root.path().to_path_buf(), max, None)
                    .await
                    .unwrap();
            assert_eq!(reader.read_u8().await.unwrap(), 0x81);
            assert_eq!(meta, SnapshotMeta::default());
            assert_eq!(data.application().unwrap(), app);
            assert_eq!(root.path().read_dir().unwrap().count(), 1);
            drop(data);
            assert_eq!(root.path().read_dir().unwrap().count(), 0);
        };
        tokio::join!(upload, download);
    }

    #[tokio::test]
    async fn concurrent_snapshot_sends_read_the_same_frame() {
        use std::net::Ipv4Addr;

        use tokio::net::{TcpListener, TcpStream};

        use crate::transport::Connection;

        let app: Vec<_> = (0..2 * TRANSFER_CHUNK + 19)
            .map(|i| (i % 251) as u8)
            .collect();
        let frame = transfer_frame(&app);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&frame[8..]).unwrap();
        let (_, data) = SnapshotData::open(file, None).unwrap();

        let transfer = || async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let (writer, reader) = tokio::join!(
                TcpStream::connect(listener.local_addr().unwrap()),
                listener.accept(),
            );
            let mut writer = Connection::Plain(writer.unwrap());
            let mut reader = reader.unwrap().0;
            let mut actual = Vec::with_capacity(frame.len());
            let upload = async {
                data.send(&mut writer, crate::DEFAULT_MAX_SNAPSHOT_SIZE)
                    .await
                    .unwrap();
                writer.shutdown().await.unwrap();
            };
            let download = reader.read_to_end(&mut actual);
            let (_, read) = tokio::join!(upload, download);
            read.unwrap();
            assert_eq!(actual, frame);
        };
        tokio::join!(transfer(), transfer());
    }

    #[tokio::test]
    async fn snapshot_limit_is_checked_before_opening_destination() {
        let root = tempfile::tempdir().unwrap();
        let len = 1025u64.to_be_bytes();
        let mut input = len.as_slice();
        let result = SnapshotData::receive(&mut input, root.path().to_path_buf(), 1024, None).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
        assert_eq!(root.path().read_dir().unwrap().count(), 0);
    }

    #[tokio::test]
    async fn default_snapshot_transfer_limit_accepts_largest_frame() {
        let largest = crate::MAX_SNAPSHOT_SIZE;
        let len = largest.to_be_bytes();
        assert_eq!(
            read_transfer_length(&mut len.as_slice(), crate::DEFAULT_MAX_SNAPSHOT_SIZE)
                .await
                .unwrap(),
            largest
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[tokio::test]
    async fn snapshot_transfer_length_accepts_more_than_four_gibibytes() {
        // Exercise the actual wire length without competing for staging
        // slots or allocating a multi-gigabyte body.
        let size = u64::from(u32::MAX) + 2;
        let len = size.to_be_bytes();
        assert_eq!(
            read_transfer_length(&mut len.as_slice(), crate::DEFAULT_MAX_SNAPSHOT_SIZE)
                .await
                .unwrap(),
            size
        );
        assert_eq!(
            read_transfer_length(&mut len.as_slice(), size - 1)
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn refuses_other_snapshot_formats_before_decoding_fields() {
        for header in [b"MQXSNAP1", b"MQXSNAP9"] {
            let mut file = tempfile::tempfile().unwrap();
            file.write_all(header).unwrap();
            assert!(
                SnapshotData::open(file, None)
                    .unwrap_err()
                    .to_string()
                    .contains("snapshot format uses state version")
            );
        }
    }

    #[test]
    fn snapshot_metadata_cannot_extend_past_remaining_image() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"MQXSNAP2\0\x01").unwrap();
        file.write_all(&10u64.to_be_bytes()).unwrap();
        // The declared metadata length fits the entire file, but not the tail.
        let image = SnapshotFile::new(file, 18, None);
        let mut reader = image.reader(10);
        let error = read_bounded(&mut reader, MAX_CONTROL_FRAME as u64).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(reader.offset, image.size);
    }

    const SECRET: &[u8] = b"snapshot contents must stay encrypted at rest";

    fn assert_ciphertext(path: &Path) -> Vec<u8> {
        let bytes = fs::read(path).unwrap();
        assert!(bytes.starts_with(ENCRYPTED_MAGIC));
        assert!(!bytes.windows(SECRET.len()).any(|part| part == SECRET));
        assert!(!bytes.windows(MAGIC.len()).any(|part| part == MAGIC));
        bytes
    }

    #[tokio::test]
    async fn independently_keyed_nodes_stage_and_publish_a_logical_snapshot_transfer() {
        let sender = tempfile::tempdir().unwrap();
        let receiver = tempfile::tempdir().unwrap();
        let sender_key = DataKey::new(&[31; 32]);
        let receiver_key = DataKey::new(&[32; 32]);
        let app = SECRET.repeat(TRANSFER_CHUNK / SECRET.len() + 19);
        let meta = SnapshotMeta::default();
        let leases = Bytes::from_static(SECRET);
        let previous = SnapshotData::build(
            sender.path(),
            "previous",
            &meta,
            Bytes::new(),
            SnapshotBody::Encoded(&app),
            1,
            Some(sender_key.clone()),
        )
        .unwrap();
        let data = SnapshotData::build(
            sender.path(),
            "current",
            &meta,
            leases.clone(),
            SnapshotBody::Previous(&previous),
            1,
            Some(sender_key.clone()),
        )
        .unwrap();
        assert_ciphertext(&sender.path().join("previous"));
        let original = assert_ciphertext(&sender.path().join("current"));
        assert!(original.len() as u64 > data.size());
        let (_, reopened) = SnapshotData::open(
            File::open(sender.path().join("current")).unwrap(),
            Some(sender_key.clone()),
        )
        .unwrap();
        assert_eq!(reopened.application().unwrap(), app);
        assert_eq!(reopened.leases, leases);

        let max = data.size();
        let error = data
            .send(&mut tokio::io::sink(), max - 1)
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let (mut writer, mut reader) = tokio::io::duplex(4093);
        let ((), (stored_meta, staged)) = tokio::try_join!(
            data.send(&mut writer, max),
            SnapshotData::receive(
                &mut reader,
                receiver.path().to_path_buf(),
                max,
                Some(receiver_key.clone()),
            ),
        )
        .unwrap();
        assert_eq!(stored_meta, meta);
        assert_eq!(staged.leases, leases);
        assert_eq!(staged.application().unwrap(), app);
        assert_eq!(staged.size(), data.size());
        let staged_bytes = assert_ciphertext(staged.stage.as_ref().unwrap().path.as_ref());
        assert_ne!(staged_bytes, original);
        drop(staged.publish(receiver.path(), "current").unwrap());
        let current = receiver.path().join("current");
        assert_eq!(assert_ciphertext(&current), staged_bytes);
        let error =
            SnapshotData::open(File::open(&current).unwrap(), Some(sender_key)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        let (_, restarted) =
            SnapshotData::open(File::open(&current).unwrap(), Some(receiver_key)).unwrap();
        assert_eq!(restarted.application().unwrap(), app);
    }

    #[test]
    fn encrypted_snapshot_authenticates_length_chunk_position_and_snapshot_identity() {
        let dir = tempfile::tempdir().unwrap();
        let key = DataKey::new(&[40; 32]);
        let app = vec![4; 3 * TRANSFER_CHUNK];
        for name in ["one", "two"] {
            SnapshotData::build(
                dir.path(),
                name,
                &SnapshotMeta::default(),
                Bytes::new(),
                SnapshotBody::Encoded(&app),
                1,
                Some(key.clone()),
            )
            .unwrap();
        }
        let path = dir.path().join("one");
        let open = |key| SnapshotData::open(File::open(&path).unwrap(), key);
        assert_eq!(
            open(None).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        let raw = fs::read(&path).unwrap();
        fs::write(&path, &raw[..raw.len() - 1]).unwrap();
        assert_eq!(
            open(Some(key.clone())).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );

        let disk_chunk = TRANSFER_CHUNK + OVERHEAD;
        let chunk = |index: usize| {
            let start = ENCRYPTED_HEADER + index * disk_chunk;
            start..start + disk_chunk
        };
        let other = fs::read(dir.path().join("two")).unwrap();
        for wrong in [&raw[chunk(2)], &other[chunk(1)]] {
            let mut substituted = raw.clone();
            substituted[chunk(1)].copy_from_slice(wrong);
            fs::write(&path, substituted).unwrap();
            let (_, snapshot) = open(Some(key.clone())).unwrap();
            assert_eq!(
                snapshot.application().unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
        }
        fs::write(&path, &transfer_frame(SECRET)[8..]).unwrap();
        assert_eq!(
            open(Some(key)).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }
}
