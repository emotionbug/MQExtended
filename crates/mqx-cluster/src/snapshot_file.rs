use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[cfg(unix)]
use std::os::unix::fs::FileExt;

use bytes::Bytes;
use tempfile::TempPath;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::spawn_blocking;

use crate::snapshot::SnapshotMeta;
use crate::transport::{Connection, MAX_CONTROL_FRAME, decode, encode, invalid_data};

const MAGIC: &[u8; 7] = b"MQXSNAP";
const TRANSFER_CHUNK: usize = 256 * 1024;
// Hold the slot through install, not just upload, to bound both staged disk use
// and the number of application snapshots materialized for StateMachine::restore.
static STAGING: Semaphore = Semaphore::const_new(2);

#[derive(Clone, Debug)]
pub(crate) struct SnapshotData {
    file: Arc<SnapshotFile>,
    stage: Option<Arc<Staged>>,
    size: u64,
    app_start: u64,
    pub(crate) format: u16,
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
            Self::Previous(old) => old.size - old.app_start,
        }
    }

    fn write_to(&self, dst: &mut File) -> io::Result<()> {
        match self {
            Self::Encoded(body) => dst.write_all(body),
            Self::Previous(old) => old.file.at(old.app_start, |src| {
                let len = self.len();
                if io::copy(&mut src.take(len), dst)? != len {
                    return Err(io::ErrorKind::UnexpectedEof.into());
                }
                Ok(())
            }),
        }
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
        if old.app_start != app_start || self.len() < 64 * 1024 {
            return Ok(false);
        }
        match ioctl_ficlone(dst, &old.file.handle) {
            Ok(()) if dst.metadata()?.len() == old.size => Ok(true),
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
        self.size
    }

    pub(crate) fn open(mut file: File) -> io::Result<(SnapshotMeta, Self)> {
        let size = file.metadata()?.len();
        file.rewind()?;
        let mut reader = BufReader::new(file);
        let mut magic = [0; MAGIC.len()];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC {
            return Err(invalid_data("unknown snapshot format"));
        }
        let format = match read_byte(&mut reader)? {
            version @ (b'1' | b'2') => u16::from(version - b'0'),
            version => {
                return Err(invalid_data(format!(
                    "unsupported snapshot format version byte {version}"
                )));
            }
        };
        let app_version = if format == 1 {
            1
        } else {
            let mut version = [0; 2];
            reader.read_exact(&mut version)?;
            u16::from_be_bytes(version)
        };
        let meta = decode(&read_bounded(
            &mut reader,
            size.min(MAX_CONTROL_FRAME as u64),
        )?)?;
        let leases = read_bounded(&mut reader, size.min(lease_limit(format)))?;
        let len = read_u64(&mut reader)?;
        let app_start = reader.stream_position()?;
        if app_start.checked_add(len) != Some(size) {
            return Err(invalid_data("wrong application data length in snapshot"));
        }
        Ok((
            meta,
            Self {
                file: Arc::new(SnapshotFile::new(reader.into_inner())),
                stage: None,
                size,
                app_start,
                format,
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
        (format, app_version): (u16, u16),
    ) -> io::Result<Self> {
        let meta = encode(meta)?;
        let app_len = app.len();
        let app_version_bytes = app_version.to_be_bytes();
        let header: [&[u8]; 8] = [
            MAGIC,
            &[b'0' + format as u8],
            if format == 1 { &[] } else { &app_version_bytes },
            &checked_len(meta.len(), MAX_CONTROL_FRAME as u64)?.to_be_bytes(),
            &meta,
            &checked_len(leases.len(), lease_limit(format))?.to_be_bytes(),
            &leases,
            &app_len.to_be_bytes(),
        ];
        let app_start = header.iter().map(|part| part.len() as u64).sum();
        let size = app_start + app_len;
        let mut temp = crate::snapshot::private_tempfile(dir)?;
        let write = (|| {
            let file = temp.as_file_mut();
            // If the old body already lies at the new offset, a reflink leaves
            // just the header blocks to rewrite. Never modify the published inode.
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
            for part in header {
                file.write_all(part)?;
            }
            if !cloned {
                app.write_to(file)?;
            }
            file.sync_all()
        })();
        if let Err(error) = write {
            // Retry a disk-full attempt only if cleanup actually succeeded.
            temp.close().map_err(io::Error::other)?;
            return Err(error);
        }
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
            file: Arc::new(SnapshotFile::new(file)),
            stage: None,
            size,
            app_start,
            format,
            app_version,
            leases,
        })
    }

    pub(crate) async fn receive(
        stream: &mut (impl AsyncRead + Unpin),
        dir: PathBuf,
        max: u64,
    ) -> io::Result<(SnapshotMeta, Self)> {
        let mut remaining = read_transfer_length(stream, max).await?;
        let slot = STAGING.try_acquire().map_err(|_| {
            io::Error::new(
                io::ErrorKind::WouldBlock,
                "cluster snapshot staging slots exhausted",
            )
        })?;
        let mut staged = spawn_blocking(move || {
            crate::snapshot::private_tempfile(&dir).map(|temp| (temp, slot))
        })
        .await
        .map_err(io::Error::other)??;
        let mut buffer = vec![0; remaining.min(TRANSFER_CHUNK as u64) as usize];
        // Accumulate small socket/TLS reads in the disk buffer itself. Move the
        // staging permit with the file so cancellation cannot leave an
        // in-flight write using disk after its slot has been released.
        while remaining > buffer.len() as u64 {
            stream.read_exact(&mut buffer).await?;
            (staged, buffer) = spawn_blocking(move || {
                staged.0.as_file_mut().write_all(&buffer)?;
                Ok::<_, io::Error>((staged, buffer))
            })
            .await
            .map_err(io::Error::other)??;
            remaining -= buffer.len() as u64;
        }
        let remaining = remaining as usize;
        stream.read_exact(&mut buffer[..remaining]).await?;
        spawn_blocking(move || {
            let (mut temp, slot) = staged;
            temp.as_file_mut().write_all(&buffer[..remaining])?;
            let (file, path) = temp.into_parts();
            let (meta, mut data) = Self::open(file)?;
            data.stage = Some(Arc::new(Staged { path, _slot: slot }));
            Ok((meta, data))
        })
        .await
        .map_err(io::Error::other)?
    }

    pub(crate) async fn send(&self, stream: &mut Connection, max: u64) -> io::Result<()> {
        check_transfer_length(self.size, max)?;
        stream.write_u64(self.size).await?;
        let mut buffer = vec![0; self.size.min(TRANSFER_CHUNK as u64) as usize];
        let mut reader = self.file.clone();
        let mut offset = 0;
        while offset < self.size {
            let len = (self.size - offset).min(buffer.len() as u64) as usize;
            (reader, buffer) = spawn_blocking(move || {
                reader.read_at(&mut buffer[..len], offset)?;
                Ok::<_, io::Error>((reader, buffer))
            })
            .await
            .map_err(io::Error::other)??;
            stream.write_all(&buffer[..len]).await?;
            offset += len as u64;
        }
        Ok(())
    }

    pub(crate) fn application(&self) -> io::Result<Vec<u8>> {
        // Use the validated length, not a growing buffer.
        let len = self.size - self.app_start;
        let mut body = Vec::new();
        // Allocation stays fallible on platforms with a narrow address space.
        body.try_reserve_exact(usize::try_from(len).map_err(io::Error::other)?)
            .map_err(io::Error::other)?;
        self.file.at(self.app_start, |src| {
            if src.take(len).read_to_end(&mut body)? as u64 != len {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            Ok(())
        })?;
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
    cursor: Mutex<()>,
}

impl SnapshotFile {
    fn new(handle: File) -> Self {
        Self {
            handle,
            cursor: Mutex::new(()),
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

fn lease_limit(format: u16) -> u64 {
    if format == 1 {
        MAX_CONTROL_FRAME as u64
    } else {
        // This section includes the permanent retired IDs as well as live leases.
        256 * 1024 * 1024
    }
}

fn read_bounded(reader: &mut impl Read, limit: u64) -> io::Result<Bytes> {
    let len = read_u64(reader)?;
    if len > limit {
        return Err(invalid_data("snapshot metadata exceeds the size limit"));
    }
    let mut bytes = vec![0; len as usize];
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
        let result = SnapshotData::receive(&mut short, root.path().to_path_buf(), max).await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::UnexpectedEof);
        assert_eq!(root.path().read_dir().unwrap().count(), 0);

        let (mut reader, mut writer) = tokio::io::duplex(4093);
        let upload = async {
            writer.write_all(&frame).await.unwrap();
            writer.write_u8(0x81).await.unwrap();
        };
        let download = async {
            let (meta, data) = SnapshotData::receive(&mut reader, root.path().to_path_buf(), max)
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

        let app: Vec<_> = (0..2 * TRANSFER_CHUNK + 19)
            .map(|i| (i % 251) as u8)
            .collect();
        let frame = transfer_frame(&app);
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(&frame[8..]).unwrap();
        let (_, data) = SnapshotData::open(file).unwrap();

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
        let result = SnapshotData::receive(&mut input, root.path().to_path_buf(), 1024).await;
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
        assert_eq!(lease_limit(1), 64 * 1024);
        assert_eq!(lease_limit(2), 256 * 1024 * 1024);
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
    fn refuses_unknown_snapshot_format_before_decoding_fields() {
        let mut file = tempfile::tempfile().unwrap();
        file.write_all(b"MQXSNAP9").unwrap();
        assert!(
            SnapshotData::open(file)
                .unwrap_err()
                .to_string()
                .contains("unsupported snapshot format version")
        );
    }
}
