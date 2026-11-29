use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use mqx_atrest::{DataKey, OVERHEAD};

use crate::snapshot::open_private_file;
use crate::survivor::LOCK_FILE;

pub(crate) const MODE_FILE: &str = "storage-mode";
const STAGED_MODE_FILE: &str = "storage-mode.pending";
const MODE_AAD: &[u8] = b"MQX cluster storage mode v1";
const FORMAT: [u8; 1] = [2];
const MARKER_LEN: usize = OVERHEAD + FORMAT.len();

pub(crate) fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

// Call under the survivor lock, before WAL replay, archive recovery, or staging
// cleanup. The marker also tests the key when all entries have been compacted.
pub(crate) fn check_or_init(dir: &Path, key: Option<&DataKey>) -> io::Result<()> {
    let path = dir.join(MODE_FILE);
    match open_private_file(&path) {
        Ok(file) => verify_marker(
            file,
            key.ok_or_else(|| denied("encrypted cluster state requires an at-rest key"))?,
        ),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let staged = dir.join(STAGED_MODE_FILE);
            let has_staged = match staged.symlink_metadata() {
                Ok(metadata) if metadata.is_file() => true,
                Ok(_) => return Err(denied("cluster storage mode staging path is not a file")),
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(error),
            };
            let Some(key) = key else {
                return if has_staged {
                    Err(denied(
                        "pending encrypted cluster state requires an at-rest key",
                    ))
                } else {
                    Ok(())
                };
            };
            for entry in dir.read_dir()? {
                let entry = entry?;
                let name = entry.file_name();
                if !(name == LOCK_FILE || name == STAGED_MODE_FILE && has_staged) {
                    return Err(denied(
                        "at-rest encryption requires an empty cluster directory or an existing encrypted store",
                    ));
                }
            }
            if has_staged {
                let file = open_private_file(&staged)?;
                if file.metadata()?.len() >= MARKER_LEN as u64 {
                    // A completed write already binds this directory to its key.
                    verify_marker(&file, key)?;
                    return publish_marker(dir, &staged, &path, file);
                }
                // Only marker initialization can create this file. No WAL or
                // snapshot can exist before the marker has been published.
                drop(file);
                fs::remove_file(&staged)?;
            }
            let marker = key.seal(MODE_AAD, &FORMAT)?;
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options.open(&staged)?;
            file.write_all(&marker)?;
            publish_marker(dir, &staged, &path, file)
        }
        Err(error) => Err(error),
    }
}

fn verify_marker(mut file: impl Read, key: &DataKey) -> io::Result<()> {
    let mut marker = [0; MARKER_LEN];
    file.read_exact(&mut marker).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            denied("truncated cluster storage mode marker")
        } else {
            error
        }
    })?;
    if file.read(&mut [0])? != 0 || key.open(MODE_AAD, &marker)? != FORMAT {
        return Err(denied("invalid cluster storage mode marker"));
    }
    Ok(())
}

fn publish_marker(dir: &Path, staged: &Path, path: &Path, file: File) -> io::Result<()> {
    file.sync_all()?;
    drop(file);
    fs::rename(staged, path)?;
    File::open(dir)?.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encrypted_storage_mode_fences_key_removal_and_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let key = DataKey::new(&[1; 32]);
        let wrong = DataKey::new(&[2; 32]);
        check_or_init(dir.path(), Some(&key)).unwrap();
        let marker = dir.path().join(MODE_FILE);
        let original = std::fs::read(&marker).unwrap();
        assert_eq!(original.len(), OVERHEAD + 1);
        for key in [None, Some(&wrong)] {
            let error = check_or_init(dir.path(), key).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(std::fs::read(&marker).unwrap(), original);
        }
        check_or_init(dir.path(), Some(&key)).unwrap();
    }

    #[test]
    fn encryption_does_not_adopt_legacy_or_plain_staging_files() {
        let key = DataKey::new(&[1; 32]);
        for name in ["node.mpk", "snapshot.mpk", ".mqx-stage-Ab12Xy"] {
            let dir = tempfile::tempdir().unwrap();
            let prior = dir.path().join(name);
            std::fs::write(&prior, b"old plain state").unwrap();
            check_or_init(dir.path(), None).unwrap();
            let error = check_or_init(dir.path(), Some(&key)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
            assert_eq!(std::fs::read(prior).unwrap(), b"old plain state");
            assert!(!dir.path().join(MODE_FILE).exists());
        }
    }

    #[test]
    fn interrupted_marker_initialization_uses_only_its_dedicated_staging_path() {
        let key = DataKey::new(&[1; 32]);
        let wrong = DataKey::new(&[2; 32]);
        let marker = key.seal(MODE_AAD, &FORMAT).unwrap();
        for body in [&marker[..MARKER_LEN - 1], marker.as_slice()] {
            let dir = tempfile::tempdir().unwrap();
            let staged = dir.path().join(STAGED_MODE_FILE);
            fs::write(&staged, body).unwrap();
            fs::write(dir.path().join(LOCK_FILE), b"").unwrap();
            assert_eq!(
                check_or_init(dir.path(), None).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            if body.len() == MARKER_LEN {
                assert_eq!(
                    check_or_init(dir.path(), Some(&wrong)).unwrap_err().kind(),
                    io::ErrorKind::PermissionDenied
                );
            }
            assert_eq!(fs::read(&staged).unwrap(), body);
            let previous = dir.path().join("snapshot.mpk");
            fs::write(&previous, b"other state").unwrap();
            assert_eq!(
                check_or_init(dir.path(), Some(&key)).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(fs::read(&staged).unwrap(), body);
            assert_eq!(fs::read(&previous).unwrap(), b"other state");
            fs::remove_file(previous).unwrap();
            check_or_init(dir.path(), Some(&key)).unwrap();
            assert!(!staged.exists());
            if body.len() == MARKER_LEN {
                assert_eq!(fs::read(dir.path().join(MODE_FILE)).unwrap(), body);
            }
            check_or_init(dir.path(), Some(&key)).unwrap();
        }
    }
}
