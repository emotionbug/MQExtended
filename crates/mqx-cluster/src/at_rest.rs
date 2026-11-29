use std::io::{self, Read, Write};
use std::path::Path;

use mqx_atrest::{DataKey, OVERHEAD};

use crate::snapshot::{atomic_write, open_private_file};
use crate::survivor::LOCK_FILE;

pub(crate) const MODE_FILE: &str = "storage-mode";
const MODE_AAD: &[u8] = b"MQX cluster storage mode v1";
const FORMAT: [u8; 1] = [2];

pub(crate) fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

// Call under the survivor lock, before WAL replay, archive recovery, or staging
// cleanup. The marker also tests the key when all entries have been compacted.
pub(crate) fn check_or_init(dir: &Path, key: Option<&DataKey>) -> io::Result<()> {
    match open_private_file(&dir.join(MODE_FILE)) {
        Ok(mut file) => {
            let key =
                key.ok_or_else(|| denied("encrypted cluster state requires an at-rest key"))?;
            let mut marker = [0; OVERHEAD + FORMAT.len()];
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
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if let Some(key) = key {
                for entry in dir.read_dir()? {
                    if entry?.file_name() != LOCK_FILE {
                        return Err(denied(
                            "at-rest encryption requires an empty cluster directory or an existing encrypted store",
                        ));
                    }
                }
                let marker = key.seal(MODE_AAD, &FORMAT)?;
                atomic_write(dir, MODE_FILE, |file| file.write_all(&marker))?;
            }
        }
        Err(error) => return Err(error),
    }
    Ok(())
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
}
