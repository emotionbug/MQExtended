use std::{
    ffi::OsStr,
    fs::{File, Permissions},
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
};

use ring::rand::{SecureRandom as _, SystemRandom};
use rustix::{
    fs::{AtFlags, Mode, OFlags, RenameFlags, open, openat, renameat_with, unlinkat},
    io::Errno,
    process::geteuid,
};

use super::denied;

const MAX_ENVELOPE_BYTES: usize = 24 * 1024;
const MAX_CA_BYTES: usize = 512 * 1024;
const DIR_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);
const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::NONBLOCK)
    .union(OFlags::CLOEXEC);

pub(super) struct EnvelopeDir<'a> {
    path: &'a Path,
    name: &'a OsStr,
    dir: File,
}

pub(super) struct Record {
    pub(super) bytes: Vec<u8>,
    file: File,
    synced: bool,
}

impl<'a> EnvelopeDir<'a> {
    pub(super) fn open(envelope_path: &'a Path) -> io::Result<Self> {
        let path = envelope_path.parent().expect("validated envelope path");
        let name = envelope_path.file_name().expect("validated envelope name");
        let dir = open_directory(path)?;
        let metadata = dir.metadata()?;
        if metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
            return Err(denied(
                "KMS envelope directory must be private and owned by the broker",
            ));
        }
        Ok(Self { path, name, dir })
    }

    pub(super) fn read(&self) -> io::Result<Option<Record>> {
        let mut file = match openat(&self.dir, self.name, READ_FLAGS, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::NOENT) => return Ok(None),
            Err(error) => return Err(access_error(error)),
        };
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != geteuid().as_raw()
            || !matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
        {
            return Err(denied(
                "KMS envelope must be a private, single-link regular file owned by the broker",
            ));
        }
        let bytes = read_bounded(&mut file, metadata.len(), MAX_ENVELOPE_BYTES)?;
        Ok(Some(Record {
            bytes,
            file,
            synced: false,
        }))
    }

    pub(super) fn publish(&self, bytes: Vec<u8>) -> io::Result<Option<Record>> {
        self.confirm_directory()?;
        if bytes.len() > MAX_ENVELOPE_BYTES {
            return Err(denied("KMS key envelope is too large"));
        }
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("cannot generate KMS envelope staging filename"))?;
        let name = format!(".mqx-kms-{:032x}", u128::from_ne_bytes(random));
        let mut file = File::from(openat(
            &self.dir,
            name.as_str(),
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )?);
        let mut stage = Staged {
            dir: &self.dir,
            name: &name,
            remove: true,
        };
        // Always mode 0600, even under a restrictive inherited umask.
        file.set_permissions(Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        match renameat_with(
            &self.dir,
            name.as_str(),
            &self.dir,
            self.name,
            RenameFlags::NOREPLACE,
        ) {
            Ok(()) => {
                stage.remove = false;
                Ok(Some(Record {
                    bytes,
                    file,
                    synced: true,
                }))
            }
            Err(Errno::EXIST) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }

    pub(super) fn confirm(&self, record: &Record) -> io::Result<()> {
        self.confirm_directory()?;
        let active = self
            .read()?
            .ok_or_else(|| denied("KMS envelope disappeared while unlocking"))?;
        if !same_file(&active.file, &record.file)? || active.bytes != record.bytes {
            return Err(denied("KMS envelope changed while unlocking"));
        }
        if !record.synced {
            record.file.sync_all()?;
        }
        // A concurrent reader may see the atomic rename before the writer syncs
        // the parent. Every process syncs the directory before releasing a key.
        self.dir.sync_all()
    }

    fn confirm_directory(&self) -> io::Result<()> {
        let active = open_directory(self.path)?;
        let metadata = active.metadata()?;
        if metadata.uid() != geteuid().as_raw()
            || metadata.mode() & 0o077 != 0
            || !same_file(&active, &self.dir)?
        {
            return Err(denied("KMS envelope directory changed while unlocking"));
        }
        Ok(())
    }
}

struct Staged<'a> {
    dir: &'a File,
    name: &'a str,
    remove: bool,
}

impl Drop for Staged<'_> {
    fn drop(&mut self) {
        if self.remove {
            let _ = unlinkat(self.dir, self.name, AtFlags::empty());
        }
    }
}

pub(super) fn read_ca(path: &Path) -> io::Result<Vec<u8>> {
    let dir = open_directory(path.parent().expect("validated CA path"))?;
    let mut file = File::from(
        openat(
            &dir,
            path.file_name().expect("validated CA filename"),
            READ_FLAGS,
            Mode::empty(),
        )
        .map_err(access_error)?,
    );
    let metadata = file.metadata()?;
    if !metadata.is_file() || !trusted_owner(metadata.uid()) || metadata.mode() & 0o022 != 0 {
        return Err(denied("KMS CA must be a trusted regular file"));
    }
    read_bounded(&mut file, metadata.len(), MAX_CA_BYTES)
}

fn open_directory(path: &Path) -> io::Result<File> {
    let mut dir = File::from(open("/", DIR_FLAGS, Mode::empty()).map_err(access_error)?);
    check_ancestor(&dir)?;
    for name in path.iter().skip(1) {
        dir = File::from(openat(&dir, name, DIR_FLAGS, Mode::empty()).map_err(access_error)?);
        check_ancestor(&dir)?;
    }
    Ok(dir)
}

fn check_ancestor(dir: &File) -> io::Result<()> {
    let metadata = dir.metadata()?;
    let mode = metadata.mode();
    // A root- or broker-owned sticky directory such as /tmp does not let
    // other users rename the checked child (which must also have a trusted owner).
    if !trusted_owner(metadata.uid()) || (mode & 0o022 != 0 && mode & 0o1000 == 0) {
        return Err(denied("KMS path has an untrusted ancestor directory"));
    }
    Ok(())
}

fn trusted_owner(uid: u32) -> bool {
    uid == 0 || uid == geteuid().as_raw()
}

fn same_file(a: &File, b: &File) -> io::Result<bool> {
    let a = a.metadata()?;
    let b = b.metadata()?;
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

fn access_error(error: Errno) -> io::Error {
    match error {
        Errno::LOOP | Errno::NOTDIR => {
            denied("KMS path contains a symlink or a non-directory ancestor")
        }
        error => error.into(),
    }
}

fn read_bounded(file: &mut File, len: u64, limit: usize) -> io::Result<Vec<u8>> {
    if len > limit as u64 {
        return Err(denied("KMS file exceeds its size limit"));
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(limit as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > limit {
        return Err(denied("KMS file exceeds its size limit"));
    }
    Ok(bytes)
}
