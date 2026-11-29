//! Resolve the durable store before touching KMS. Losing a wrapped key must
//! not bootstrap a new key over existing ciphertext.
use std::{fs, io, path::Path};

use mqx_atrest::DataKey;
use mqx_server::{ServerConfig, ServerError};

fn exists(path: &Path) -> io::Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

fn bootstrap_allowed(config: &ServerConfig, envelope: &Path) -> io::Result<bool> {
    let store = if let Some(cluster) = &config.cluster {
        cluster.data_dir.clone()
    } else {
        config
            .persistence
            .mosquitto_path()
            .parent()
            .unwrap_or(Path::new("."))
            .to_owned()
    };
    let store = fs::canonicalize(if store.as_os_str().is_empty() {
        Path::new(".")
    } else {
        &store
    })?;
    if !fs::metadata(&store)?.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "storage_kms requires an existing storage directory",
        ));
    }
    let parent = envelope
        .parent()
        .ok_or_else(|| io::Error::other("missing envelope directory"))?
        .canonicalize()?;
    if parent.starts_with(&store) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "place the KMS envelope outside the storage directory",
        ));
    }
    if config.cluster.is_some() {
        return Ok(fs::read_dir(store)?.next().transpose()?.is_none());
    }
    let legacy = config.persistence.mosquitto_path();
    let mut name = legacy.into_os_string();
    if exists(Path::new(&name))? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "legacy plaintext database in KMS storage directory",
        ));
    }
    name.push(".mqx");
    let native_exists = exists(Path::new(&name))?;
    name.push(".discarded");
    if exists(Path::new(&name))? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "discarded database in KMS storage directory",
        ));
    }
    if !native_exists && fs::read_dir(store)?.next().transpose()?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "initialize encrypted persistence in a dedicated empty directory",
        ));
    }
    Ok(!native_exists)
}

pub(super) async fn unlock(config: &ServerConfig) -> Result<Option<DataKey>, ServerError> {
    let Some(kms) = &config.storage_kms else {
        return Ok(None);
    };
    let fail = |source| ServerError::File {
        operation: "Unable to unlock encrypted storage",
        path: kms.envelope_file.clone(),
        source,
    };
    let create = bootstrap_allowed(config, &kms.envelope_file).map_err(fail)?;
    kms.unlock(create).await.map(Some).map_err(fail)
}
