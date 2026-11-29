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
    let stage = mqx_broker::PersistentState::encrypted_bootstrap_path(Path::new(&name));
    name.push(".discarded");
    if exists(Path::new(&name))? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "discarded database in KMS storage directory",
        ));
    }
    if !native_exists {
        let mut empty = true;
        for entry in fs::read_dir(store)? {
            let entry = entry?;
            if Some(entry.file_name().as_os_str()) != stage.file_name()
                || !entry.file_type()?.is_file()
            {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "initialize encrypted persistence in a dedicated empty directory",
                ));
            }
            empty = false;
        }
        // An interrupted first start published the envelope before staging
        // the initial snapshot. Never substitute a new key for that envelope.
        return Ok(empty);
    }
    Ok(false)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incomplete_standalone_initialization_requires_the_original_envelope() {
        let dir = tempfile::tempdir().unwrap();
        let store = dir.path().join("data");
        fs::create_dir(&store).unwrap();
        let mut config = ServerConfig::default();
        config.persistence.location = Some(store.clone());
        let envelope = dir.path().join("wrapped-key");
        assert!(bootstrap_allowed(&config, &envelope).unwrap());
        let native = config
            .persistence
            .mosquitto_path()
            .with_added_extension("mqx");
        let stage = mqx_broker::PersistentState::encrypted_bootstrap_path(&native);
        fs::write(&stage, b"partial").unwrap();
        assert!(!bootstrap_allowed(&config, &envelope).unwrap());
        fs::write(store.join("unrelated"), b"operator data").unwrap();
        assert_eq!(
            bootstrap_allowed(&config, &envelope).unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(fs::read(stage).unwrap(), b"partial");
    }
}
