use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use mqx_atrest::DataKey;
use mqx_broker::{Broker, PersistenceCounts, PersistentState};
use mqx_server::{ListenerProtocol, PersistenceConfig, ServerConfig, ServerError};
use tokio::{
    sync::{Mutex, OwnedMutexGuard, watch},
    time::{self, Instant},
};

// src/database.c: db__open fails when persist__restore does, and
// src/mosquitto.c: main then exits with status 1.
pub(super) const RESTORE_FAILED: &str = "Unable to restore persistent database";
pub(super) const IMPORT_FAILED: &str = "Unable to import Mosquitto persistence database";
const SAVE_FAILED: &str = "Error during saving in-memory database";

const AUTOSAVE_RETRY_DELAY: Duration = Duration::from_secs(1);
const AUTOSAVE_RETRY_MAX: Duration = Duration::from_secs(60);
const ARCHIVE_RETENTION: Duration = Duration::from_secs(7 * 24 * 60 * 60);

pub(super) struct Persistence {
    config: watch::Sender<PersistenceConfig>,
    key: Option<DataKey>,
    // Serialize backups and remember a native path we couldn't safely clear.
    writer: Arc<Mutex<Option<PathBuf>>>,
}

impl Persistence {
    pub(super) fn new(config: PersistenceConfig, key: Option<DataKey>) -> Self {
        Self {
            config: watch::Sender::new(config),
            key,
            writer: Arc::new(Mutex::new(None)),
        }
    }

    pub(super) fn check_reload(&self, fresh: &PersistenceConfig) -> Result<(), ServerError> {
        let live = self.config.borrow();
        if !fresh.enabled || (live.enabled && live.mosquitto_path() == fresh.mosquitto_path()) {
            return Ok(());
        }
        let path = snapshot_path(fresh);
        for path in [
            PersistentState::encrypted_bootstrap_path(&path),
            path,
            fresh.mosquitto_path(),
        ] {
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(source) => return Err(ServerError::File {
                    operation: "Unable to inspect reload persistence destination", path, source,
                }),
                Ok(_) => return Err(ServerError::Arguments(
                    "Restart to load an existing persistence destination; refusing to overwrite it on reload.".into(),
                )),
            }
        }
        Ok(())
    }

    pub(super) fn reload(&self, config: PersistenceConfig) {
        self.config.send_replace(config);
    }

    pub(super) async fn restore(
        &self,
        broker: &Broker,
        config: &ServerConfig,
    ) -> Result<(), ServerError> {
        if !config.persistence.enabled {
            return Ok(());
        }
        let native = snapshot_path(&config.persistence);
        if self.key.is_some() {
            reject_legacy_import(&config.persistence).await?;
        }
        let key = self.key.clone();
        let recovery = (key.is_none() && config.auto_recover).then_some(Recovery::Native);
        let loaded = load_database(
            RESTORE_FAILED,
            native.clone(),
            recovery,
            move |path| match key.as_ref() {
                Some(key) => PersistentState::read_encrypted_snapshot(path, key),
                None => PersistentState::read_snapshot(path),
            },
        )
        .await?;
        if self.key.is_none() {
            expire_discarded(native.clone()).await;
        }
        let image = match loaded {
            Load::Restored(image) => {
                let counts = image.counts();
                let upgrade = image.needs_message_age_upgrade();
                broker
                    .restore_persistence(image)
                    .await
                    .map_err(ServerError::Cluster)?;
                if upgrade {
                    // Persist the first restore's age anchors before serving.
                    // Waiting for autosave would let each crash reset them.
                    let (_, state) = broker
                        .persistence_snapshot(false)
                        .expect("standalone broker");
                    write_snapshot(native, state, self.key.clone(), None).await?;
                }
                log_restored(counts);
                return Ok(());
            }
            Load::Missing => {
                if let Some(key) = self.key.clone() {
                    return file_job(SAVE_FAILED, native.clone(), move || {
                        PersistentState::initialize_encrypted_snapshot(&native, &key)
                    })
                    .await;
                }
                let stage = PersistentState::encrypted_bootstrap_path(&native);
                if database_metadata(&stage)
                    .map_err(|source| ServerError::File {
                        operation: RESTORE_FAILED,
                        path: stage,
                        source,
                    })?
                    .is_some()
                {
                    return Err(ServerError::Arguments(
                        "Encrypted persistence initialization requires storage_kms.".into(),
                    ));
                }
                // A crash after discard but before the next save must not
                // revive data consumed since the original import.
                let discarded = discarded_path(&native);
                if file_job(RESTORE_FAILED, discarded.clone(), move || {
                    Ok(database_metadata(&discarded)?.is_some())
                })
                .await?
                {
                    return Ok(());
                }
                read_mosquitto(config, config.auto_recover).await?
            }
            Load::Discarded => return Ok(()),
            Load::Unusable => {
                tracing::warn!(
                    "Persistence writes disabled for '{}' until it can be safely recovered",
                    native.display()
                );
                *self.writer.lock().await = Some(native);
                return Ok(());
            }
        };
        if let Load::Restored(image) = image {
            let counts = image.counts();
            broker
                .restore_persistence(image)
                .await
                .map_err(ServerError::Cluster)?;
            // Make migration durable before serving. A later crash cannot
            // revive messages already consumed from the original Mosquitto DB.
            let (_, state) = broker
                .persistence_snapshot(false)
                .expect("standalone broker");
            write_snapshot(native, state, None, None).await?;
            log_imported(&config.persistence.mosquitto_path(), counts);
        }
        Ok(())
    }

    pub(super) async fn backup(
        &self,
        broker: &Broker,
        shutdown: bool,
    ) -> Result<Option<u64>, ServerError> {
        let mut writer = self.writer.clone().lock_owned().await;
        let path = {
            let config = self.config.borrow();
            if !config.enabled {
                return Ok(None);
            }
            snapshot_path(&config)
        };
        if let Some(blocked) = writer.as_ref() {
            // Check the original path, even if reload selects an alias.
            let blocked = blocked.clone();
            let destination = path.clone();
            writer = file_job(SAVE_FAILED, blocked.clone(), move || {
                match read_for_recovery(
                    &blocked,
                    Recovery::Native,
                    PersistentState::read_snapshot,
                ) {
                    Ok(None) => {}
                    Ok(Some(_)) => {
                        return Err(io::Error::new(
                            io::ErrorKind::AlreadyExists,
                            "refusing to overwrite a valid replacement snapshot that was not loaded",
                        ));
                    }
                    Err(error) if is_corruption(&error) => discard_database(&blocked)?,
                    Err(error) => return Err(error),
                }
                if destination != blocked {
                    database_metadata(&destination)?;
                }
                *writer = None;
                Ok(writer)
            })
            .await
            .inspect_err(|error| tracing::error!("{error}"))?;
        }
        let Some((changes, state)) = broker.persistence_snapshot(shutdown) else {
            return Ok(None);
        };
        write_snapshot(path, state, self.key.clone(), Some(writer))
            .await
            .inspect_err(|error| tracing::error!("{error}"))?;
        Ok(Some(changes))
    }

    pub(super) async fn autosave(&self, broker: &Broker, mut stop: watch::Receiver<bool>) {
        let mut config = self.config.subscribe();
        let mut last_backup = Instant::now();
        let mut last_changes = 0;
        let mut retry_at = None;
        let mut retry_delay = AUTOSAVE_RETRY_DELAY;
        let mut changes = None;
        loop {
            // A reload can arrive while the preceding file job is in flight.
            // Do not carry over its failed-path backoff to the new settings.
            if config.has_changed().unwrap_or(false) {
                retry_at = None;
                retry_delay = AUTOSAVE_RETRY_DELAY;
            }
            let (threshold, by_changes, enabled) = {
                let config = config.borrow_and_update();
                (
                    config.autosave_interval,
                    config.autosave_on_changes,
                    config.enabled,
                )
            };
            if !enabled || threshold == 0 || !by_changes {
                // Drop the subscriber so MQTT acknowledgements can go back
                // to the uncontended counting path after a reload.
                changes = None;
            }
            if *stop.borrow() {
                return;
            }
            tokio::select! {
                biased;
                _ = stop.changed() => return,
                result = config.changed() => {
                    if result.is_err() { return }
                    retry_at = None;
                    retry_delay = AUTOSAVE_RETRY_DELAY;
                }
                () = async {
                    if !enabled || threshold == 0 {
                        std::future::pending().await
                    } else if let Some(deadline) = retry_at {
                        time::sleep_until(deadline).await;
                    } else if by_changes {
                        let changes = changes.get_or_insert_with(|| {
                            broker.watch_persistence_changes().expect("standalone broker")
                        });
                        let _ = changes.wait_for(|&current| current - last_changes >= u64::from(threshold))
                            .await.expect("standalone broker is still running");
                    } else {
                        // src/loop.c: mosquitto__main_loop compares whole seconds with >.
                        time::sleep_until(last_backup + Duration::from_secs(u64::from(threshold) + 1)).await;
                    }
                } => {
                    if !by_changes {
                        last_backup = Instant::now();
                    }
                    match self.backup(broker, false).await {
                        Ok(Some(count)) => {
                            // src/loop.c: only automatic change-based backups reset the count.
                            if by_changes {
                                last_changes = count;
                            }
                            retry_at = None;
                            retry_delay = AUTOSAVE_RETRY_DELAY;
                        }
                        Err(_) => {
                            // A timed backup can be months apart. Retry disk errors
                            // without waiting for the normal interval or new traffic.
                            retry_at = Some(Instant::now() + retry_delay);
                            retry_delay = (retry_delay * 2).min(AUTOSAVE_RETRY_MAX);
                        }
                        Ok(None) => {}
                    }
                    if self.key.is_none() {
                        let _writer = self.writer.lock().await;
                        let current = self.config.borrow().clone();
                        if current.enabled {
                            expire_discarded(snapshot_path(&current)).await;
                        }
                    }
                }
            }
        }
    }
}

pub(super) async fn migrate_cluster(
    broker: &Broker,
    config: &ServerConfig,
) -> Result<(), ServerError> {
    if config.persistence.enabled
        && broker.can_import_persistence()
        && let Load::Restored(image) = read_mosquitto(config, false).await?
    {
        let counts = image.counts();
        if broker
            .restore_persistence(image)
            .await
            .map_err(ServerError::Cluster)?
        {
            log_imported(&config.persistence.mosquitto_path(), counts);
        }
    }
    Ok(())
}

fn snapshot_path(config: &PersistenceConfig) -> PathBuf {
    // A native image never overwrites the Mosquitto DB: it remains readable by
    // the old broker if the operator rolls back the cutover.
    let mut path = config.mosquitto_path().into_os_string();
    path.push(".mqx");
    path.into()
}

async fn reject_legacy_import(config: &PersistenceConfig) -> Result<(), ServerError> {
    let path = config.mosquitto_path();
    file_job(
        IMPORT_FAILED,
        path.clone(),
        move || match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "at-rest encryption does not support importing a Mosquitto database",
            )),
        },
    )
    .await
}

async fn read_mosquitto(config: &ServerConfig, auto_recover: bool) -> Result<Load, ServerError> {
    let path = config.persistence.mosquitto_path();
    let listeners = config.per_listener_settings.then(|| {
        // A database import resolves a port on every client/message record.
        // As with listener lookup at runtime, the first matching port wins.
        let mut ports = HashMap::new();
        for (index, listener) in config.listeners.iter().enumerate() {
            if listener.protocol != ListenerProtocol::HttpApi && listener.port != 0 {
                ports.entry(listener.port).or_insert(index as u64 + 1);
            }
        }
        ports
    });
    load_database(
        IMPORT_FAILED,
        path,
        auto_recover.then_some(Recovery::Mosquitto),
        move |path| {
            PersistentState::read_mosquitto(path, |port| match &listeners {
                Some(ports) => ports.get(&port).copied().unwrap_or(0),
                None => 1,
            })
        },
    )
    .await
}

enum Load {
    Missing,
    Restored(PersistentState),
    Discarded,
    Unusable,
}

#[derive(Clone, Copy)]
enum Recovery {
    Native,
    Mosquitto,
}

async fn load_database(
    operation: &'static str,
    path: PathBuf,
    recovery: Option<Recovery>,
    read: impl FnOnce(&Path) -> io::Result<Option<PersistentState>> + Send + 'static,
) -> Result<Load, ServerError> {
    file_job(operation, path.clone(), move || {
        let result = if let Some(recovery) = recovery {
            read_for_recovery(&path, recovery, read)
        } else {
            read(&path)
        };
        match result {
            Ok(Some(image)) => Ok(Load::Restored(image)),
            Ok(None) => Ok(Load::Missing),
            Err(error) if recovery.is_some() && is_corruption(&error) => {
                tracing::warn!(
                    "{operation} '{}': {error}; starting with empty state",
                    path.display()
                );
                match discard_database(&path) {
                    Ok(()) => Ok(Load::Discarded),
                    Err(error) => {
                        tracing::warn!(
                            "Could not discard persistence database '{}': {error}",
                            path.display()
                        );
                        Ok(Load::Unusable)
                    }
                }
            }
            Err(error) => Err(error),
        }
    })
    .await
}

fn read_for_recovery(
    path: &Path,
    recovery: Recovery,
    read: impl FnOnce(&Path) -> io::Result<Option<PersistentState>>,
) -> io::Result<Option<PersistentState>> {
    // Recovery never follows symlinks. Mosquitto accepts an empty file as an
    // empty database, but its original bytes must be archived in recovery.
    // An empty native file does not identify itself as recoverable plaintext.
    match database_metadata(path)? {
        Some(metadata) if matches!(recovery, Recovery::Mosquitto) && metadata.len() == 0 => {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "persistence database is empty",
            ))
        }
        Some(_) => read(path),
        None => Ok(None),
    }
}

fn is_corruption(error: &io::Error) -> bool {
    let corrupt = |error: &io::Error| {
        matches!(
            error.kind(),
            io::ErrorKind::InvalidData | io::ErrorKind::UnexpectedEof
        )
    };
    if !corrupt(error) {
        return false;
    }
    // The native decoder can wrap I/O failures in an InvalidData error.
    let mut source = error.get_ref().map(|error| error as &dyn std::error::Error);
    while let Some(cause) = source {
        if cause
            .downcast_ref::<io::Error>()
            .is_some_and(|error| !corrupt(error))
        {
            return false;
        }
        source = cause.source();
    }
    true
}

fn discarded_path(path: &Path) -> PathBuf {
    let mut discarded = path.as_os_str().to_owned();
    discarded.push(".discarded");
    discarded.into()
}

async fn expire_discarded(native: PathBuf) {
    let discarded = discarded_path(&native);
    if let Err(error) = file_job(
        "Unable to expire discarded persistence database",
        discarded.clone(),
        move || prune_discarded(&native, &discarded),
    )
    .await
    {
        tracing::warn!("{error}");
    }
}

fn prune_discarded(native: &Path, discarded: &Path) -> io::Result<()> {
    let Some(metadata) = database_metadata(discarded)? else {
        return Ok(());
    };
    // Until a native snapshot exists, the archive also prevents startup
    // from resurrecting stale data from the original Mosquitto database.
    if metadata
        .modified()?
        .elapsed()
        .is_ok_and(|age| age > ARCHIVE_RETENTION)
        && database_metadata(native)?.is_some()
    {
        fs::remove_file(discarded)?;
        #[cfg(unix)]
        fs::File::open(
            discarded
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?
        .sync_all()?;
    }
    Ok(())
}

fn discard_database(path: &Path) -> io::Result<()> {
    if database_metadata(path)?.is_some() {
        let discarded = discarded_path(path);
        database_metadata(&discarded)?;
        #[cfg(unix)]
        let directory = fs::File::open(
            path.parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        )?;
        fs::rename(path, discarded)?;
        #[cfg(unix)]
        directory.sync_all()?;
    }
    Ok(())
}

fn database_metadata(path: &Path) -> io::Result<Option<fs::Metadata>> {
    let invalid = |reason| io::Error::new(io::ErrorKind::InvalidData, reason);
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(Some(metadata)),
        Ok(metadata) if metadata.is_symlink() => Err(invalid("persistence database is a symlink")),
        Ok(_) => Err(invalid("persistence database is not a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

async fn write_snapshot(
    path: PathBuf,
    state: PersistentState,
    key: Option<DataKey>,
    writer: Option<OwnedMutexGuard<Option<PathBuf>>>,
) -> Result<(), ServerError> {
    // src/persist_write.c: persist__backup logs before opening the file.
    tracing::info!("Saving in-memory database to {}.", path.display());
    file_job(SAVE_FAILED, path.clone(), move || {
        // A cancelled signal/serve future does not cancel spawn_blocking.
        // Keep ownership of the writer until the staging file is closed.
        let _writer = writer;
        match key.as_ref() {
            Some(key) => state.write_encrypted_snapshot(&path, key),
            None => state.write_snapshot(&path),
        }
    })
    .await
}

async fn file_job<T: Send + 'static>(
    operation: &'static str,
    path: PathBuf,
    work: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> Result<T, ServerError> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(io::Error::other)
        .flatten()
        .map_err(|source| ServerError::File {
            operation,
            path,
            source,
        })
}

fn log_restored(counts: PersistenceCounts) {
    // src/persist_read.c: persist__restore reports counts by record type.
    tracing::info!("Restored {} base messages", counts.messages);
    tracing::info!("Restored {} retained messages", counts.retained);
    tracing::info!("Restored {} clients", counts.sessions);
    tracing::info!("Restored {} subscriptions", counts.subscriptions);
    tracing::info!("Restored {} client messages", counts.client_messages);
}

fn log_imported(path: &Path, counts: PersistenceCounts) {
    tracing::info!(target: "mqx::notice", "Imported Mosquitto persistence database from {}.", path.display());
    log_restored(counts);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;

    fn test_config(dir: &Path) -> ServerConfig {
        ServerConfig {
            persistence: PersistenceConfig {
                enabled: true,
                location: Some(dir.to_path_buf()),
                ..PersistenceConfig::default()
            },
            auto_recover: true,
            ..ServerConfig::default()
        }
    }

    #[test]
    fn cancelled_backup_keeps_the_writer_until_its_disk_job_finishes() {
        use std::{future::poll_fn, pin::pin, task::Poll};

        let runtime = tokio::runtime::Builder::new_current_thread()
            .max_blocking_threads(1)
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            let dir = tempfile::tempdir().unwrap();
            let config = test_config(dir.path());
            let snapshot = snapshot_path(&config.persistence);
            let persistence = Persistence::new(config.persistence, None);
            let broker = Broker::new(mqx_broker::BrokerConfig::default());
            let (started, waiting) = tokio::sync::oneshot::channel();
            let (release, wait) = std::sync::mpsc::channel::<()>();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = wait.recv();
            });
            waiting.await.unwrap();
            {
                let mut backup = pin!(persistence.backup(&broker, false));
                assert!(poll_fn(|cx| Poll::Ready(backup.as_mut().poll(cx).is_pending())).await);
            }
            assert!(persistence.writer.try_lock().is_err());
            drop(release);
            blocker.await.unwrap();
            let _writer = persistence.writer.lock().await;
            assert!(PersistentState::read_snapshot(&snapshot).unwrap().is_some());
        });
    }

    #[test]
    fn plaintext_reload_cannot_clobber_an_unloaded_encrypted_image() {
        let dir = tempfile::tempdir().unwrap();
        let old = test_config(dir.path()).persistence;
        let next = PersistenceConfig {
            file: Some("other".into()),
            ..old.clone()
        };
        let live = Persistence::new(old, None);
        let other = snapshot_path(&next);
        PersistentState::default()
            .write_encrypted_snapshot(&other, &DataKey::new(&[9; 32]))
            .unwrap();
        let prior = fs::read(&other).unwrap();
        assert!(live.check_reload(&next).is_err());
        assert_eq!(fs::read(&other).unwrap(), prior);
        fs::remove_file(other).unwrap();
        let legacy = next.mosquitto_path();
        fs::write(&legacy, b"database awaiting import").unwrap();
        assert!(live.check_reload(&next).is_err());
        fs::remove_file(legacy).unwrap();
        live.check_reload(&next).unwrap();
        live.reload(next.clone());
        PersistentState::default()
            .write_snapshot(&snapshot_path(&next))
            .unwrap();
        live.check_reload(&next).unwrap();
    }

    #[tokio::test]
    async fn encrypted_snapshots_fail_closed_even_with_auto_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let native = snapshot_path(&config.persistence);
        let broker = Broker::new(mqx_broker::BrokerConfig::default());
        let key = DataKey::new(&[3; 32]);
        let persistence = Persistence::new(config.persistence.clone(), Some(key.clone()));
        let stage = PersistentState::encrypted_bootstrap_path(&native);
        fs::write(&stage, b"interrupted initialization").unwrap();
        let plain = Persistence::new(config.persistence.clone(), None);
        assert!(plain.restore(&broker, &config).await.is_err());
        assert_eq!(fs::read(&stage).unwrap(), b"interrupted initialization");
        persistence.restore(&broker, &config).await.unwrap();
        assert!(!stage.exists());
        // No autosave or graceful shutdown yet: a crash here must not let the
        // next process use an unrelated key or downgrade to plaintext.
        assert!(
            PersistentState::read_encrypted_snapshot(&native, &key)
                .unwrap()
                .is_some()
        );
        let first = fs::read(&native).unwrap();
        assert_eq!(
            PersistentState::initialize_encrypted_snapshot(&native, &DataKey::new(&[9; 32]))
                .unwrap_err()
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        assert_eq!(fs::read(&native).unwrap(), first);
        let encrypted = first;
        persistence.restore(&broker, &config).await.unwrap();

        let plaintext_path = dir.path().join("plaintext.mqx");
        PersistentState::default()
            .write_snapshot(&plaintext_path)
            .unwrap();
        let plaintext = fs::read(&plaintext_path).unwrap();
        let mut corrupted = encrypted.clone();
        *corrupted.last_mut().unwrap() ^= 1;
        let mut damaged_header = encrypted.clone();
        damaged_header[0] ^= 1;
        for (key, candidate) in [
            (Some(key.clone()), plaintext),
            (Some(DataKey::new(&[9; 32])), encrypted.clone()),
            (Some(key.clone()), corrupted),
            (None, encrypted),
            (None, damaged_header),
            (None, Vec::new()),
        ] {
            fs::write(&native, &candidate).unwrap();
            let persistence = Persistence::new(config.persistence.clone(), key);
            assert!(matches!(
                persistence.restore(&broker, &config).await,
                Err(ServerError::File {
                    operation: RESTORE_FAILED,
                    source,
                    ..
                }) if source.kind() == io::ErrorKind::PermissionDenied
            ));
            assert_eq!(fs::read(&native).unwrap(), candidate);
            assert!(!discarded_path(&native).exists());
        }
    }

    #[tokio::test]
    async fn encrypted_restore_rejects_legacy_even_with_a_valid_native_snapshot() {
        let dir = tempfile::tempdir().unwrap();
        let config = test_config(dir.path());
        let broker = Broker::new(mqx_broker::BrokerConfig::default());
        let native = snapshot_path(&config.persistence);
        let legacy = config.persistence.mosquitto_path();
        let key = DataKey::new(&[3; 32]);
        let persistence = Persistence::new(config.persistence.clone(), Some(key.clone()));
        let original = b"\0\xb5\0mosquitto db\0\0\0\0\0\0\0\x02";
        fs::write(&legacy, original).unwrap();
        for existing_native in [false, true] {
            if existing_native {
                PersistentState::default()
                    .write_encrypted_snapshot(&native, &key)
                    .unwrap();
            }
            let native_before = fs::read(&native).ok();
            assert!(matches!(
                persistence.restore(&broker, &config).await,
                Err(ServerError::File {
                    operation: IMPORT_FAILED,
                    source,
                    ..
                }) if source.kind() == io::ErrorKind::PermissionDenied
            ));
            assert_eq!(fs::read(&native).ok(), native_before);
            assert_eq!(fs::read(&legacy).unwrap(), original);
            assert!(!discarded_path(&legacy).exists());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn autosave_retries_a_failed_timed_save_before_the_next_interval() {
        use tokio::sync::Notify;
        use tracing_subscriber::layer::SubscriberExt as _;

        struct FileFailure(std::sync::Arc<Notify>);

        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for FileFailure {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                if event.metadata().level() == &tracing::Level::ERROR {
                    self.0.notify_one();
                }
            }
        }

        let unavailable = std::sync::Arc::new(Notify::new());
        let _guard = tracing::subscriber::set_default(
            tracing_subscriber::Registry::default().with(FileFailure(unavailable.clone())),
        );
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-yet-created");
        let config = PersistenceConfig {
            enabled: true,
            location: Some(path.clone()),
            autosave_interval: 3600,
            ..PersistenceConfig::default()
        };
        let snapshot = snapshot_path(&config);
        let (stopping, stop) = watch::channel(false);
        let task = tokio::spawn(async move {
            let broker = Broker::new(mqx_broker::BrokerConfig::default());
            Persistence::new(config, None).autosave(&broker, stop).await;
        });
        time::timeout(Duration::from_secs(3620), unavailable.notified())
            .await
            .unwrap();
        assert!(!snapshot.exists());
        fs::create_dir(&path).unwrap();
        time::timeout(Duration::from_secs(5), async {
            while !snapshot.is_file() {
                time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("a timed backup must retry without another hourly wait");
        stopping.send_replace(true);
        task.await.unwrap();
        assert!(PersistentState::read_snapshot(&snapshot).unwrap().is_some());
    }

    #[test]
    fn archive_expires_only_after_native_snapshot_exists() {
        let dir = tempfile::tempdir().unwrap();
        let legacy = dir.path().join("mosquitto.db");
        let native = dir.path().join("mosquitto.db.mqx");
        let archive = discarded_path(&native);
        fs::write(&legacy, b"old Mosquitto state").unwrap();
        fs::write(&archive, b"discarded").unwrap();
        prune_discarded(&native, &archive).unwrap();
        assert!(archive.exists());

        fs::File::options()
            .write(true)
            .open(&archive)
            .unwrap()
            .set_modified(SystemTime::now() - ARCHIVE_RETENTION - Duration::from_secs(60))
            .unwrap();
        prune_discarded(&native, &archive).unwrap();
        assert!(
            archive.exists(),
            "the old archive still fences legacy import"
        );

        fs::write(&native, b"new state").unwrap();
        prune_discarded(&native, &archive).unwrap();
        assert!(!archive.exists());
        assert_eq!(fs::read(&native).unwrap(), b"new state");
        assert_eq!(fs::read(&legacy).unwrap(), b"old Mosquitto state");

        fs::write(&archive, b"discarded again").unwrap();
        prune_discarded(&native, &archive).unwrap();
        assert!(archive.exists());
    }
}
