use std::{
    collections::HashMap,
    fs, io,
    path::{Path, PathBuf},
    time::Duration,
};

use mqx_broker::{Broker, PersistenceCounts, PersistentState};
use mqx_server::{ListenerProtocol, PersistenceConfig, ServerConfig, ServerError};
use tokio::{
    sync::{Mutex, watch},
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
    // Serialize backups and remember a native path we couldn't safely clear.
    writer: Mutex<Option<PathBuf>>,
}

impl Persistence {
    pub(super) fn new(config: PersistenceConfig) -> Self {
        Self {
            config: watch::Sender::new(config),
            writer: Mutex::new(None),
        }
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
        expire_discarded(native.clone()).await;
        let image = match load_database(
            RESTORE_FAILED,
            native.clone(),
            config.auto_recover,
            PersistentState::read_snapshot,
        )
        .await?
        {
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
                    write_snapshot(native, state).await?;
                }
                log_restored(counts);
                return Ok(());
            }
            Load::Missing => {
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
            write_snapshot(native, state).await?;
            log_imported(&config.persistence.mosquitto_path(), counts);
        }
        Ok(())
    }

    pub(super) async fn backup(
        &self,
        broker: &Broker,
        shutdown: bool,
    ) -> Result<Option<u64>, ServerError> {
        let mut writer = self.writer.lock().await;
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
            file_job(SAVE_FAILED, blocked.clone(), move || {
                match read_for_recovery(&blocked, PersistentState::read_snapshot) {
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
                Ok(())
            })
            .await
            .inspect_err(|error| tracing::error!("{error}"))?;
            *writer = None;
        }
        let Some((changes, state)) = broker.persistence_snapshot(shutdown) else {
            return Ok(None);
        };
        write_snapshot(path, state)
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
    load_database(IMPORT_FAILED, path, auto_recover, move |path| {
        PersistentState::read_mosquitto(path, |port| match &listeners {
            Some(ports) => ports.get(&port).copied().unwrap_or(0),
            None => 1,
        })
    })
    .await
}

enum Load {
    Missing,
    Restored(PersistentState),
    Discarded,
    Unusable,
}

async fn load_database(
    operation: &'static str,
    path: PathBuf,
    auto_recover: bool,
    read: impl FnOnce(&Path) -> io::Result<Option<PersistentState>> + Send + 'static,
) -> Result<Load, ServerError> {
    file_job(operation, path.clone(), move || {
        let result = if auto_recover {
            read_for_recovery(&path, read)
        } else {
            read(&path)
        };
        match result {
            Ok(Some(image)) => Ok(Load::Restored(image)),
            Ok(None) => Ok(Load::Missing),
            Err(error) if auto_recover && is_corruption(&error) => {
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
    read: impl FnOnce(&Path) -> io::Result<Option<PersistentState>>,
) -> io::Result<Option<PersistentState>> {
    // The legacy reader accepts empty files and can optionally follow
    // symlinks. Neither is usable for auto-recovery.
    match database_metadata(path)? {
        Some(metadata) if metadata.len() == 0 => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "persistence database is empty",
        )),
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

async fn write_snapshot(path: PathBuf, state: PersistentState) -> Result<(), ServerError> {
    // src/persist_write.c: persist__backup logs before opening the file.
    tracing::info!("Saving in-memory database to {}.", path.display());
    file_job(SAVE_FAILED, path.clone(), move || {
        state.write_snapshot(&path)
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
            Persistence::new(config).autosave(&broker, stop).await;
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
