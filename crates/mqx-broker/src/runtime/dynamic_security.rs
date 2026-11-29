use std::{
    fs::File,
    io::{self, Write},
    path::{Path, PathBuf},
};

use mqx_auth::{
    Access, DynamicSecurity, DynsecRequest,
    external::{AclAccess, Binding, Subject, Verdict},
};

use super::*;
use crate::{external_acl_precheck, security_callbacks, state::DynamicControl};

impl Broker {
    /// Installs this node's JSON destination and uses `initial` only if no
    /// Dynamic Security policy has been committed. `None` joins existing state.
    pub async fn register_dynamic_security(
        &self,
        path: PathBuf,
        initial: Option<DynamicSecurity>,
    ) -> Result<(), BrokerError> {
        self.register_dynamic_security_inner(path, || Ok(initial))
            .await
    }

    /// Like [`Self::register_dynamic_security`], but loads or generates credentials
    /// only if the broker has not initialized Dynamic Security yet.
    pub async fn register_dynamic_security_with(
        &self,
        path: PathBuf,
        initial: impl FnOnce() -> Result<DynamicSecurity, BrokerError>,
    ) -> Result<(), BrokerError> {
        self.register_dynamic_security_inner(path, || initial().map(Some))
            .await
    }

    async fn register_dynamic_security_inner(
        &self,
        path: PathBuf,
        initial: impl FnOnce() -> Result<Option<DynamicSecurity>, BrokerError>,
    ) -> Result<(), BrokerError> {
        let _registration = self.0.dynamic_security_registration.lock().await;
        if let Some(previous) = &self.0.runtime.lock().unwrap().dynamic_security_path {
            return if *previous == path {
                Ok(())
            } else {
                Err(file_error(
                    &path,
                    io::Error::new(
                        io::ErrorKind::AlreadyExists,
                        "another Dynamic Security file is registered",
                    ),
                ))
            };
        }

        let initialized = match &self.0.log {
            Log::Local { .. } => self
                .0
                .runtime
                .lock()
                .unwrap()
                .local
                .as_ref()
                .unwrap()
                .state
                .dynamic_policy()
                .is_some(),
            Log::Replicated(log) => {
                log.cluster
                    .linearizable_read(|machine| machine.state.dynamic_policy().is_some())
                    .await?
            }
        };
        if !initialized {
            if let Some(initial) = initial()? {
                self.submit(Command::InitDynamicSecurity(Arc::new(initial)))
                    .await?;
            } else if let Log::Replicated(log) = &self.0.log {
                let mut applied = log.applied.clone();
                tokio::time::timeout(log.timeout, async {
                    loop {
                        drop(applied.borrow_and_update());
                        if log
                            .cluster
                            .read(|machine| machine.state.dynamic_policy().is_some())
                        {
                            return Ok::<(), BrokerError>(());
                        }
                        applied
                            .changed()
                            .await
                            .map_err(|_| ClusterError::Shutdown)?;
                    }
                })
                .await
                .map_err(|_| BrokerError::DynamicSecurityUninitialized)??;
            } else {
                return Err(BrokerError::DynamicSecurityUninitialized);
            }
        }

        // Save and attach the path in apply lock order so a concurrent mutation
        // cannot save newer state before the registration writes its first file.
        match &self.0.log {
            Log::Local { .. } => {
                let mut runtime = self.0.runtime.lock().unwrap();
                register_file(&path, &runtime.local.as_ref().unwrap().state)?;
                runtime.dynamic_security_path = Some(path);
            }
            Log::Replicated(log) => log.cluster.read(|machine| {
                let mut runtime = self.0.runtime.lock().unwrap();
                register_file(&path, &machine.state)?;
                runtime.dynamic_security_path = Some(path);
                Ok::<(), BrokerError>(())
            })?,
        }
        tokio::spawn(retry_policy_save(
            Arc::downgrade(&self.0),
            self.0.shutdown.subscribe(),
        ));
        Ok(())
    }

    pub(crate) fn dynamic_policy_snapshot(
        &self,
        security: &SecurityHandle,
    ) -> Option<(u64, Arc<DynamicSecurity>)> {
        security.1?;
        let snapshot = |state: &State| {
            state
                .dynamic_policy()
                .map(|(revision, policy)| (revision, policy.clone()))
        };
        match &self.0.log {
            Log::Local { .. } => {
                snapshot(&self.0.runtime.lock().unwrap().local.as_ref().unwrap().state)
            }
            Log::Replicated(log) => log.cluster.read(|machine| snapshot(&machine.state)),
        }
    }

    /// Mosquitto http_api.c: check_access runs Basic authentication and the
    /// requested URL through the listener's security callbacks.
    pub async fn http_read_allowed(
        &self,
        security: &SecurityHandle,
        username: Option<&str>,
        password: Option<&[u8]>,
        allow_anonymous: bool,
        url: &str,
    ) -> bool {
        let client_id = Arc::<str>::from("http-api");
        let username = username.map(Arc::<str>::from);
        let password = password.map(Bytes::copy_from_slice);
        let file = security.0.snapshots.borrow().clone();
        let allow_anonymous = security.anonymous(&file, allow_anonymous);
        let dynamic = security.1.zip(
            self.dynamic_policy_snapshot(security)
                .map(|(_, policy)| policy),
        );
        let plugin = security.3.as_ref().map(|(_, plugin)| plugin.as_ref());
        let (verdict, credentials, _) = file
            .clone()
            .authenticate(
                &client_id,
                username.as_ref(),
                password.as_ref(),
                allow_anonymous,
                dynamic.as_ref(),
                plugin,
            )
            .await;
        if verdict != Verdict::Allow {
            return false;
        }
        let user = username.as_deref();
        if let Some(plugin) = plugin {
            // plugin_acl_check.c: URL READ uses the same reserved-topic rules.
            if url.starts_with("$share") || !external_acl_precheck(plugin, &client_id, user) {
                return false;
            }
            let subject = Subject {
                client_id: &client_id,
                username: user,
                binding: Binding {
                    credentials,
                    ..Binding::default()
                },
            };
            if let Some(identity) = plugin.acl_identity(subject) {
                match external::authorize(plugin, &identity, url, AclAccess::Read)
                    .await
                    .verdict
                {
                    Verdict::Allow => return true,
                    Verdict::Deny | Verdict::Error => return false,
                    Verdict::Defer => {}
                }
            }
        }
        security_callbacks(
            security.1,
            || {
                file.acl
                    .as_ref()
                    .map(|acl| acl.check(&client_id, user, url, Access::Read))
            },
            || {
                dynamic
                    .as_ref()
                    .and_then(|(_, policy)| policy.authorize(&client_id, user, url, Access::Read))
            },
        )
        .unwrap_or(security.1.is_none() && plugin.is_none())
    }

    pub(super) async fn receive_dynamic_control(
        &self,
        live: &Live,
        publication: Publication,
    ) -> Result<Reply, BrokerError> {
        let verdicts = self.resolve_write(&live.lease, &publication).await;
        let now = publication.now;
        let payload = publication.packet.payload;
        let payload_len = payload.len();
        let (origin, admission) = match &self.0.log {
            Log::Local { .. } => {
                let mut runtime = self.0.runtime.lock().unwrap();
                let local = runtime.local.as_mut().unwrap();
                local.update_security(None);
                (
                    Owner::LOCAL,
                    local.state.check_dynamic_control(
                        Owner::LOCAL,
                        &live.lease,
                        payload_len,
                        now,
                        &verdicts,
                    ),
                )
            }
            Log::Replicated(log) => (
                log.owner,
                log.cluster.read(|machine| {
                    machine.state.check_dynamic_control(
                        log.owner,
                        &live.lease,
                        payload_len,
                        now,
                        &verdicts,
                    )
                }),
            ),
        };
        let allowed = match admission {
            Ok(()) => true,
            Err(reply @ (Reply::Stale | Reply::ExternalAclError)) => return Ok(reply),
            Err(_) => false,
        };
        // Never hash passwords from publications that fail the local WRITE ACL,
        // and never replicate the unprepared payload, including on rejection.
        let request = if allowed {
            let request = tokio::task::spawn_blocking(move || DynsecRequest::prepare(&payload))
                .await
                .map_err(io::Error::other)?
                .map_err(BrokerError::DynamicSecurityRequest)?;
            if request.needs_connections() {
                let connections = match &self.0.log {
                    Log::Local { .. } => {
                        let runtime = self.0.runtime.lock().unwrap();
                        runtime
                            .dynamic_connections(&runtime.local.as_ref().unwrap().state, &request)
                    }
                    Log::Replicated(log) => log.cluster.read(|machine| {
                        self.0
                            .runtime
                            .lock()
                            .unwrap()
                            .dynamic_connections(&machine.state, &request)
                    }),
                };
                Some(request.with_connections(connections))
            } else {
                Some(request)
            }
        } else {
            None
        };
        let qos = publication.packet.qos;
        let reply = self
            .submit(Command::DynamicSecurityControl(DynamicControl {
                origin,
                lease: live.lease.clone(),
                endpoint_registered: true,
                request,
                payload_len,
                qos,
                now,
                verdicts,
            }))
            .await?;
        live.credit_control(qos, &reply);
        Ok(reply)
    }
}

impl Runtime {
    fn dynamic_connections(
        &self,
        state: &State,
        request: &DynsecRequest,
    ) -> Vec<(String, String, Option<String>)> {
        let Some((_, policy)) = state.dynamic_policy() else {
            return Vec::new();
        };
        // Connection details were already a prepare-time observation. A
        // verbose list page is selected against the policy on this node.
        let usernames = policy.connection_usernames(request);
        if usernames.as_ref().is_some_and(BTreeSet::is_empty) {
            return Vec::new();
        }
        let mut active: Vec<_> = self
            .live
            .values()
            .filter_map(|live| {
                state
                    .connection_username(&live.lease)
                    .filter(|username| usernames.as_ref().is_none_or(|set| set.contains(username)))
                    .map(|username| (live, username))
            })
            .collect();
        active.sort_unstable_by_key(|(live, _)| live.lease.epoch);
        active
            .into_iter()
            .map(|(live, username)| {
                (
                    username.to_owned(),
                    live.lease.id.to_string(),
                    live.peer_address.as_deref().map(str::to_owned),
                )
            })
            .collect()
    }

    pub(super) fn save_dynamic_security(&mut self, state: &State) {
        self.dynamic_security_dirty = self.write_registered_dynamic_security(state);
    }

    // Return whether the latest policy still needs a durable write.
    pub(super) fn write_registered_dynamic_security(&self, state: &State) -> bool {
        if let Some((path, (_, policy))) = self
            .dynamic_security_path
            .as_deref()
            .zip(state.dynamic_policy())
            && let Err(error) = save(path, policy)
        {
            // config.c: a save failure is logged, not a rollback of the command.
            tracing::error!(path = %path.display(), %error, "Could not save Dynamic Security configuration");
            return true;
        }
        false
    }
}

const POLICY_RETRY: Duration = Duration::from_secs(30);

async fn retry_policy_save(inner: Weak<Inner>, mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        tokio::select! {
            _ = shutdown.changed() => return,
            _ = tokio::time::sleep(POLICY_RETRY) => {}
        }
        let Some(inner) = inner.upgrade() else {
            return;
        };
        match &inner.log {
            Log::Local { .. } => {
                let mut runtime = inner.runtime.lock().unwrap();
                if runtime.dynamic_security_dirty {
                    runtime.dynamic_security_dirty = runtime
                        .write_registered_dynamic_security(&runtime.local.as_ref().unwrap().state);
                }
            }
            Log::Replicated(log) => {
                if inner.runtime.lock().unwrap().dynamic_security_dirty {
                    log.cluster.read(|machine| {
                        let mut runtime = inner.runtime.lock().unwrap();
                        if runtime.dynamic_security_dirty {
                            runtime.save_dynamic_security(&machine.state);
                        }
                    });
                }
            }
        }
    }
}

impl Reply {
    pub(super) fn dynamic_security_mutated(&self) -> bool {
        matches!(
            self,
            Self::DynamicSecurityInitialized | Self::ControlAccepted { changed: true }
        )
    }
}

fn register_file(path: &Path, state: &State) -> Result<(), BrokerError> {
    let (_, policy) = state
        .dynamic_policy()
        .ok_or(BrokerError::DynamicSecurityUninitialized)?;
    save(path, policy).map_err(|source| file_error(path, source))
}

fn file_error(path: &Path, source: io::Error) -> BrokerError {
    BrokerError::DynamicSecurityFile {
        path: path.to_owned(),
        source,
    }
}

fn save(path: &Path, policy: &DynamicSecurity) -> io::Result<()> {
    let contents = policy.to_json().map_err(io::Error::other)?;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(&contents)?;
    temporary.as_file().sync_all()?;
    temporary.persist(path)?;
    #[cfg(unix)]
    File::open(parent)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inbox::Publisher;

    #[tokio::test]
    async fn dynamic_client_queries_capture_only_reported_connections() {
        let broker = Broker::new(BrokerConfig::default());
        let users = [
            "alpha", "beta", "delta", "epsilon", "gamma", "omega", "theta", "zeta",
        ];
        let mut policy = DynamicSecurity::default();
        let commands: Vec<_> = users
            .iter()
            .map(|name| serde_json::json!({"command": "createClient", "username": name}))
            .collect();
        let prepare = |commands: Vec<serde_json::Value>| {
            DynsecRequest::prepare(
                &serde_json::to_vec(&serde_json::json!({"commands": commands})).unwrap(),
            )
            .unwrap()
        };
        assert!(policy.apply(prepare(commands)).changed);
        assert!(matches!(
            broker
                .submit(Command::InitDynamicSecurity(Arc::new(policy.clone())))
                .await
                .unwrap(),
            Reply::DynamicSecurityInitialized
        ));

        let security = SecurityHandle::default();
        let mut all = Vec::new();
        for (index, username) in users.into_iter().chain(["beta"]).enumerate() {
            let id = format!("client-{index}");
            let address = format!("127.0.0.1:{}", 2000 + index);
            let claim = broker
                .claim(
                    &security,
                    Claim {
                        publisher: Publisher {
                            id: Arc::from(id.as_str()),
                            username: Some(Arc::from(username)),
                            security: 0,
                            dynamic_security: None,
                            external: None,
                            device_target: None,
                        },
                        clean_start: true,
                        bridge: false,
                        max_qos: QoS::ExactlyOnce,
                        will: None,
                        v5: None,
                        now: Duration::ZERO,
                        internal_bridge: None,
                        dynamic_security_revision: None,
                        verdicts: Vec::new(),
                        username_verified: false,
                        iot_authorization: None,
                    },
                    Some(Arc::from(address.as_str())),
                )
                .await
                .unwrap();
            assert!(matches!(claim, ClaimResult::Accepted(_, false)));
            all.push((username.to_owned(), id, Some(address)));
        }

        for (command, expected) in [
            (
                serde_json::json!({"command": "getClient", "username": "beta"}),
                ["client-1", "client-8"],
            ),
            (
                serde_json::json!({"command": "listClients", "verbose": true, "offset": 2, "count": 2}),
                ["client-2", "client-3"],
            ),
        ] {
            let request = prepare(vec![command.clone()]);
            let connections = {
                let runtime = broker.0.runtime.lock().unwrap();
                runtime.dynamic_connections(&runtime.local.as_ref().unwrap().state, &request)
            };
            assert_eq!(
                connections
                    .iter()
                    .map(|(_, id, _)| id.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            let filtered = policy.apply(request.with_connections(connections)).response;
            let full = policy
                .apply(prepare(vec![command]).with_connections(all.clone()))
                .response;
            assert_eq!(filtered, full);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn dynamic_policy_save_recovers_without_another_mutation() {
        let broker = Broker::new(BrokerConfig::default());
        let storage = tempfile::tempdir().unwrap();
        let active = storage.path().join("available");
        let unavailable = storage.path().join("moved");
        std::fs::create_dir(&active).unwrap();
        let path = active.join("policy.json");
        broker
            .register_dynamic_security(path.clone(), Some(DynamicSecurity::default()))
            .await
            .unwrap();
        let security = SecurityHandle::default();
        let ClaimResult::Accepted(live, _) = broker
            .claim(
                &security,
                Claim {
                    publisher: Publisher {
                        id: "config".into(),
                        username: None,
                        security: 0,
                        dynamic_security: None,
                        external: None,
                        device_target: None,
                    },
                    clean_start: true,
                    bridge: false,
                    max_qos: QoS::ExactlyOnce,
                    will: None,
                    v5: None,
                    now: Duration::ZERO,
                    internal_bridge: None,
                    dynamic_security_revision: None,
                    verdicts: Vec::new(),
                    username_verified: false,
                    iot_authorization: None,
                },
                None,
            )
            .await
            .unwrap()
        else {
            panic!("control claim");
        };

        let payload =
            br#"{"commands":[{"command":"createRole","rolename":"written-after-outage"}]}"#;
        std::fs::rename(&active, &unavailable).unwrap();
        let reply = broker
            .submit(Command::DynamicSecurityControl(DynamicControl {
                origin: Owner::LOCAL,
                lease: live.lease.clone(),
                endpoint_registered: true,
                request: Some(DynsecRequest::prepare(payload).unwrap()),
                payload_len: payload.len(),
                qos: QoS::AtMostOnce,
                now: broker.now(),
                verdicts: Vec::new(),
            }))
            .await
            .unwrap();
        assert!(matches!(reply, Reply::ControlAccepted { changed: true }));
        std::fs::rename(&unavailable, &active).unwrap();
        assert!(
            !std::fs::read_to_string(&path)
                .unwrap()
                .contains("written-after-outage")
        );

        tokio::task::yield_now().await;
        tokio::time::advance(POLICY_RETRY + Duration::from_secs(1)).await;
        tokio::task::yield_now().await;
        assert!(
            std::fs::read_to_string(path)
                .unwrap()
                .contains("written-after-outage")
        );
    }
}
