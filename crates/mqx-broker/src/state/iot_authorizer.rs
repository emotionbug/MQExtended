use mqx_iot::{
    Request, Response,
    authorizers::{self, Callback, Definition, Policy},
};

use super::*;

const PREFIX: &str = "mqx-authorizer/";

/// Public Lambda result, with a unique transport identifier. It contains no
/// password, token, signature, environment credential or original callback body.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IotAuthorization {
    name: String,
    revision: u64,
    incarnation: u64,
    principal: String,
    connection: [u8; 16],
    policy: Policy,
    pub(crate) expires: Duration,
    client: Option<Arc<str>>,
}

impl IotAuthorization {
    pub fn new(
        definition: &Definition,
        response: Callback,
        connection: [u8; 16],
        now: Duration,
    ) -> Option<Self> {
        if !response.is_authenticated {
            return None;
        }
        Some(Self {
            name: definition.name.clone(),
            revision: definition.revision,
            incarnation: definition.incarnation,
            principal: response.principal_id?,
            connection,
            policy: response.policy,
            expires: now.checked_add(Duration::from_secs(u64::from(
                response.disconnect_after.min(response.refresh_after?),
            )))?,
            client: None,
        })
    }

    pub fn expires(&self) -> Duration {
        self.expires
    }

    pub(crate) fn bind_client(&mut self, client: Arc<str>) {
        self.client = Some(client);
    }

    pub(crate) fn target(&self) -> Arc<str> {
        let mut target = format!(
            "{PREFIX}{}/{}/{}/",
            self.name, self.incarnation, self.principal
        );
        use std::fmt::Write;
        for byte in self.connection {
            write!(target, "{byte:02x}").expect("format to String");
        }
        Arc::from(target)
    }

    fn allows(
        &self,
        store: &mqx_iot::Store,
        scope: &(String, String),
        client: Option<&str>,
        action: &str,
        resource: (&str, &str),
        now: Duration,
    ) -> bool {
        let (region, account) = scope;
        let (kind, key) = resource;
        now < self.expires
            && self.client.as_deref() == client
            && authorizers::is_current(store, &self.name, self.revision, region, account)
            && self.policy.allows(
                client,
                action,
                &format!("arn:aws:iot:{region}:{account}:{kind}/{key}"),
            )
    }
}

pub(super) fn is_marker(target: &str) -> bool {
    target.starts_with(PREFIX)
}

pub(super) fn same_principal(previous: Option<&str>, next: Option<&str>) -> bool {
    previous == next
        || match (previous, next) {
            (Some(old), Some(new)) if is_marker(old) && is_marker(new) => old
                .rsplit_once('/')
                .zip(new.rsplit_once('/'))
                .is_some_and(|(old, new)| old.0 == new.0),
            _ => false,
        }
}

#[derive(Debug, Serialize, Deserialize)]
struct Bound {
    authorization: Box<IotAuthorization>,
    target: Arc<str>,
    epoch: Epoch,
}

#[derive(Debug, Default, Serialize, Deserialize)]
pub(super) struct Grants {
    sessions: BTreeMap<Arc<str>, Bound>,
    expirations: BTreeMap<(Duration, Epoch), Arc<str>>,
}

impl Grants {
    pub(super) fn allows(
        &self,
        store: &mqx_iot::Store,
        scope: &(String, String),
        publisher: &Publisher,
        action: &str,
        resource: (&str, &str),
        now: Duration,
    ) -> bool {
        self.sessions.get(&publisher.id).is_some_and(|bound| {
            publisher.device_target.as_deref() == Some(bound.target.as_ref())
                && bound.authorization.allows(
                    store,
                    scope,
                    Some(publisher.id.as_ref()),
                    action,
                    resource,
                    now,
                )
        })
    }

    pub(super) fn remove(&mut self, id: &str) {
        if let Some(bound) = self.sessions.remove(id) {
            self.expirations
                .remove(&(bound.authorization.expires, bound.epoch));
        }
    }

    pub(super) fn next_expiry(&self) -> Option<Duration> {
        self.expirations.first_key_value().map(|((at, _), _)| *at)
    }

    pub(super) fn expire(&mut self, now: Duration) {
        while self.next_expiry().is_some_and(|at| at <= now) {
            let (_, id) = self.expirations.pop_first().unwrap();
            self.sessions.remove(&id);
        }
    }

    fn bind(
        &mut self,
        id: Arc<str>,
        epoch: Epoch,
        target: Arc<str>,
        authorization: Box<IotAuthorization>,
    ) {
        self.remove(&id);
        self.expirations
            .insert((authorization.expires, epoch), id.clone());
        self.sessions.insert(
            id,
            Bound {
                authorization,
                target,
                epoch,
            },
        );
    }
}

impl State {
    pub(super) fn authorizer_claim_allowed(&self, claim: &Claim) -> bool {
        let Some(auth) = claim.iot_authorization.as_deref() else {
            return false;
        };
        let Some(store) = self.iot.as_deref() else {
            return false;
        };
        let Some(scope) = self.config.iot.as_ref() else {
            return false;
        };
        let id = &*claim.publisher.id;
        let now = self.clock.unwrap_or_default().max(claim.now);
        claim.publisher.device_target.as_ref() == Some(&auth.target())
            && auth.allows(store, scope, Some(id), "iot:Connect", ("client", id), now)
            && claim.will.as_ref().is_none_or(|will| {
                auth.allows(
                    store,
                    scope,
                    Some(id),
                    "iot:Publish",
                    ("topic", &will.topic),
                    now,
                )
            })
    }

    pub(super) fn bind_authorizer(&mut self, id: &Arc<str>, epoch: Epoch, claim: &mut Claim) {
        if let Some(authorization) = claim.iot_authorization.take() {
            // The marker used by queued sources includes the committed epoch,
            // so even a replayed admission cannot authorize the old lease.
            let proposed = claim.publisher.device_target.as_deref().unwrap();
            let target: Arc<str> = Arc::from(format!("{proposed}:{epoch}"));
            claim.publisher.device_target = Some(target.clone());
            self.iot_authorizers.get_or_insert_with(Box::default).bind(
                id.clone(),
                epoch,
                target,
                authorization,
            );
        }
    }

    pub(crate) fn authorizer_lease_current(&self, lease: &Lease, now: Duration) -> bool {
        let Some(session) = self.claimed_session(lease) else {
            return false;
        };
        let Some(grants) = self.iot_authorizers.as_deref() else {
            return false;
        };
        if grants
            .sessions
            .get(&lease.id)
            .is_none_or(|bound| bound.epoch != lease.epoch)
        {
            return false;
        }
        self.acl_at(VerdictContext::new(now)).device_allows(
            &session.publisher,
            "iot:Connect",
            "client",
            &lease.id,
        )
    }

    pub(crate) fn valid_authorizer_publish(request: &Request) -> bool {
        request.action == "Publish"
            && !request.mqtt
            && request.path.first().is_some_and(|key| key == "topics")
            && request.path.len() >= 2
            && request.query.keys().all(|key| {
                authorizers::PUBLISH_QUERY_FIELDS.contains(&key.as_str())
                    || authorizers::PUBLISH_HEADER_FIELDS.contains(&key.as_str())
            })
    }

    pub(super) fn apply_authorizer_publish(
        &mut self,
        mut request: Request,
        authorization: IotAuthorization,
        effects: &mut Vec<Effect>,
    ) -> Response {
        // Ingress strips all auth input before proposing this command. Check the
        // same metadata revision and namespace again when the command applies.
        let Some(scope) = self.config.iot.as_ref() else {
            return aws::forbidden("Custom authorization is unavailable");
        };
        let allowed = self.iot.as_deref().is_some_and(|store| {
            Self::valid_authorizer_publish(&request)
                && request.region == scope.0
                && request.account == scope.1
                && authorization.allows(
                    store,
                    scope,
                    None,
                    "iot:Publish",
                    ("topic", &request.path[1..].join("/")),
                    self.clock
                        .unwrap_or_default()
                        .max(Duration::from_secs(request.now)),
                )
        });
        if !allowed {
            return aws::forbidden("The custom authorizer denies this action");
        }
        // Use the broker clock from the commit when the state has advanced.
        request.now = self
            .clock
            .map_or(request.now, |now| request.now.max(now.as_secs()));
        self.apply_iot(request, None, effects)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn request(action: &str, path: &[&str], body: serde_json::Value) -> Request {
        Request {
            action: action.into(),
            path: path.iter().map(|value| (*value).into()).collect(),
            body: serde_json::to_vec(&body).unwrap(),
            region: "us-east-1".into(),
            account: "123456789012".into(),
            now: 0,
            query: BTreeMap::new(),
            nonce: [3; 16],
            mqtt: false,
        }
    }

    fn claim(auth: IotAuthorization, client_id: Arc<str>, now: Duration) -> Command {
        Command::Claim {
            owner: Owner::LOCAL,
            token: [0; 16],
            request: Claim {
                publisher: Publisher {
                    id: client_id,
                    username: None,
                    security: 0,
                    dynamic_security: None,
                    external: None,
                    device_target: Some(auth.target()),
                },
                clean_start: false,
                bridge: false,
                max_qos: QoS::AtLeastOnce,
                will: None,
                v5: None,
                now,
                internal_bridge: None,
                dynamic_security_revision: None,
                verdicts: Vec::new(),
                username_verified: false,
                iot_authorization: Some(Box::new(auth)),
            },
        }
    }

    #[test]
    fn lease_fences_and_expires_callback_policy() {
        let scope = ("us-east-1".to_owned(), "123456789012".to_owned());
        let mut state = State::new(Arc::new(BrokerConfig {
            iot: Some(scope.clone()),
            ..BrokerConfig::default()
        }));
        let auth_uri = &["authorizer", "test"];
        let create = request(
            "CreateAuthorizer",
            auth_uri,
            json!({
                "authorizerFunctionArn":"arn:aws:lambda:us-east-1:123456789012:function:Endpoint",
                "signingDisabled": true,
            }),
        );
        let Reply::Iot(response) = state.apply(Command::Iot(Box::new(create), None)).reply else {
            panic!("expected IoT response")
        };
        assert_eq!(response.status, 200);
        let definition = authorizers::resolve(
            state.iot.as_deref().unwrap(),
            Some("test"),
            &scope.0,
            &scope.1,
        )
        .unwrap();
        let id: Arc<str> = Arc::from("client");
        let now = Duration::from_secs(100);
        let create_grant = |nonce, principal, now| {
            let callback = Callback::decode(&serde_json::to_vec(&json!({
                "isAuthenticated":true, "principalId":principal, "refreshAfterInSeconds":300,
                "policyDocuments":[{"Statement":{"Effect":"Allow","Action":"iot:*","Resource":"*"}}],
                "irrelevant":"DO NOT REPLICATE THIS CALLBACK STRING",
            })).unwrap()).unwrap();
            let mut grant = IotAuthorization::new(&definition, callback, [nonce; 16], now).unwrap();
            grant.bind_client(id.clone());
            grant
        };
        let grant = create_grant(1, "Principal", now);
        let foreign = claim(grant.clone(), Arc::from("different-client"), now);
        assert_eq!(state.apply(foreign).reply, Reply::Unauthorized);
        let Reply::Claimed {
            lease: first,
            present: false,
        } = state.apply(claim(grant, id.clone(), now)).reply
        else {
            panic!("expected first claim");
        };
        let first_source = state.sessions[&id].publisher.clone();
        assert!(state.authorizer_lease_current(&first, now));
        let command = claim(create_grant(2, "Other", now), id.clone(), now);
        assert_eq!(state.apply(command).reply, Reply::Unauthorized);
        let snapshot = rmp_serde::to_vec_named(&state).unwrap();
        let sentinel = b"DO NOT REPLICATE THIS CALLBACK STRING";
        assert!(
            !snapshot
                .windows(sentinel.len())
                .any(|value| value == sentinel)
        );
        let second_grant = create_grant(3, "Principal", now);
        let Reply::Claimed {
            lease: second,
            present: true,
        } = state.apply(claim(second_grant, id.clone(), now)).reply
        else {
            panic!("expected authenticated persistent resume");
        };
        assert!(!state.authorizer_lease_current(&first, now));
        assert!(state.authorizer_lease_current(&second, now));
        assert!(!state.acl_at(VerdictContext::new(now)).device_allows(
            &first_source,
            "iot:Publish",
            "topic",
            "sample"
        ));
        let expires = now + Duration::from_secs(300);
        assert!(state.authorizer_lease_current(&second, expires - Duration::from_millis(1)));
        assert!(!state.authorizer_lease_current(&second, expires));
        state.apply(Command::Expire(expires));
        assert!(
            state
                .iot_authorizers
                .as_deref()
                .unwrap()
                .sessions
                .is_empty()
        );
        let stale = create_grant(4, "Principal", expires);
        let deactivation = request("UpdateAuthorizer", auth_uri, json!({"status":"INACTIVE"}));
        state.apply(Command::Iot(Box::new(deactivation), None));
        assert_eq!(
            state.apply(claim(stale, id, expires)).reply,
            Reply::Unauthorized
        );
    }
}
