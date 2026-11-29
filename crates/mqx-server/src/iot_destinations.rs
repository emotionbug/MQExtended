//! Operator bindings and transient HTTPS ownership challenges for IoT HTTP rule destinations.

#[cfg(test)]
mod tests;
mod transport;

use std::{cmp::Ordering, collections::BTreeMap, path::Path, time::Duration};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hyper::{Uri, http::uri::Authority};
use mqx_broker::Broker;
use mqx_iot::{Dispatch, Request, Response, destinations};
use ring::rand::{SecureRandom, SystemRandom};
use serde::Deserialize;
use tokio::{sync::Semaphore, time::timeout};

use self::transport::{Binding, BindingConfig};

const MAX_BINDINGS: usize = 256;
const MAX_CHALLENGES: usize = 16;
const COMMIT_TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    bindings: Vec<BindingConfig>,
}

/// The immutable configuration shared by the owning IoT listener and its outbox worker.
pub struct Destinations {
    bindings: BTreeMap<String, Binding>,
    // Exact confirmation URLs stay in `bindings`; direct actions use this scope order.
    scopes: Vec<Uri>,
    endpoint: Authority,
    challenges: Semaphore,
}

/// The operator-local part of the authorization for an external rule action.
pub enum Delivery {
    NotManaged,
    Managed {
        binding: [u8; 32],
        certificate_sha256: [u8; 32],
    },
    Denied,
}

fn scope_origin(uri: &Uri) -> (Option<&str>, u16) {
    (uri.host(), uri.port_u16().unwrap_or(443))
}

fn scope_cmp(a: &Uri, b: &Uri) -> Ordering {
    fn segments(path: &str) -> impl Iterator<Item = &str> {
        path.trim_start_matches('/').split_terminator('/')
    }
    scope_origin(a)
        .cmp(&scope_origin(b))
        .then_with(|| segments(a.path()).cmp(segments(b.path())))
}

fn contains_scope(base: &Uri, url: &Uri) -> bool {
    scope_origin(base) == scope_origin(url)
        && url
            .path()
            .strip_prefix(base.path().trim_end_matches('/'))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

impl Destinations {
    pub(crate) fn from_config(
        file: Option<FileConfig>,
        base: &Path,
        address: &Authority,
    ) -> Result<Self, &'static str> {
        let mut bindings = BTreeMap::<String, Binding>::new();
        if let Some(file) = file {
            if file.bindings.len() > MAX_BINDINGS {
                return Err("too many HTTP destination bindings");
            }
            for config in file.bindings {
                let (url, binding) = Binding::new(config, base)?;
                if bindings.insert(url, binding).is_some() {
                    return Err("HTTP destination binding scopes must not overlap");
                }
            }
        }
        let mut scopes: Vec<_> = bindings
            .values()
            .map(|binding| binding.uri.clone())
            .collect();
        // In segment order a scope sorts immediately before all its descendants.
        // Once overlap is ruled out, the only possible match is the predecessor.
        scopes.sort_unstable_by(scope_cmp);
        if scopes
            .windows(2)
            .any(|pair| contains_scope(&pair[0], &pair[1]))
        {
            return Err("HTTP destination binding scopes must not overlap");
        }
        Ok(Self {
            bindings,
            scopes,
            endpoint: address.clone(),
            challenges: Semaphore::new(MAX_CHALLENGES),
        })
    }

    pub fn delivery(&self, dispatch: &Dispatch) -> Delivery {
        let Some((url, confirmation)) = destinations::http_fields(dispatch) else {
            return Delivery::NotManaged;
        };
        if let Some(confirmation) = confirmation {
            if dispatch.destination_generation.is_none() {
                return Delivery::Denied;
            }
            if let Some(binding) = self.bindings.get(confirmation)
                && destinations::within_scope(url, &binding.uri)
            {
                return Delivery::Managed {
                    binding: binding.identity,
                    certificate_sha256: binding.certificate_sha256,
                };
            }
            return Delivery::Denied;
        }
        if !self.scopes.is_empty()
            && destinations::data_uri(url).is_some_and(|url| {
                let end = self
                    .scopes
                    .partition_point(|scope| scope_cmp(scope, &url) != Ordering::Greater);
                end != 0 && contains_scope(&self.scopes[end - 1], &url)
            })
        {
            Delivery::Denied
        } else {
            Delivery::NotManaged
        }
    }

    /// Canonicalize resource identifiers after SigV4 verification. In particular,
    /// a plaintext challenge token must never become part of a replicated command.
    pub(crate) fn authorization_path(
        &self,
        action: &str,
        path: &mut Vec<String>,
        body: &[u8],
        region: &str,
        account: &str,
        broker: &Broker,
    ) -> Result<(), Response> {
        match action {
            "GetTopicRuleDestination" | "DeleteTopicRuleDestination" => {
                if !path
                    .get(1)
                    .is_some_and(|arn| destinations::valid_arn(arn, region, account))
                {
                    return Err(invalid("Expected a local HTTP rule destination ARN"));
                }
            }
            "UpdateTopicRuleDestination" => {
                let (arn, _) = destinations::update(body, region, account)?;
                path.push(arn);
            }
            "ConfirmTopicRuleDestination" => {
                if !body.is_empty() {
                    return Err(invalid("Confirmation requests cannot have a body"));
                }
                let digest = destinations::sanitize_confirmation(path)?;
                if !broker.iot_destination_serving() {
                    return Err(unavailable());
                }
                let arn = broker
                    .iot_destination_by_challenge(digest)
                    .ok_or_else(invalid_token)?;
                let current = broker.iot_destination(&arn).ok_or_else(invalid_token)?;
                if current.challenge != Some(digest)
                    || !self
                        .bindings
                        .get(&current.url)
                        .is_some_and(|binding| binding.identity == current.binding)
                {
                    return Err(invalid_token());
                }
                path.push(arn);
            }
            _ => (),
        }
        Ok(())
    }

    pub(crate) async fn handle(
        &self,
        request: Request,
        policy_target: Option<String>,
        broker: &Broker,
    ) -> Response {
        self.prepare(request, policy_target, broker)
            .await
            .unwrap_or_else(|error| error)
    }

    async fn prepare(
        &self,
        mut request: Request,
        policy_target: Option<String>,
        broker: &Broker,
    ) -> Result<Response, Response> {
        if request.action != "ListTopicRuleDestinations" && !request.query.is_empty() {
            return Err(invalid("Unexpected destination query parameters"));
        }
        if matches!(
            request.action.as_str(),
            "GetTopicRuleDestination"
                | "DeleteTopicRuleDestination"
                | "ListTopicRuleDestinations"
                | "ConfirmTopicRuleDestination"
        ) && !request.body.is_empty()
        {
            return Err(invalid("This destination operation cannot have a body"));
        }
        let (url, arn) = match request.action.as_str() {
            "CreateTopicRuleDestination" => (destinations::create_url(&request.body)?, None),
            "UpdateTopicRuleDestination" => {
                let (arn, change) =
                    destinations::update(&request.body, &request.region, &request.account)?;
                if change == destinations::Update::Disabled {
                    return Ok(commit(broker, request, policy_target).await);
                }
                if !broker.iot_destination_serving() {
                    return Err(unavailable());
                }
                let current = broker.iot_destination(&arn).ok_or_else(|| {
                    Response::error(
                        404,
                        "ResourceNotFoundException",
                        "HTTP rule destination not found",
                    )
                })?;
                if change == destinations::Update::Enabled {
                    let binding = self.approved(&current.url)?;
                    destinations::stage(&mut request, binding.identity, None);
                    return Ok(commit(broker, request, policy_target).await);
                }
                (current.url, Some(arn))
            }
            _ => return Ok(commit(broker, request, policy_target).await),
        };
        if !broker.iot_destination_serving() {
            return Err(unavailable());
        }
        let binding = self.approved(&url)?;
        let _permit = self.challenges.try_acquire().map_err(|_| unavailable())?;
        let mut random = [0; 32];
        SystemRandom::new().fill(&mut random).map_err(|_| {
            Response::error(
                500,
                "InternalException",
                "Could not create a confirmation challenge",
            )
        })?;
        let token = URL_SAFE_NO_PAD.encode(random);
        let digest = destinations::token_digest(&token).expect("encoded 32-byte random token");
        destinations::stage(&mut request, binding.identity, Some(digest));
        let response = commit(broker, request.clone(), policy_target.clone()).await;
        if response.status != 200 {
            return Ok(response);
        }
        let arn = arn
            .or_else(|| {
                let value: serde_json::Value = serde_json::from_slice(&response.body).ok()?;
                value["topicRuleDestination"]["arn"]
                    .as_str()
                    .map(str::to_owned)
            })
            .ok_or_else(|| {
                Response::error(
                    500,
                    "InternalException",
                    "Missing committed destination ARN",
                )
            })?;
        let action = format!("iot:{}", request.action);
        let resources = mqx_iot::request_resources(&request)?;
        let may_send = || {
            broker.iot_destination(&arn).is_some_and(|current| {
                current.binding == binding.identity && current.challenge == Some(digest)
            }) && policy_target.as_deref().is_none_or(|target| {
                resources.all_allowed(|resource| broker.iot_allows(target, &action, resource))
            })
        };
        if !may_send()
            || binding
                .send(&self.endpoint, &arn, &token, may_send)
                .await
                .is_err()
        {
            // Create/Rechallenge commits independently of the remote response. If
            // delivery failed, this pending attempt will expire; the caller can retry
            // explicitly with IN_PROGRESS. Do not retain or log the plaintext.
            return Ok(response);
        }
        drop(token);
        destinations::mark_delivered(&mut request);
        let marked = commit(broker, request, policy_target).await;
        Ok(if marked.status == 200 {
            marked
        } else {
            response
        })
    }

    fn approved(&self, url: &str) -> Result<&Binding, Response> {
        self.bindings.get(url).ok_or_else(|| {
            Response::error(
                403,
                "UnauthorizedException",
                "HTTP rule destination is not operator-approved",
            )
        })
    }
}

async fn commit(broker: &Broker, request: Request, policy_target: Option<String>) -> Response {
    match timeout(
        COMMIT_TIMEOUT,
        broker.iot_authorized_request(request, policy_target),
    )
    .await
    {
        Ok(Ok(response)) => response,
        Ok(Err(_)) | Err(_) => unavailable(),
    }
}

fn unavailable() -> Response {
    Response::error(
        503,
        "ServiceUnavailableException",
        "The serving IoT leader or the committed outcome is unavailable",
    )
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn invalid_token() -> Response {
    invalid("Invalid or expired confirmation token")
}
