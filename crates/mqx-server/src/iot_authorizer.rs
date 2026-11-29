//! Dedicated device authorizer transports and bounded Lambda request/response.

mod input;
mod lambda;
#[cfg(test)]
mod tests;

use std::{
    fmt,
    future::Future,
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use hyper::{HeaderMap, Uri};
use mqx_broker::{Broker, IotAuthenticator, IotAuthorization};
use mqx_iot::{
    Request, Response,
    authorizers::{self, Definition, Event, Mqtt, Tls},
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use tokio::net::TcpStream;
use tokio_rustls::TlsAcceptor;

use self::{
    input::{Input, Query},
    lambda::{InvokeError, Lambda},
};
use crate::{
    CertIdentity, IotEndpoint, ListenerConfig, ListenerProtocol, ServerError,
    iot_endpoint::https_authority_matches,
    listener::AuthorizerIdentity,
    tls::{self, ListenerAcceptor},
    transport::{ConnectionStream, Negotiated, NegotiationError},
};
pub(crate) use lambda::FileConfig;

pub(crate) struct Client {
    lambda: Lambda,
    allow_http_publish: bool,
}

impl Client {
    pub(crate) fn load(file: FileConfig, directory: &Path) -> Result<Arc<Self>, &'static str> {
        Self::load_with(file, directory, |name| std::env::var(name).ok())
    }

    fn load_with(
        file: FileConfig,
        directory: &Path,
        env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Arc<Self>, &'static str> {
        let allow_http_publish = file.allow_http_publish;
        let lambda = Lambda::load(file, directory, env)?;
        Ok(Arc::new(Self {
            lambda,
            allow_http_publish,
        }))
    }

    pub(crate) fn signer_access_key(&self) -> &str {
        self.lambda.access_key()
    }
    pub(crate) fn allows_http(&self) -> bool {
        self.allow_http_publish
    }

    pub(crate) async fn test_invoke(
        &self,
        broker: &Broker,
        request: &Request,
        target: Option<&str>,
    ) -> Response {
        let result = async {
            let definition = broker.iot_authorizer_test_definition(request, target)?;
            let event = authorizers::test_event(request, &definition)?;
            let callback = self
                .lambda
                .invoke(&definition, &event)
                .await
                .map_err(invoke_failure)?;
            let current = broker.iot_authorizer_test_definition(request, target)?;
            if definition.revision != current.revision {
                return Err(denied());
            }
            Ok(callback.test_response())
        }
        .await;
        result.unwrap_or_else(|error| error)
    }

    pub(crate) async fn publish_http(
        &self,
        broker: &Broker,
        request: Request,
        uri: &Uri,
        headers: &HeaderMap,
        connection: &HttpConnection,
    ) -> Response {
        self.publish_http_checked(broker, request, uri, headers, connection)
            .await
            .unwrap_or_else(|error| error)
    }

    async fn publish_http_checked(
        &self,
        broker: &Broker,
        mut request: Request,
        uri: &Uri,
        headers: &HeaderMap,
        connection: &HttpConnection,
    ) -> Result<Response, Response> {
        if !self.allow_http_publish || request.action != "Publish" || has_aws_auth(uri, headers) {
            return Err(denied());
        }
        let input = Input::http(
            uri.query(),
            headers
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_bytes())),
        )
        .ok_or_else(denied)?;
        let definition = self.resolve(broker, &input)?;
        // Strip custom auth fields and reject non-Publish query values before invoking Lambda.
        request.query = input.publish_query(&definition).ok_or_else(denied)?;
        let credentials = input.credentials(&definition).ok_or_else(denied)?;
        let event = authorizers::event(
            &definition,
            credentials.token.map(str::to_owned),
            credentials.signature.as_deref(),
            Some(Tls {
                server_name: connection.server_name.clone(),
            }),
            Some(input.context(&definition)),
            None,
            connection.id,
        )
        .ok_or_else(denied)?;
        let authorization = self
            .http_authorization(broker, connection, &definition, &event)
            .await?;
        // The packet payload is the only body accepted here. Authentication
        // headers never enter the broker, and strip auth fields before Raft.
        broker
            .iot_authorizer_publish(request, authorization)
            .await
            .map_err(|_| invoke_failure(InvokeError::Unavailable))
    }

    async fn http_authorization(
        &self,
        broker: &Broker,
        connection: &HttpConnection,
        definition: &Definition,
        event: &Event,
    ) -> Result<IotAuthorization, Response> {
        let cache_key = definition.cache_http.then(|| {
            let body = serde_json::to_vec(event).expect("validated event JSON");
            digest::digest(&digest::SHA256, &body)
        });
        if let Some(key) = cache_key.as_ref() {
            let cache = connection.cache.lock().unwrap();
            if let Some(cached) = cache.as_ref()
                && cached.revision == definition.revision
                && cached.key.as_ref() == key.as_ref()
                && broker.iot_authorizer_now() < cached.authorization.expires()
            {
                return Ok(cached.authorization.clone());
            }
        }
        let authorization = self
            .authorize(broker, definition, event, connection.id)
            .await?;
        if let Some(key) = cache_key {
            *connection.cache.lock().unwrap() = Some(Cached {
                key,
                revision: definition.revision,
                authorization: authorization.clone(),
            });
        }
        Ok(authorization)
    }

    fn resolve(&self, broker: &Broker, input: &Input) -> Result<Definition, Response> {
        broker
            .iot_authorizer_definition(input.name().ok_or_else(denied)?)
            .filter(|definition| self.lambda.permits(definition))
            .ok_or_else(denied)
    }

    async fn authorize(
        &self,
        broker: &Broker,
        definition: &Definition,
        event: &Event,
        id: [u8; 16],
    ) -> Result<IotAuthorization, Response> {
        let callback = self
            .lambda
            .invoke(definition, event)
            .await
            .map_err(invoke_failure)?;
        let now = broker.iot_authorizer_now();
        IotAuthorization::new(definition, callback, id, now).ok_or_else(denied)
    }
}

struct Cached {
    key: digest::Digest,
    revision: u64,
    authorization: IotAuthorization,
}

pub(crate) struct HttpConnection {
    server_name: Option<String>,
    id: [u8; 16],
    cache: Mutex<Option<Cached>>,
}

impl HttpConnection {
    pub(crate) fn new(server_name: Option<&str>) -> Option<Self> {
        Some(Self {
            server_name: server_name.map(str::to_owned),
            id: new_id()?,
            cache: Mutex::new(None),
        })
    }
}

/// Any SigV4 signal pins the signed branch, even if malformed. A signed request
/// or a request with an AWS session token cannot try an authorizer after denial.
pub(crate) fn has_aws_auth(uri: &Uri, headers: &HeaderMap) -> bool {
    headers.keys().any(|key| input::aws_field(key.as_str()))
        || uri.query().is_some_and(|raw| {
            Query::parse(raw).is_none_or(|query| query.keys().any(input::aws_field))
        })
}

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct Listener {
    client: Arc<Client>,
    authority: String,
}

impl Listener {
    pub(crate) fn for_listener(
        config: &ListenerConfig,
        endpoint: Option<&IotEndpoint>,
    ) -> Result<Option<Self>, ServerError> {
        let Some(authority) = &config.aws_iot_authorizer else {
            return Ok(None);
        };
        let invalid = |message: &str| ServerError::Tls {
            port: config.port,
            message: message.into(),
        };
        let parsed = crate::iot_endpoint::parse_authority(authority).filter(|authority| {
            authority
                .host()
                .trim_matches(['[', ']'])
                .parse::<std::net::IpAddr>()
                .is_err()
        });
        if parsed.is_none()
            || config.port == 0
            || config.unix_socket_path.is_some()
            || !matches!(
                config.protocol,
                ListenerProtocol::Mqtt | ListenerProtocol::Websockets
            )
            || config.enable_proxy_protocol.is_some()
            || config.use_username_as_clientid
            || config.mount_point.is_some()
            || config.aws_iot_websocket.is_some()
            || !Self::can_use_tls(&config.tls)
        {
            return Err(invalid(
                "AWS IoT custom authorizer requires a dedicated direct TLS MQTT or WebSocket listener and DNS SNI authority",
            ));
        }
        let client = endpoint.and_then(IotEndpoint::authorizer_client)
            .ok_or_else(|| invalid("Custom authorizer listener requires an AWS IoT endpoint with authorizer_lambda configured"))?;
        Ok(Some(Self {
            client: client.clone(),
            authority: authority.clone(),
        }))
    }

    pub(crate) fn can_use_tls(tls: &crate::TlsConfig) -> bool {
        crate::iot_websocket::IotWebsocket::can_use_tls(tls)
    }

    pub(crate) fn configure(
        acceptor: Option<ListenerAcceptor>,
        websocket: bool,
    ) -> Option<ListenerAcceptor> {
        match acceptor {
            Some(ListenerAcceptor::Rustls(rustls)) => Some(ListenerAcceptor::Rustls(
                acceptor_with_alpn(rustls, websocket),
            )),
            _ => None,
        }
    }

    pub(crate) async fn negotiate(
        &self,
        stream: TcpStream,
        acceptor: TlsAcceptor,
        ws: Option<&mqx_ws::WsOptions>,
    ) -> Result<Negotiated, NegotiationError> {
        negotiate(stream, acceptor, ws, &self.authority, self.client.clone()).await
    }
}

fn acceptor_with_alpn(acceptor: TlsAcceptor, websocket: bool) -> TlsAcceptor {
    let mut config = (**acceptor.config()).clone();
    config.alpn_protocols = if websocket {
        vec![b"http/1.1".to_vec(), b"mqtt".to_vec()]
    } else {
        vec![b"mqtt".to_vec()]
    };
    TlsAcceptor::from(Arc::new(config))
}

async fn negotiate(
    stream: TcpStream,
    acceptor: TlsAcceptor,
    websocket: Option<&mqx_ws::WsOptions>,
    authority: &str,
    client: Arc<Client>,
) -> Result<Negotiated, NegotiationError> {
    let stream = acceptor
        .accept(stream)
        .await
        .map_err(NegotiationError::Tls)?;
    let (_, negotiated) = stream.get_ref();
    let host = authority
        .parse::<hyper::http::uri::Authority>()
        .map_err(|_| NegotiationError::IotAuthorizerUnavailable)?;
    let host = host.host();
    let host = host.strip_suffix('.').unwrap_or(host);
    let sni = negotiated
        .server_name()
        .filter(|sni| sni.eq_ignore_ascii_case(host))
        .ok_or(NegotiationError::IotAuthorizerUnavailable)?
        .to_owned();
    let mqtt_alpn = negotiated.alpn_protocol() == Some(b"mqtt");
    let session = negotiated
        .negotiated_cipher_suite()
        .and_then(tls::rustls_session);
    let id = new_id().ok_or(NegotiationError::IotAuthorizerUnavailable)?;
    let (stream, http) = if let Some(ws) = websocket {
        let (stream, input) = mqx_ws::accept_checked(stream, ws, |target, headers| {
            let uri: Uri = target.parse().ok()?;
            if uri.scheme().is_some()
                || uri.authority().is_some()
                || uri.path() != "/mqtt"
                || target.contains('#')
            {
                return None;
            }
            if !headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("host"))
                .is_some_and(|(_, value)| https_authority_matches(value.trim_ascii(), authority))
            {
                return None;
            }
            Input::http(
                uri.query(),
                headers
                    .iter()
                    .map(|(k, v)| (*k, v.trim_matches([' ', '\t']).as_bytes())),
            )
        })
        .await?;
        (ConnectionStream::layered(stream), Some(input))
    } else {
        if !mqtt_alpn {
            return Err(NegotiationError::IotAuthorizerUnavailable);
        }
        (ConnectionStream::layered(stream), None)
    };
    let identity = CertIdentity::IotAuthorizer(AuthorizerIdentity(Arc::new(Device {
        client,
        id,
        sni,
        mqtt_alpn,
        http,
    })));
    Ok((stream, identity, session))
}

struct Device {
    client: Arc<Client>,
    id: [u8; 16],
    sni: String,
    mqtt_alpn: bool,
    http: Option<Input>,
}

impl fmt::Debug for Device {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CustomAuthorizer(TLS)")
    }
}

impl IotAuthenticator for Device {
    fn authenticate<'a>(
        &'a self,
        broker: &'a Broker,
        username: Option<&'a str>,
        password: Option<&'a [u8]>,
        wire_client_id: Option<&'a str>,
    ) -> Pin<Box<dyn Future<Output = Option<IotAuthorization>> + Send + 'a>> {
        Box::pin(async move {
            let (username, query) = match username {
                Some(username) => username.split_once('?').map_or(
                    ((!username.is_empty()).then_some(username), None),
                    |(base, query)| ((!base.is_empty()).then_some(base), Some(query)),
                ),
                None => (None, None),
            };
            let mqtt_input = Input::mqtt(query)?;
            let http = if let Some(http) = &self.http {
                let explicit = http.credential_fields()?;
                let definition = if explicit {
                    Some(self.client.resolve(broker, http).ok()?)
                } else {
                    broker.iot_authorizer_definition(None)
                };
                match definition {
                    Some(definition)
                        if explicit || http.credentials(&definition)?.token.is_some() =>
                    {
                        Some((http, definition))
                    }
                    Some(definition)
                        if definition.signing_disabled
                            && username.is_none()
                            && password.is_none()
                            && !mqtt_input.credential_fields()?
                            && mqtt_input.credentials(&definition)?.token.is_none() =>
                    {
                        Some((http, definition))
                    }
                    _ => None,
                }
            } else {
                None
            };
            let (source, definition, context, mqtt) = if let Some((http, definition)) = http {
                if mqtt_input.credential_fields()?
                    || mqtt_input.credentials(&definition)?.token.is_some()
                    || username.is_some()
                    || password.is_some()
                {
                    return None;
                }
                let context = http.context(&definition);
                (
                    http,
                    definition,
                    Some(context),
                    Mqtt {
                        client_id: wire_client_id.map(str::to_owned),
                        ..Mqtt::default()
                    },
                )
            } else {
                if !self.mqtt_alpn {
                    return None;
                }
                let definition = self.client.resolve(broker, &mqtt_input).ok()?;
                let context = if let Some(http) = &self.http {
                    // The selected authorizer may use a different token key
                    // than the default inspected above.
                    if http.credentials(&definition)?.token.is_some() {
                        return None;
                    }
                    Some(http.context(&definition))
                } else {
                    None
                };
                (
                    &mqtt_input,
                    definition,
                    context,
                    Mqtt {
                        username: username.map(str::to_owned),
                        password: password.map(|password| STANDARD.encode(password)),
                        client_id: wire_client_id.map(str::to_owned),
                    },
                )
            };
            let credentials = source.credentials(&definition)?;
            let event = authorizers::event(
                &definition,
                credentials.token.map(str::to_owned),
                credentials.signature.as_deref(),
                Some(Tls {
                    server_name: Some(self.sni.clone()),
                }),
                context,
                Some(mqtt),
                self.id,
            )?;
            self.client
                .authorize(broker, &definition, &event, self.id)
                .await
                .ok()
        })
    }
}

fn new_id() -> Option<[u8; 16]> {
    let mut bytes = [0; 16];
    SystemRandom::new().fill(&mut bytes).ok()?;
    bytes[6] = bytes[6] & 15 | 64;
    bytes[8] = bytes[8] & 63 | 128;
    Some(bytes)
}

fn denied() -> Response {
    Response::error(
        403,
        "UnauthorizedException",
        "The custom authorizer denied the request",
    )
}
fn invoke_failure(error: InvokeError) -> Response {
    match error {
        InvokeError::Unbound => denied(),
        InvokeError::Busy => Response::error(
            400,
            "ThrottlingException",
            "The authorizer invocation limit was reached",
        ),
        InvokeError::Unavailable => Response::error(
            503,
            "ServiceUnavailableException",
            "The authorizer callback is unavailable",
        ),
        InvokeError::InvalidResponse => Response::error(
            400,
            "InvalidResponseException",
            "The authorizer callback returned an invalid response",
        ),
    }
}
