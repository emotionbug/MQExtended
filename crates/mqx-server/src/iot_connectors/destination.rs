use std::time::{Duration, Instant};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Uri,
    client::conn::http1,
    http::uri::{Authority, PathAndQuery},
};
use hyper_util::rt::TokioIo;
use mqx_iot::{rule_actions::Kind, sigv4::Credential};
use openssl::{
    hash::MessageDigest,
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::X509VerifyResult,
};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::Mutex};
use tokio_openssl::SslStream;

use super::{
    DeliveryError, extended,
    protocol::{self, CannedAcl},
};

#[derive(Clone, Deserialize)]
#[serde(tag = "service", rename_all = "lowercase", deny_unknown_fields)]
pub(super) enum BindingConfig {
    S3 {
        role_arn: String,
        region: String,
        bucket: String,
        account: String,
        #[serde(default)]
        key_prefix: String,
        #[serde(default)]
        allowed_canned_acls: Vec<CannedAcl>,
        credentials: CredentialConfig,
        ca_file: Option<PathBuf>,
        connect_loopback: Option<SocketAddr>,
    },
    Sqs {
        role_arn: String,
        region: String,
        queue_url: String,
        credentials: CredentialConfig,
        ca_file: Option<PathBuf>,
        connect_loopback: Option<SocketAddr>,
    },
    Sns {
        role_arn: String,
        region: String,
        topic_arn: String,
        credentials: CredentialConfig,
        ca_file: Option<PathBuf>,
        connect_loopback: Option<SocketAddr>,
    },
    Lambda {
        region: String,
        function_arn: String,
        credentials: CredentialConfig,
        ca_file: Option<PathBuf>,
        connect_loopback: Option<SocketAddr>,
    },
    Http {
        url: String,
        ca_file: Option<PathBuf>,
    },
    Aws {
        action: Kind,
        region: String,
        role_arn: String,
        resource: String,
        secondary_resource: Option<String>,
        log_stream: Option<String>,
        endpoint: Option<String>,
        credentials: CredentialConfig,
        ca_file: Option<PathBuf>,
        connect_loopback: Option<SocketAddr>,
    },
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CredentialConfig {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl CredentialConfig {
    fn into_signing(self) -> Result<Credential, DeliveryError> {
        if self.access_key_id.is_empty()
            || self.access_key_id.len() > 128
            || !self
                .access_key_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
            || !valid_secret(&self.secret_access_key, 256)
            || self
                .session_token
                .as_deref()
                .is_some_and(|s| !valid_secret(s, 16_384))
        {
            return Err(DeliveryError::Configuration(
                "invalid local AWS credentials",
            ));
        }
        Ok(Credential {
            access_key: self.access_key_id,
            secret_key: self.secret_access_key,
            session_token: self.session_token,
        })
    }
}

fn valid_secret(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && value.bytes().all(|b| b.is_ascii_graphic())
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Service {
    S3,
    Sqs,
    Sns,
    Lambda,
    Http,
    Extended(Kind),
}

impl Service {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::S3 => "s3",
            Self::Sqs => "sqs",
            Self::Sns => "sns",
            Self::Lambda => "lambda",
            Self::Http => "http",
            Self::Extended(kind) => match kind {
                Kind::DynamoDb | Kind::DynamoDbV2 => "dynamodb",
                Kind::Kinesis => "kinesis",
                Kind::Firehose => "firehose",
                Kind::CloudwatchMetric | Kind::CloudwatchAlarm => "monitoring",
                Kind::CloudwatchLogs => "logs",
                Kind::StepFunctions => "states",
                Kind::Timestream => "timestream",
                Kind::OpenSearch => "es",
                Kind::Location => "geo",
                Kind::SiteWise => "iotsitewise",
            },
        }
    }
}

pub(super) type Selector<'a> = (Service, Option<&'a str>, &'a str, Option<&'a str>);

pub(super) enum Resource {
    Bucket {
        role_arn: String,
        bucket: String,
        account: String,
        key_prefix: String,
        allowed_canned_acls: Vec<CannedAcl>,
    },
    Queue {
        role_arn: String,
        queue_url: String,
    },
    Topic {
        role_arn: String,
        topic_arn: String,
    },
    Function {
        function_arn: String,
    },
    Webhook {
        url: String,
        target: PathAndQuery,
    },
    Extended {
        kind: Kind,
        role_arn: String,
        resource: String,
        secondary_resource: Option<String>,
        resource_arn: Option<String>,
        log_stream: Option<String>,
    },
}

impl Resource {
    fn selector(&self) -> Selector<'_> {
        match self {
            Self::Bucket {
                role_arn, bucket, ..
            } => (Service::S3, Some(role_arn), bucket, None),
            Self::Queue {
                role_arn,
                queue_url,
            } => (Service::Sqs, Some(role_arn), queue_url, None),
            Self::Topic {
                role_arn,
                topic_arn,
            } => (Service::Sns, Some(role_arn), topic_arn, None),
            Self::Function { function_arn } => (Service::Lambda, None, function_arn, None),
            Self::Webhook { url, .. } => (Service::Http, None, url, None),
            Self::Extended {
                kind,
                role_arn,
                resource,
                secondary_resource,
                ..
            } => (
                Service::Extended(*kind),
                Some(role_arn),
                resource,
                secondary_resource.as_deref(),
            ),
        }
    }
}

pub(super) struct Signing {
    pub(super) credential: Credential,
    pub(super) region: String,
}

pub(super) struct Binding {
    pub(super) resource: Resource,
    pub(super) authority: Authority,
    pub(super) signing: Option<Signing>,
    connect_loopback: Option<SocketAddr>,
    tls: SslConnector,
    discovery: Option<EndpointDiscovery>,
}

struct EndpointDiscovery {
    authority: Authority,
    expires: Mutex<Option<Instant>>,
}

impl Binding {
    pub(super) fn new(config: BindingConfig) -> Result<Self, DeliveryError> {
        match config {
            BindingConfig::S3 {
                role_arn,
                region,
                bucket,
                account,
                key_prefix,
                allowed_canned_acls,
                credentials,
                ca_file,
                connect_loopback,
            } => {
                let partition = Partition::for_region(&region)?;
                if !valid_bucket(&bucket)
                    || !key_prefix.is_empty()
                        && (!key_prefix.ends_with('/')
                            || !valid_key(&key_prefix[..key_prefix.len() - 1]))
                    || !valid_account(&account)
                    || role_account(&role_arn, partition) != Some(account.as_str())
                {
                    return Err(DeliveryError::Configuration("invalid S3 binding scope"));
                }
                Self::aws(
                    Resource::Bucket {
                        role_arn,
                        bucket,
                        account,
                        key_prefix,
                        allowed_canned_acls,
                    },
                    Service::S3.authority(&region, partition),
                    region,
                    credentials,
                    ca_file.as_deref(),
                    connect_loopback,
                )
            }
            BindingConfig::Sqs {
                role_arn,
                region,
                queue_url,
                credentials,
                ca_file,
                connect_loopback,
            } => {
                let partition = Partition::for_region(&region)?;
                let authority = Service::Sqs.authority(&region, partition);
                let valid_queue = role_account(&role_arn, partition).is_some_and(|account| {
                    queue_url
                        .strip_prefix("https://")
                        .and_then(|s| s.strip_prefix(authority.as_str()))
                        .and_then(|s| s.strip_prefix('/'))
                        .and_then(|s| s.strip_prefix(account))
                        .and_then(|s| s.strip_prefix('/'))
                        .is_some_and(|s| valid_resource_name(s, 80))
                });
                if !valid_queue {
                    return Err(DeliveryError::Configuration("invalid SQS binding scope"));
                }
                Self::aws(
                    Resource::Queue {
                        role_arn,
                        queue_url,
                    },
                    authority,
                    region,
                    credentials,
                    ca_file.as_deref(),
                    connect_loopback,
                )
            }
            BindingConfig::Sns {
                role_arn,
                region,
                topic_arn,
                credentials,
                ca_file,
                connect_loopback,
            } => {
                let partition = Partition::for_region(&region)?;
                let valid_topic = role_account(&role_arn, partition).is_some_and(|account| {
                    aws_resource(&topic_arn, partition, Service::Sns, &region).is_some_and(
                        |(owner, topic)| owner == account && valid_resource_name(topic, 256),
                    )
                });
                if !valid_topic {
                    return Err(DeliveryError::Configuration("invalid SNS binding scope"));
                }
                Self::aws(
                    Resource::Topic {
                        role_arn,
                        topic_arn,
                    },
                    Service::Sns.authority(&region, partition),
                    region,
                    credentials,
                    ca_file.as_deref(),
                    connect_loopback,
                )
            }
            BindingConfig::Lambda {
                region,
                function_arn,
                credentials,
                ca_file,
                connect_loopback,
            } => {
                let partition = Partition::for_region(&region)?;
                if !aws_resource(&function_arn, partition, Service::Lambda, &region)
                    .and_then(|(_, resource)| resource.strip_prefix("function:"))
                    .is_some_and(valid_function)
                {
                    return Err(DeliveryError::Configuration("invalid Lambda binding scope"));
                }
                Self::aws(
                    Resource::Function { function_arn },
                    Service::Lambda.authority(&region, partition),
                    region,
                    credentials,
                    ca_file.as_deref(),
                    connect_loopback,
                )
            }
            BindingConfig::Http { url, ca_file } => {
                let (authority, target) = webhook(&url)
                    .ok_or(DeliveryError::Configuration("invalid HTTPS webhook URL"))?;
                Ok(Self {
                    resource: Resource::Webhook { url, target },
                    authority,
                    signing: None,
                    connect_loopback: None,
                    tls: tls(ca_file.as_deref())?,
                    discovery: None,
                })
            }
            BindingConfig::Aws {
                action,
                region,
                role_arn,
                resource,
                secondary_resource,
                log_stream,
                endpoint,
                credentials,
                ca_file,
                connect_loopback,
            } => {
                let partition = Partition::for_region(&region)?;
                let account = role_account(&role_arn, partition).ok_or(
                    DeliveryError::Configuration("invalid AWS binding role scope"),
                )?;
                if !action.valid_destination(&resource, secondary_resource.as_deref()) {
                    return Err(DeliveryError::Configuration(
                        "invalid AWS binding resource scope",
                    ));
                }
                match (action, log_stream.as_deref()) {
                    (Kind::CloudwatchLogs, Some(stream))
                        if !stream.is_empty()
                            && stream.len() <= 512
                            && !stream
                                .chars()
                                .any(|ch| ch.is_control() || matches!(ch, ':' | '*')) => {}
                    (Kind::CloudwatchLogs, _) | (_, Some(_)) => {
                        return Err(DeliveryError::Configuration(
                            "invalid AWS binding log_stream",
                        ));
                    }
                    (_, None) => {}
                }
                let service = Service::Extended(action);
                let regional = service.authority(&region, partition);
                let mut discovery = None;
                let authority = match (action, endpoint) {
                    (Kind::Timestream, Some(endpoint)) => {
                        let suffix = format!(".timestream.{region}.{}", partition.dns());
                        if !endpoint.strip_suffix(&suffix).is_some_and(|label| {
                            label.starts_with("ingest-cell")
                                && label.len() > "ingest-cell".len()
                                && valid_dns_label(label)
                        }) {
                            return Err(DeliveryError::Configuration(
                                "invalid Timestream ingest endpoint",
                            ));
                        }
                        discovery = Some(EndpointDiscovery {
                            authority: regional,
                            expires: Mutex::new(None),
                        });
                        endpoint.try_into().map_err(|_| {
                            DeliveryError::Configuration("invalid Timestream authority")
                        })?
                    }
                    (Kind::Timestream, None) | (_, Some(_)) => {
                        return Err(DeliveryError::Configuration(
                            "endpoint is required for Timestream only",
                        ));
                    }
                    (Kind::OpenSearch, None) => {
                        let hostname = resource
                            .strip_prefix("https://")
                            .expect("validated OpenSearch origin");
                        let expected = format!(".{region}.es.{}", partition.dns());
                        if !hostname
                            .strip_suffix(&expected)
                            .is_some_and(valid_dns_label)
                        {
                            return Err(DeliveryError::Configuration(
                                "OpenSearch endpoint region does not match",
                            ));
                        }
                        hostname.parse().map_err(|_| {
                            DeliveryError::Configuration("invalid OpenSearch authority")
                        })?
                    }
                    (_, None) => regional,
                };
                let arn_resource = match action {
                    Kind::DynamoDb | Kind::DynamoDbV2 => Some("table/"),
                    Kind::Kinesis => Some("stream/"),
                    Kind::StepFunctions => Some("stateMachine:"),
                    _ => None,
                };
                let resource_arn = arn_resource.map(|prefix| {
                    format!(
                        "arn:{}:{}:{region}:{account}:{prefix}{resource}",
                        partition.arn(),
                        service.name(),
                    )
                });
                let scope = Resource::Extended {
                    kind: action,
                    role_arn,
                    resource,
                    secondary_resource,
                    resource_arn,
                    log_stream,
                };
                let mut binding = Self::aws(
                    scope,
                    authority,
                    region,
                    credentials,
                    ca_file.as_deref(),
                    connect_loopback,
                )?;
                binding.discovery = discovery;
                Ok(binding)
            }
        }
    }

    fn aws(
        resource: Resource,
        authority: Authority,
        region: String,
        credentials: CredentialConfig,
        ca_file: Option<&Path>,
        connect_loopback: Option<SocketAddr>,
    ) -> Result<Self, DeliveryError> {
        if connect_loopback.is_some_and(|addr| !addr.ip().is_loopback() || addr.port() == 0) {
            return Err(DeliveryError::Configuration(
                "connect_loopback requires a loopback IP and port",
            ));
        }
        Ok(Self {
            resource,
            authority,
            signing: Some(Signing {
                credential: credentials.into_signing()?,
                region,
            }),
            connect_loopback,
            tls: tls(ca_file)?,
            discovery: None,
        })
    }

    pub(super) fn selector(&self) -> Selector<'_> {
        self.resource.selector()
    }

    pub(super) fn logging_sink(&self) -> Option<mqx_iot::logging::Sink> {
        let Resource::Extended {
            kind: Kind::CloudwatchLogs,
            role_arn,
            resource,
            log_stream: Some(stream),
            ..
        } = &self.resource
        else {
            return None;
        };
        let region = &self.signing.as_ref()?.region;
        let loopback = self.connect_loopback.map(|addr| addr.to_string());
        let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
        for value in [
            role_arn,
            resource,
            stream,
            region,
            self.authority.as_str(),
            loopback.as_deref().unwrap_or(""),
        ] {
            digest.update(value.as_bytes());
            digest.update(&[0]);
        }
        Some(mqx_iot::logging::Sink {
            role_arn: role_arn.clone(),
            region: region.clone(),
            log_group_name: resource.clone(),
            fingerprint: digest
                .finish()
                .as_ref()
                .try_into()
                .expect("SHA-256 has 32 bytes"),
        })
    }

    pub(super) async fn exchange(
        &self,
        request: Request<Full<Bytes>>,
        mut gate: impl FnMut() -> bool + Send,
        certificate_sha256: Option<[u8; 32]>,
    ) -> Result<(), DeliveryError> {
        if let Some(discovery) = &self.discovery {
            let mut expiry = discovery.expires.lock().await;
            if expiry.is_none_or(|until| until <= Instant::now()) {
                let request = protocol::finish(
                    self,
                    &discovery.authority,
                    hyper::Request::builder()
                        .header("x-amz-target", "Timestream_20181101.DescribeEndpoints"),
                    hyper::Method::POST,
                    PathAndQuery::from_static("/"),
                    b"{}".to_vec(),
                    "application/x-amz-json-1.0",
                )?;
                let data = self
                    .send(&discovery.authority, request, true, &mut gate, None)
                    .await?;
                let ttl = extended::discovery_ttl(&data, self.authority.as_str())?;
                *expiry = Instant::now().checked_add(Duration::from_secs(ttl));
            }
        }
        let service = self.selector().0;
        let inspect = matches!(
            service,
            Service::Extended(Kind::CloudwatchLogs | Kind::Location | Kind::SiteWise)
        );
        let data = self
            .send(&self.authority, request, inspect, gate, certificate_sha256)
            .await?;
        if let Service::Extended(kind) = service
            && inspect
        {
            extended::validate_reply(kind, &data)?;
        }
        Ok(())
    }

    async fn send(
        &self,
        authority: &Authority,
        request: Request<Full<Bytes>>,
        read_body: bool,
        gate: impl FnOnce() -> bool + Send,
        certificate_sha256: Option<[u8; 32]>,
    ) -> Result<Bytes, DeliveryError> {
        let server_name = authority.host();
        let stream = if let Some(addr) = self.connect_loopback {
            TcpStream::connect(addr).await
        } else {
            TcpStream::connect((server_name, authority.port_u16().unwrap_or(443))).await
        }
        .map_err(|_| DeliveryError::Connect)?;
        let ssl = self
            .tls
            .configure()
            .and_then(|tls| tls.into_ssl(server_name))
            .map_err(|_| DeliveryError::Verify)?;
        let mut stream = SslStream::new(ssl, stream).map_err(|_| DeliveryError::Verify)?;
        if Pin::new(&mut stream).connect().await.is_err() {
            return Err(if stream.ssl().verify_result() == X509VerifyResult::OK {
                DeliveryError::Connect
            } else {
                DeliveryError::Verify
            });
        }
        if let Some(pin) = certificate_sha256 {
            let digest = stream
                .ssl()
                .peer_certificate()
                .and_then(|cert| cert.digest(MessageDigest::sha256()).ok())
                .ok_or(DeliveryError::Verify)?;
            if digest.as_ref() != pin.as_slice() {
                return Err(DeliveryError::Verify);
            }
        }
        let (mut sender, connection) = http1::Builder::new()
            .max_buf_size(32 * 1024)
            .handshake(TokioIo::new(stream))
            .await
            .map_err(|_| DeliveryError::Exchange)?;
        let exchange = async {
            if !gate() {
                return Err(DeliveryError::NotApproved);
            }
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| DeliveryError::Exchange)?;
            let status = response.status();
            let service = self.selector().0;
            let accepted = if service == Service::Lambda {
                status == hyper::StatusCode::ACCEPTED
            } else {
                status.is_success()
            };
            if accepted {
                return if read_body {
                    Limited::new(response.into_body(), 64 * 1024)
                        .collect()
                        .await
                        .map(|body| body.to_bytes())
                        .map_err(|_| DeliveryError::Exchange)
                } else {
                    Ok(Bytes::new())
                };
            }
            // Do not log responses or use their Location as a destination.
            let retryable = status.is_server_error()
                || matches!(status.as_u16(), 408 | 425 | 429)
                || self.signing.is_some()
                    && status.as_u16() == 400
                    && aws_retryable(service, response).await;
            Err(DeliveryError::Status {
                status: status.as_u16(),
                retryable,
            })
        };
        tokio::pin!(exchange, connection);
        tokio::select! {
            biased;
            result = &mut exchange => result,
            _ = &mut connection => exchange.await,
        }
    }
}

fn tls(ca_file: Option<&Path>) -> Result<SslConnector, DeliveryError> {
    // OpenSSL's path conversion panics on invalid UTF-8 or an interior NUL.
    if ca_file.is_some_and(|path| path.to_str().is_none_or(|path| path.contains('\0'))) {
        return Err(DeliveryError::Configuration(
            "unable to configure connector TLS trust",
        ));
    }
    let create = || {
        // SslConnector verifies the peer and its DNS name or IP by default.
        let mut builder = SslConnector::builder(SslMethod::tls_client())?;
        builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        if let Some(path) = ca_file {
            builder.set_ca_file(path)?;
        }
        Ok::<_, openssl::error::ErrorStack>(builder.build())
    };
    create().map_err(|_| DeliveryError::Configuration("unable to configure connector TLS trust"))
}

async fn aws_retryable(service: Service, response: hyper::Response<hyper::body::Incoming>) -> bool {
    if ["x-amzn-errortype", "x-amzn-query-error"]
        .iter()
        .any(|name| {
            response
                .headers()
                .get(*name)
                .and_then(|value| value.to_str().ok())
                .is_some_and(aws_retryable_code)
        })
    {
        return true;
    }
    let Ok(body) = Limited::new(response.into_body(), 16 * 1024)
        .collect()
        .await
    else {
        return false;
    };
    let body = body.to_bytes();
    if matches!(
        service,
        Service::Sns | Service::Extended(Kind::CloudwatchMetric | Kind::CloudwatchAlarm)
    ) && query_retryable(&body)
    {
        return true;
    }
    // AWS JSON 1.0 can communicate the error code in __type instead of a header.
    #[derive(Deserialize)]
    struct ErrorBody<'a> {
        #[serde(rename = "__type")]
        error_type: Option<&'a str>,
    }
    serde_json::from_slice::<ErrorBody<'_>>(&body)
        .ok()
        .and_then(|error| error.error_type)
        .is_some_and(aws_retryable_code)
}

fn query_retryable(body: &[u8]) -> bool {
    let Ok(xml) = std::str::from_utf8(body) else {
        return false;
    };
    let Ok(document) = roxmltree::Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            allow_dtd: false,
            nodes_limit: 64,
            entity_resolver: None,
        },
    ) else {
        return false;
    };
    let root = document.root_element();
    root.has_tag_name("ErrorResponse")
        && root
            .children()
            .find(|node| node.has_tag_name("Error"))
            .and_then(|error| error.children().find(|node| node.has_tag_name("Code")))
            .and_then(|code| code.text())
            .is_some_and(aws_retryable_code)
}

fn aws_retryable_code(value: &str) -> bool {
    let code = value.split([':', ';']).next().unwrap_or_default();
    matches!(
        code.rsplit(['.', '#']).next().unwrap_or_default(),
        "RequestThrottled"
            | "Throttled"
            | "Throttling"
            | "ThrottlingException"
            | "RequestLimitExceeded"
            | "TooManyRequestsException"
            | "ProvisionedThroughputExceededException"
            | "ReplicatedWriteConflictException"
            | "TransactionConflictException"
            | "ExecutionLimitExceeded"
            | "KmsThrottlingException"
            | "KMSThrottling"
            | "KMSThrottlingException"
    )
}

#[derive(Clone, Copy)]
enum Partition {
    Standard,
    China,
    GovCloud,
}

impl Partition {
    fn for_region(region: &str) -> Result<Self, DeliveryError> {
        let (partition, suffix) = if let Some(rest) = region.strip_prefix("us-gov-") {
            (Self::GovCloud, rest)
        } else {
            let (prefix, suffix) = region.split_once('-').unwrap_or_default();
            let partition = match prefix {
                "cn" => Self::China,
                "af" | "ap" | "ca" | "eu" | "il" | "me" | "mx" | "sa" | "us" => Self::Standard,
                _ => return Err(DeliveryError::Configuration("unsupported AWS region")),
            };
            (partition, suffix)
        };
        if !suffix.split_once('-').is_some_and(|(area, n)| {
            !area.is_empty()
                && area.len() <= 16
                && area.bytes().all(|b| b.is_ascii_lowercase())
                && !n.is_empty()
                && n.len() <= 2
                && !n.starts_with('0')
                && n.bytes().all(|b| b.is_ascii_digit())
        }) {
            return Err(DeliveryError::Configuration("unsupported AWS region"));
        }
        Ok(partition)
    }

    fn arn(self) -> &'static str {
        match self {
            Self::Standard => "aws",
            Self::China => "aws-cn",
            Self::GovCloud => "aws-us-gov",
        }
    }

    fn dns(self) -> &'static str {
        match self {
            Self::China => "amazonaws.com.cn",
            Self::Standard | Self::GovCloud => "amazonaws.com",
        }
    }
}

impl Service {
    fn authority(self, region: &str, partition: Partition) -> Authority {
        let prefix = match self {
            Self::Extended(Kind::Location) => "tracking.geo",
            Self::Extended(Kind::SiteWise) => "data.iotsitewise",
            Self::Extended(Kind::Timestream) => "ingest.timestream",
            _ => self.name(),
        };
        format!("{prefix}.{region}.{}", partition.dns())
            .try_into()
            .expect("AWS authority constructed from validated region")
    }
}

fn aws_resource<'a>(
    arn: &'a str,
    partition: Partition,
    service: Service,
    region: &str,
) -> Option<(&'a str, &'a str)> {
    let mut fields = arn.splitn(6, ':');
    if fields.next()? != "arn"
        || fields.next()? != partition.arn()
        || fields.next()? != service.name()
        || fields.next()? != region
    {
        return None;
    }
    let account = fields.next()?;
    let resource = fields.next()?;
    valid_account(account).then_some((account, resource))
}

fn role_account(arn: &str, partition: Partition) -> Option<&str> {
    let mut fields = arn.splitn(6, ':');
    if fields.next()? != "arn"
        || fields.next()? != partition.arn()
        || fields.next()? != "iam"
        || !fields.next()?.is_empty()
    {
        return None;
    }
    let account = fields.next()?;
    let role = fields.next()?.strip_prefix("role/")?;
    if !valid_account(account)
        || role.len() > 576
        || !role.split('/').all(|part| {
            !part.is_empty()
                && !matches!(part, "." | "..")
                && part.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'_' | b'+' | b'=' | b',' | b'.' | b'@' | b'-')
                })
        })
    {
        return None;
    }
    Some(account)
}

fn valid_account(account: &str) -> bool {
    account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())
}

fn valid_bucket(bucket: &str) -> bool {
    (3..=63).contains(&bucket.len())
        && bucket.parse::<Ipv4Addr>().is_err()
        && bucket.split('.').all(valid_dns_label)
        && !["xn--", "sthree-", "amzn-s3-demo-"]
            .iter()
            .any(|s| bucket.starts_with(s))
        && !["-s3alias", "--ol-s3", ".mrap", "--x-s3", "--table-s3"]
            .iter()
            .any(|s| bucket.ends_with(s))
}

fn valid_resource_name(name: &str, max_len: usize) -> bool {
    !name.is_empty()
        && name.len() <= max_len
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_function(resource: &str) -> bool {
    let (name, qualifier) = resource
        .split_once(':')
        .map_or((resource, None), |(n, q)| (n, Some(q)));
    valid_resource_name(name, 64)
        && qualifier.is_none_or(|q| q == "$LATEST" || valid_resource_name(q, 128))
}

pub(super) fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 1024
        && !key
            .chars()
            .any(|c| c.is_control() || matches!(c, '%' | '\\'))
        && key.split('/').all(|s| !matches!(s, "" | "." | ".."))
}

fn valid_dns_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn webhook(raw: &str) -> Option<(Authority, PathAndQuery)> {
    if raw.len() > 8192
        || !raw
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'))
    {
        return None;
    }
    let rest = raw.strip_prefix("https://")?;
    let authority_str = rest.split(['/', '?']).next()?;
    if authority_str.contains('@') {
        return None;
    }
    let uri = raw.parse::<Uri>().ok()?;
    let authority = uri.authority()?;
    let host = authority.host();
    if authority.as_str() != authority_str
        || host.len() > 253
        || !host.split('.').all(valid_dns_label)
        || host.bytes().all(|b| b == b'.' || b.is_ascii_digit())
            && host.parse::<Ipv4Addr>().is_err()
    {
        return None;
    }
    let port = authority_str.strip_prefix(host)?;
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || authority.port_u16()? == 0
        {
            return None;
        }
    }
    let path = uri.path();
    if !path.starts_with('/')
        || path.contains("//")
        || path.split('/').any(|s| matches!(s, "." | ".."))
        || !path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~'))
    {
        return None;
    }
    if uri.query().is_some_and(|query| !valid_webhook_query(query)) {
        return None;
    }
    let target = uri.path_and_query()?;
    let target = if target.as_str().starts_with('?') {
        PathAndQuery::try_from(format!("/{}", target.as_str())).ok()?
    } else {
        target.clone()
    };
    Some((authority.clone(), target))
}

fn valid_webhook_query(query: &str) -> bool {
    let mut bytes = query.bytes();
    while let Some(b) = bytes.next() {
        if b == b'%' {
            if !bytes.next().is_some_and(|n| n.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|n| n.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !b.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&b) {
            return false;
        }
    }
    true
}
