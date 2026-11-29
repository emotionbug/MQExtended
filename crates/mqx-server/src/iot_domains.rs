use std::{
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use mqx_broker::Broker;
use mqx_iot::domains::{Authentication, Binding, Protocol, TLS_POLICY};
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, ServerName},
    server::{Acceptor, ParsedCertificate},
};
use serde::Deserialize;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpListener,
};
use tokio_rustls::{LazyConfigAcceptor, TlsAcceptor, server::TlsStream};
use x509_parser::prelude::parse_x509_certificate;

use crate::{
    ListenerConfig, ListenerProtocol, ServerError, TlsConfig, TlsVersion,
    iot_endpoint::parse_authority, tls,
};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Maps a broker listener to a concrete customer-managed AWS IoT domain.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct IotListenerDomain {
    pub configuration_name: String,
    pub domain_name: String,
    pub server_certificate_arn: String,
    pub security_policy: Option<String>,
}

pub(crate) fn listener_binding(
    listener: &ListenerConfig,
    region: &str,
    account: &str,
) -> Result<Option<Binding>, ServerError> {
    let Some(domain) = &listener.aws_iot_domain else {
        return Ok(None);
    };
    let error = |message: &str| ServerError::Tls {
        port: listener.port,
        message: message.into(),
    };
    let binding = domain.binding(listener, region, account).map_err(error)?;
    Ok(Some(binding))
}

impl IotListenerDomain {
    /// Validate settings that determine the actual protocol and authentication.
    fn role(&self, listener: &ListenerConfig) -> Result<(Protocol, Authentication), &'static str> {
        if listener.port == 0
            || listener.unix_socket_path.is_some()
            || listener.enable_proxy_protocol.is_some()
            || listener.use_username_as_clientid
            || listener.mount_point.is_some()
            || listener.aws_iot_authorizer.is_some()
            || !domain_tls(&listener.tls)
        {
            return Err(
                "AWS IoT domain needs a dedicated TCP TLS 1.3 listener without PROXY, custom authentication, rewriting, or cipher overrides",
            );
        }
        match (
            &listener.aws_iot_websocket,
            listener.protocol,
            listener.tls.aws_iot_certificate,
        ) {
            (None, ListenerProtocol::Mqtt, true)
                if listener.tls.require_certificate
                    && (listener.tls.cafile.is_some() || listener.tls.capath.is_some()) =>
            {
                Ok((Protocol::SecureMqtt, Authentication::AwsX509))
            }
            (Some(authority), ListenerProtocol::Websockets, false)
                if !listener.tls.require_certificate
                    && parse_authority(authority)
                        .is_some_and(|a| a.host().eq_ignore_ascii_case(&self.domain_name)) =>
            {
                Ok((Protocol::MqttWss, Authentication::AwsSigv4))
            }
            _ => Err(
                "AWS IoT domain requires a registered-device MQTT listener or a SigV4 WSS listener with the exact domain host",
            ),
        }
    }

    fn binding(
        &self,
        listener: &ListenerConfig,
        region: &str,
        account: &str,
    ) -> Result<Binding, &'static str> {
        let (protocol, authentication) = self.role(listener)?;
        let binding = Binding {
            configuration_name: self.configuration_name.clone(),
            domain_name: self.domain_name.to_ascii_lowercase(),
            server_certificate_arn: self.server_certificate_arn.clone(),
            protocol,
            authentication,
            security_policy: self.security_policy.as_deref().unwrap_or(TLS_POLICY).into(),
        };
        binding.validate(region, account)?;
        Ok(binding)
    }

    /// Reload never changes installed roles. Reject non-equivalent TLS settings
    /// instead of activating a different mode under a previously bound ARN.
    pub fn permits_listener(&self, listener: &ListenerConfig) -> bool {
        self.role(listener).is_ok()
    }
}

pub(crate) fn domain_tls(tls: &TlsConfig) -> bool {
    tls.certfile.is_some()
        && tls.keyfile.is_some()
        && tls.version == TlsVersion::Tls13
        && tls.ciphers.is_none()
        && tls.ciphers_tls13.is_none()
        && !tls.disable_client_cert_date_checks
        && !tls.use_identity_as_username
        && !tls.use_subject_as_username
}

/// Validate and sort the immutable catalog once for unbound SNI lookups.
pub(crate) fn validate_catalog<'a>(
    bindings: &mut [Binding],
    default_authorities: impl IntoIterator<Item = &'a str>,
) -> Result<(), &'static str> {
    bindings.sort_unstable_by(|a, b| a.domain_name.cmp(&b.domain_name));
    for authority in default_authorities {
        let default = parse_authority(authority).ok_or("Invalid default AWS IoT authority")?;
        if reserved(Some(default.host()), bindings) {
            return Err("An AWS IoT domain cannot reuse the default endpoint hostname");
        }
    }
    let mut names = std::collections::BTreeSet::new();
    if bindings
        .windows(2)
        .any(|pair| pair[0].domain_name == pair[1].domain_name)
        || bindings
            .iter()
            .any(|binding| !names.insert(&binding.configuration_name))
    {
        return Err("AWS IoT domain configuration names and DNS hostnames must be unique");
    }
    Ok(())
}

/// Validate the actual leaf rustls will install, not a separately opened path.
pub(crate) fn validate_certificate(cert: &CertificateDer<'_>, domain: &str) -> Result<(), String> {
    let invalid = || {
        "Domain listener certificate must be valid now, allow server authentication, and cover the configured DNS name in SAN".into()
    };
    let name = ServerName::try_from(domain).map_err(|_| invalid())?;
    let parsed = ParsedCertificate::try_from(cert).map_err(|_| invalid())?;
    verify_server_name(&parsed, &name).map_err(|_| invalid())?;
    let (remaining, x509) = parse_x509_certificate(cert.as_ref()).map_err(|_| invalid())?;
    if !remaining.is_empty()
        || x509.is_ca()
        || !x509.validity().is_valid()
        || !x509
            .extended_key_usage()
            .ok()
            .flatten()
            .is_some_and(|usage| usage.value.server_auth)
    {
        return Err(invalid());
    }
    Ok(())
}

/// Admit only matching ClientHello SNI for a currently enabled, matching local
/// binding. No alternate TLS context or anonymous protocol is available.
pub(crate) async fn accept<S: AsyncRead + AsyncWrite + Unpin>(
    acceptor: &TlsAcceptor,
    binding: &Binding,
    broker: &Broker,
    stream: S,
) -> io::Result<TlsStream<S>> {
    let denied = || {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "AWS IoT domain is unavailable",
        )
    };
    let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
    if !start
        .client_hello()
        .server_name()
        .is_some_and(|host| dns_matches(host, &binding.domain_name))
        || !broker.iot_domain_enabled(binding)
    {
        return Err(denied());
    }
    let stream = start.into_stream(acceptor.config().clone()).await?;
    if !broker.iot_domain_enabled(binding) {
        return Err(denied());
    }
    Ok(stream)
}

/// `catalog` is the lowercase hostname-sorted slice prepared by `validate_catalog`.
pub(crate) fn reserved(sni: Option<&str>, catalog: &[Binding]) -> bool {
    sni.is_some_and(|name| {
        let name = name.strip_suffix('.').unwrap_or(name);
        catalog
            .binary_search_by(|binding| {
                binding
                    .domain_name
                    .bytes()
                    .cmp(name.bytes().map(|b| b.to_ascii_lowercase()))
            })
            .is_ok()
    })
}

fn dns_matches(host: &str, canonical: &str) -> bool {
    host.strip_suffix('.')
        .unwrap_or(host)
        .eq_ignore_ascii_case(canonical)
}

pub(crate) async fn accept_unbound<S: AsyncRead + AsyncWrite + Unpin>(
    acceptor: &TlsAcceptor,
    catalog: &[Binding],
    stream: S,
) -> io::Result<TlsStream<S>> {
    if catalog.is_empty() {
        return acceptor.accept(stream).await;
    }
    let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
    if reserved(start.client_hello().server_name(), catalog) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "AWS IoT domain is not served on this listener",
        ));
    }
    start.into_stream(acceptor.config().clone()).await
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileHttpsDomain {
    configuration_name: String,
    bind: SocketAddr,
    authority: String,
    server_certificate_arn: String,
    certfile: PathBuf,
    keyfile: PathBuf,
    security_policy: Option<String>,
}

pub(crate) struct HttpsDomain {
    binding: Binding,
    bind: SocketAddr,
    authority: String,
    acceptor: TlsAcceptor,
}

pub(crate) struct BoundHttpsDomain {
    pub(crate) binding: Binding,
    pub(crate) authority: String,
    pub(crate) acceptor: TlsAcceptor,
    pub(crate) listener: TcpListener,
}

impl HttpsDomain {
    pub(crate) fn load(
        file: FileHttpsDomain,
        directory: &Path,
        region: &str,
        account: &str,
    ) -> Result<Self, &'static str> {
        let authority =
            parse_authority(&file.authority).ok_or("Invalid AWS IoT HTTPS domain authority")?;
        if file.bind.port() == 0
            || file.certfile.as_os_str().is_empty()
            || file.keyfile.as_os_str().is_empty()
        {
            return Err("AWS IoT HTTPS domains require a nonzero bind port, certfile, and keyfile");
        }
        let binding = Binding {
            configuration_name: file.configuration_name,
            domain_name: authority.host().to_ascii_lowercase(),
            server_certificate_arn: file.server_certificate_arn,
            protocol: Protocol::Https,
            authentication: Authentication::AwsSigv4,
            security_policy: file.security_policy.as_deref().unwrap_or(TLS_POLICY).into(),
        };
        binding.validate(region, account)?;
        let tls = TlsConfig {
            certfile: Some(directory.join(file.certfile)),
            keyfile: Some(directory.join(file.keyfile)),
            version: TlsVersion::Tls13,
            ..TlsConfig::default()
        };
        let acceptor = tls::domain_acceptor(file.bind.port(), &tls, &binding)
            .map_err(|_| "Invalid AWS IoT HTTPS domain TLS certificate, key, or settings")?;
        Ok(Self {
            binding,
            bind: file.bind,
            authority: file.authority,
            acceptor,
        })
    }

    pub(crate) fn binding(&self) -> &Binding {
        &self.binding
    }

    pub(crate) async fn bind(self) -> Result<BoundHttpsDomain, ServerError> {
        let listener = TcpListener::bind(self.bind)
            .await
            .map_err(|source| ServerError::Bind {
                endpoint: self.bind.to_string(),
                source,
            })?;
        Ok(BoundHttpsDomain {
            binding: self.binding,
            authority: self.authority,
            acceptor: self.acceptor,
            listener,
        })
    }
}

#[cfg(test)]
mod tests;
