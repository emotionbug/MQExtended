use std::time::Duration;

use mqx_broker::Broker;

use crate::{CertIdentity, IotEndpoint, IotWebsocketAuth, ListenerConfig, ServerError, TlsConfig};

pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub(crate) struct IotWebsocket {
    auth: IotWebsocketAuth,
    authority: String,
}

impl IotWebsocket {
    pub(crate) fn for_listener(
        listener: &ListenerConfig,
        endpoint: Option<&IotEndpoint>,
    ) -> Result<Option<Self>, ServerError> {
        let Some(authority) = &listener.aws_iot_websocket else {
            return Ok(None);
        };
        let invalid = |message: &str| ServerError::Tls {
            port: listener.port,
            message: message.into(),
        };
        if listener.protocol != crate::ListenerProtocol::Websockets
            || listener.port == 0
            || listener.unix_socket_path.is_some()
            || listener.enable_proxy_protocol.is_some()
            || listener.use_username_as_clientid
            || listener.mount_point.is_some()
            || !Self::can_use_tls(&listener.tls)
            || crate::iot_endpoint::parse_authority(authority).is_none()
        {
            return Err(invalid(
                "AWS IoT WebSocket requires a valid authority and a dedicated TLS WebSocket listener",
            ));
        }
        let endpoint =
            endpoint.ok_or_else(|| invalid("AWS IoT WebSocket requires an AWS IoT endpoint"))?;
        Ok(Some(Self {
            auth: endpoint.websocket_authenticator(),
            authority: authority.clone(),
        }))
    }

    pub(crate) fn can_use_tls(tls: &TlsConfig) -> bool {
        tls.certfile.is_some()
            && tls.keyfile.is_some()
            && !tls.require_certificate
            && !tls.aws_iot_certificate
            && !tls.use_identity_as_username
            && !tls.use_subject_as_username
    }

    pub(crate) fn authenticate(
        &self,
        broker: &Broker,
        target: &str,
        headers: &[(&str, &str)],
    ) -> Option<CertIdentity> {
        let target = self.auth.authenticate(target, headers, &self.authority)?;
        broker
            .iot_device_active(&target)
            .then_some(CertIdentity::IotDevice { target })
    }
}

#[cfg(test)]
pub(crate) mod tests;
