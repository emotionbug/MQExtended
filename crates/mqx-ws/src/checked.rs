use base64::{Engine, engine::general_purpose::STANDARD};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{
    WsError, WsOptions, WsStream,
    handshake::{is_token, upgrade_response},
};

type Header<'a> = (&'a str, &'a str);

/// Accept an authenticated HTTP/1.1 MQTT upgrade, without Mosquitto's
/// prefix/header parsing quirks. The callback receives the origin-form
/// request target and ordered header names and values exactly as sent.
/// No body or pipelined data is accepted before the upgrade.
pub async fn accept_checked<S, T>(
    mut stream: S,
    options: &WsOptions,
    authenticate: impl FnOnce(&str, &[(&str, &str)]) -> Option<T>,
) -> Result<(WsStream<S>, T), WsError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    const DENIED: &[u8] =
        b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
    let mut packet = vec![0; usize::from(options.packet_buffer_size).saturating_sub(1)];
    let mut used: usize = 0;
    let head = loop {
        if used == packet.len() {
            return Err(WsError::HeaderLimit);
        }
        let start = used.saturating_sub(3);
        let received = stream.read(&mut packet[used..]).await?;
        if received == 0 {
            return Err(WsError::Incomplete);
        }
        used += received;
        if let Some(end) = packet[start..used]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let end = start + end;
            if end + 4 != used {
                return Err(WsError::InvalidRequest);
            }
            break std::str::from_utf8(&packet[..end]).map_err(|_| WsError::InvalidRequest)?;
        }
    };
    let mut headers = [("", ""); 100];
    let (target, headers) = parse_request(head, &mut headers)?;
    let key = validate_upgrade(headers, options)?;
    let Some(identity) = authenticate(target, headers) else {
        drop(packet);
        stream.write_all(DENIED).await?;
        stream.flush().await?;
        return Err(WsError::Unauthorized);
    };
    let (response, len) = upgrade_response(key.as_bytes(), "mqtt");
    drop(packet);
    stream.write_all(&response[..len]).await?;
    stream.flush().await?;
    Ok((WsStream::new(stream), identity))
}

fn parse_request<'a, 'b>(
    head: &'a str,
    headers: &'b mut [Header<'a>],
) -> Result<(&'a str, &'b [Header<'a>]), WsError> {
    let mut lines = head.split("\r\n");
    let target = lines
        .next()
        .and_then(|line| line.strip_prefix("GET "))
        .and_then(|line| line.strip_suffix(" HTTP/1.1"))
        .filter(|target| {
            target.starts_with('/') && target.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
        })
        .ok_or(WsError::InvalidRequest)?;
    let mut count = 0;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(WsError::InvalidRequest)?;
        if name.is_empty()
            || !name.bytes().all(is_token)
            || value.bytes().any(|b| b.is_ascii_control() && b != b'\t')
        {
            return Err(WsError::InvalidRequest);
        }
        *headers.get_mut(count).ok_or(WsError::HeaderLimit)? = (name, value);
        count += 1;
    }
    Ok((target, &headers[..count]))
}

fn validate_upgrade<'a>(headers: &[Header<'a>], options: &WsOptions) -> Result<&'a str, WsError> {
    let header = |name: &str| {
        let mut values = headers
            .iter()
            .filter(|(candidate, _)| candidate.eq_ignore_ascii_case(name));
        let value = values.next().map(|&(_, value)| trim_ows(value));
        if values.next().is_some() {
            return Err(WsError::InvalidRequest);
        }
        Ok(value)
    };
    if header("Host")?.is_none_or(str::is_empty)
        || header("Transfer-Encoding")?.is_some()
        || header("Content-Length")?.is_some_and(|value| value != "0")
    {
        return Err(WsError::InvalidRequest);
    }
    let has_token = |value: Option<&str>, token: &str| {
        value.is_some_and(|value| {
            value
                .split(',')
                .any(|part| trim_ows(part).eq_ignore_ascii_case(token))
        })
    };
    if !has_token(header("Connection")?, "upgrade") || !has_token(header("Upgrade")?, "websocket") {
        return Err(WsError::MissingUpgrade);
    }
    if header("Sec-WebSocket-Version")? != Some("13") {
        return Err(WsError::Version);
    }
    if !header("Sec-WebSocket-Protocol")?
        .is_some_and(|value| value.split(',').any(|part| trim_ows(part) == "mqtt"))
    {
        return Err(WsError::Subprotocol);
    }
    if let Some(origin) = header("Origin")?
        && !options.origins.is_empty()
        && !options.origins.iter().any(|allowed| allowed == origin)
    {
        return Err(WsError::Origin);
    }
    header("Sec-WebSocket-Key")?
        .filter(|value| {
            value.len() == 24 && STANDARD.decode_slice(value, &mut [0; 18]).ok() == Some(16)
        })
        .ok_or(WsError::MissingUpgrade)
}

fn trim_ows(value: &str) -> &str {
    value.trim_matches([' ', '\t'])
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::duplex;

    const REQUEST: &str = concat!(
        "GET /mqtt?X-Amz-Signature=abc&token=%2b%2F HTTP/1.1\r\n",
        "hOSt:\t fixture.invalid:8443 \t\r\n",
        "Upgrade: websocket\r\n",
        "Connection: keep-alive, Upgrade\r\n",
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        "Sec-WebSocket-Version: 13\r\n",
        "Sec-WebSocket-Protocol: ignored, mqtt\r\n",
        "X-Wire:  a\t  b:c  \r\n",
        "\r\n",
    );

    #[tokio::test]
    async fn passes_original_target_and_ordered_headers_to_authenticator() {
        let (mut client, server) = duplex(1024);
        let options = WsOptions::default();
        let (accepted, reply) = tokio::join!(
            accept_checked(server, &options, |target, headers| {
                assert_eq!(target, "/mqtt?X-Amz-Signature=abc&token=%2b%2F");
                assert_eq!(
                    headers.first(),
                    Some(&("hOSt", "\t fixture.invalid:8443 \t"))
                );
                assert_eq!(headers.last(), Some(&("X-Wire", "  a\t  b:c  ")));
                Some("trusted-device")
            }),
            async {
                for chunk in REQUEST.as_bytes().chunks(7) {
                    client.write_all(chunk).await.unwrap();
                    tokio::task::yield_now().await;
                }
                let mut reply = Vec::new();
                while !reply.ends_with(b"\r\n\r\n") {
                    reply.push(client.read_u8().await.unwrap());
                }
                reply
            }
        );
        assert_eq!(accepted.unwrap().1, "trusted-device");
        assert!(reply.starts_with(b"HTTP/1.1 101 "));
    }

    #[tokio::test]
    async fn rejects_ambiguous_or_oversized_upgrade_before_authentication() {
        let regular = WsOptions::default();
        let limited = WsOptions {
            packet_buffer_size: 64,
            ..WsOptions::default()
        };
        for (request, options) in [
            (REQUEST.replace("GET ", "HEAD "), &regular),
            (REQUEST.replace("HTTP/1.1", "HTTP/1.0"), &regular),
            (
                REQUEST.replace("hOSt:", "Host: duplicate\r\nhOSt:"),
                &regular,
            ),
            (
                REQUEST.replace("Upgrade: websocket", "Upgrade: web"),
                &regular,
            ),
            (REQUEST.replace("X-Wire:", " X-Wire:"), &regular),
            (
                REQUEST.replace("X-Wire:", "Content-Length: 1\r\nX-Wire:"),
                &regular,
            ),
            (
                REQUEST.replace("X-Wire:", "Transfer-Encoding: chunked\r\nX-Wire:"),
                &regular,
            ),
            (format!("{REQUEST}pipelined"), &regular),
            (REQUEST.to_owned(), &limited),
        ] {
            let (mut client, server) = duplex(1024);
            client.write_all(request.as_bytes()).await.unwrap();
            client.shutdown().await.unwrap();
            assert!(
                accept_checked(server, options, |_, _| -> Option<()> {
                    panic!("malformed upgrade reached authentication");
                })
                .await
                .is_err()
            );
        }
    }
}
