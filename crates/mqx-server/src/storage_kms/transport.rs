use std::{borrow::Cow, env, io, pin::Pin, time::Duration};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use chrono::Utc;
use http_body_util::{BodyExt as _, Full};
use hyper::{
    Request,
    body::Body as _,
    client::conn::http1,
    http::{HeaderValue, Method, StatusCode, Uri, header},
};
use hyper_util::rt::TokioIo;
use mqx_atrest::DataKey;
use mqx_iot::sigv4::{self, Credential};
use openssl::{
    ssl::{SslConnector, SslMethod, SslVersion},
    x509::{X509, store::X509StoreBuilder},
};
use serde::{Deserialize, Serialize};
use tokio::{net::TcpStream, time::timeout};
use tokio_openssl::SslStream;
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    Config, Credentials, denied, deserialize_object,
    envelope::{EnvelopeDir, Record, read_ca},
};

const PURPOSE: &str = "mqextended-storage-at-rest-v1";
const CONTENT_TYPE: &str = "application/x-amz-json-1.1";
const GENERATE: &str = "TrentService.GenerateDataKey";
const DECRYPT: &str = "TrentService.Decrypt";
const ALGORITHM: &str = "SYMMETRIC_DEFAULT";
const ENVELOPE_VERSION: u8 = 1;
const MAX_CIPHERTEXT_BYTES: usize = 6 * 1024;
const MAX_RESPONSE_BYTES: usize = 16 * 1024;
const TIMEOUT: Duration = Duration::from_secs(10);

// The ARN and path are explicit metadata and also verified cryptographically by KMS.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    version: u8,
    #[serde(borrow)]
    key_arn: Cow<'a, str>,
    #[serde(borrow)]
    store: Cow<'a, str>,
    #[serde(borrow)]
    ciphertext_blob: Cow<'a, str>,
}

#[derive(Serialize)]
struct EncryptionContext<'a> {
    purpose: &'static str,
    store: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct KeyRequest<'a> {
    key_id: &'a str,
    encryption_context: EncryptionContext<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    key_spec: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    encryption_algorithm: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext_blob: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct KeyResponse<'a> {
    key_id: &'a str,
    plaintext: &'a str,
    // AWS GenerateDataKey does not return an algorithm; Decrypt does.
    #[serde(default, deserialize_with = "non_null_string")]
    encryption_algorithm: Option<&'a str>,
    ciphertext_blob: Option<&'a str>,
}

fn non_null_string<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<&'de str>, D::Error> {
    <&str>::deserialize(deserializer).map(Some)
}

impl Config {
    pub(super) async fn unlock_using(
        &self,
        create: bool,
        credentials: impl FnOnce() -> io::Result<SigningCredentials>,
    ) -> io::Result<DataKey> {
        let origin = self.checked_origin()?;
        let store = self.envelope_file.to_str().expect("validated store path");
        let dir = EnvelopeDir::open(&self.envelope_file)?;
        let client = |credentials| Client::new(self, origin, credentials);
        if let Some(record) = dir.read()? {
            let ciphertext = self.read_ciphertext(&record, store)?;
            return client(credentials()?)?
                .decrypt(&dir, &record, store, &ciphertext)
                .await;
        }
        if !create {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "KMS key envelope does not exist",
            ));
        }
        let client = client(credentials()?)?;

        let body = client
            .exchange(GENERATE, &client.request(store, None))
            .await?;
        let (key, ciphertext) = client.decode_response(&body, false)?;
        let blob =
            ciphertext.ok_or_else(|| denied("KMS generated key is missing its ciphertext"))?;
        check_ciphertext(blob)?;
        let bytes = serde_json::to_vec(&Envelope {
            version: ENVELOPE_VERSION,
            key_arn: self.key_arn.as_str().into(),
            store: store.into(),
            ciphertext_blob: blob.into(),
        })
        .map_err(|_| denied("cannot encode KMS key envelope"))?;
        drop(body);

        if let Some(record) = dir.publish(bytes)? {
            dir.confirm(&record)?;
            return Ok(key);
        }
        // Another provisioning process published first. A locally generated key
        // that lost the race is never used to unlock storage.
        drop(key);
        let record = dir
            .read()?
            .ok_or_else(|| denied("concurrent KMS envelope disappeared"))?;
        let ciphertext = self.read_ciphertext(&record, store)?;
        client.decrypt(&dir, &record, store, &ciphertext).await
    }

    fn read_ciphertext<'a>(&self, record: &'a Record, store: &str) -> io::Result<Cow<'a, str>> {
        let mut json = serde_json::Deserializer::from_slice(&record.bytes);
        let envelope: Envelope<'_> =
            deserialize_object(&mut json).map_err(|_| denied("invalid KMS key envelope"))?;
        json.end().map_err(|_| denied("invalid KMS key envelope"))?;
        if envelope.version != ENVELOPE_VERSION
            || envelope.key_arn != self.key_arn
            || envelope.store != store
        {
            return Err(denied(
                "KMS key envelope does not match this store and pinned key",
            ));
        }
        check_ciphertext(&envelope.ciphertext_blob)?;
        Ok(envelope.ciphertext_blob)
    }
}

pub(super) struct SigningCredentials(pub(super) Credential);

impl Drop for SigningCredentials {
    fn drop(&mut self) {
        self.0.access_key.zeroize();
        self.0.secret_key.zeroize();
        self.0.session_token.zeroize();
    }
}

impl Credentials {
    pub(super) fn load(&self) -> io::Result<SigningCredentials> {
        let mut access_key = credential_env(&self.access_key_id_env)?;
        let mut secret_key = credential_env(&self.secret_access_key_env)?;
        let mut session_token = self
            .session_token_env
            .as_deref()
            .map(credential_env)
            .transpose()?;
        Ok(SigningCredentials(Credential {
            access_key: std::mem::take(&mut *access_key),
            secret_key: std::mem::take(&mut *secret_key),
            session_token: session_token.as_deref_mut().map(std::mem::take),
        }))
    }
}

fn credential_env(name: &str) -> io::Result<Zeroizing<String>> {
    let raw = env::var_os(name)
        .ok_or_else(|| denied("KMS credential environment variable is missing"))?;
    let value = match String::from_utf8(raw.into_encoded_bytes()) {
        Ok(value) => Zeroizing::new(value),
        Err(error) => {
            let _bytes = Zeroizing::new(error.into_bytes());
            return Err(denied("KMS credential environment variable is not UTF-8"));
        }
    };
    if value.is_empty() || value.len() > 16 * 1024 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(denied("KMS credential environment variable is invalid"));
    }
    Ok(value)
}

struct Client<'a> {
    config: &'a Config,
    origin: Uri,
    tls: SslConnector,
    credentials: SigningCredentials,
}

impl<'a> Client<'a> {
    fn new(config: &'a Config, origin: Uri, credentials: SigningCredentials) -> io::Result<Self> {
        let tls_error = |_| denied("cannot initialize KMS TLS trust");
        let mut tls = SslConnector::builder(SslMethod::tls_client()).map_err(tls_error)?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))
            .map_err(tls_error)?;
        if let Some(path) = &config.ca_file {
            // Private CA selection replaces (never supplements) default roots.
            let bytes = read_ca(path)?;
            let certs = X509::stack_from_pem(&bytes).map_err(tls_error)?;
            if certs.is_empty() {
                return Err(denied("KMS CA file has no certificates"));
            }
            let mut store = X509StoreBuilder::new().map_err(tls_error)?;
            for certificate in certs {
                store.add_cert(certificate).map_err(tls_error)?;
            }
            tls.set_cert_store(store.build());
        }
        Ok(Self {
            config,
            origin,
            tls: tls.build(),
            credentials,
        })
    }

    async fn decrypt(
        &self,
        dir: &EnvelopeDir<'_>,
        record: &Record,
        store: &str,
        ciphertext: &str,
    ) -> io::Result<DataKey> {
        let body = self
            .exchange(DECRYPT, &self.request(store, Some(ciphertext)))
            .await?;
        let (key, _) = self.decode_response(&body, true)?;
        drop(body);
        dir.confirm(record)?;
        Ok(key)
    }

    fn request<'b>(&'b self, store: &'b str, ciphertext: Option<&'b str>) -> KeyRequest<'b> {
        KeyRequest {
            key_id: &self.config.key_arn,
            encryption_context: EncryptionContext {
                purpose: PURPOSE,
                store,
            },
            key_spec: ciphertext.is_none().then_some("AES_256"),
            encryption_algorithm: ciphertext.is_some().then_some(ALGORITHM),
            ciphertext_blob: ciphertext,
        }
    }

    fn decode_response<'b>(
        &self,
        body: &'b [u8],
        decrypt: bool,
    ) -> io::Result<(DataKey, Option<&'b str>)> {
        let mut json = serde_json::Deserializer::from_slice(body);
        let response: KeyResponse<'_> =
            deserialize_object(&mut json).map_err(|_| denied("invalid KMS key response"))?;
        json.end().map_err(|_| denied("invalid KMS key response"))?;
        if response.key_id != self.config.key_arn
            || (decrypt && response.encryption_algorithm.is_none())
            || response
                .encryption_algorithm
                .is_some_and(|algorithm| algorithm != ALGORITHM)
        {
            return Err(denied(
                "KMS returned the wrong key ARN or encryption algorithm",
            ));
        }
        let mut key = Zeroizing::new([0; 32]);
        let len = STANDARD
            .decode_slice(response.plaintext, &mut key[..])
            .map_err(|_| denied("invalid KMS plaintext key"))?;
        if len != key.len() {
            return Err(denied("KMS plaintext key is not 256 bits"));
        }
        Ok((DataKey::new(&key), response.ciphertext_blob))
    }

    async fn exchange(
        &self,
        target: &'static str,
        request: &KeyRequest<'_>,
    ) -> io::Result<Zeroizing<Vec<u8>>> {
        let body = serde_json::to_vec(request).map_err(|_| denied("cannot encode KMS request"))?;
        let authority = self.origin.authority().expect("validated authority");
        let mut outbound = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::HOST, authority.as_str())
            .header(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE))
            .header("x-amz-target", HeaderValue::from_static(target))
            .body(())
            .map_err(|_| denied("cannot build KMS request"))?;
        let uri = Uri::from_static("/");
        sigv4::sign(
            &Method::POST,
            &uri,
            outbound.headers_mut(),
            &body,
            &self.credentials.0,
            Utc::now(),
            &self.config.region,
            "kms",
        )
        .map_err(|_| denied("cannot sign KMS request"))?;
        let outbound = outbound.map(|()| Full::new(Bytes::from(body)));
        timeout(TIMEOUT, self.send(outbound))
            .await
            .map_err(|_| denied("KMS request timed out"))?
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> io::Result<Zeroizing<Vec<u8>>> {
        let authority = self.origin.authority().expect("validated authority");
        let host = authority.host().trim_matches(['[', ']']);
        let port = authority.port_u16().unwrap_or(443);
        let stream = TcpStream::connect((host, port))
            .await
            .map_err(|_| denied("cannot connect to configured KMS origin"))?;
        let ssl = self
            .tls
            .configure()
            .and_then(|config| config.into_ssl(host))
            .map_err(|_| denied("cannot configure KMS TLS server identity"))?;
        let mut tls =
            SslStream::new(ssl, stream).map_err(|_| denied("cannot initialize KMS TLS"))?;
        Pin::new(&mut tls)
            .connect()
            .await
            .map_err(|_| denied("KMS TLS verification or handshake failed"))?;
        let (mut sender, connection) = http1::Builder::new()
            .max_headers(64)
            .max_buf_size(32 * 1024)
            .handshake(TokioIo::new(tls))
            .await
            .map_err(|_| denied("cannot initialize KMS HTTP connection"))?;
        let read = async {
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| denied("KMS request failed"))?;
            // Never follow redirects or consume an untrusted server error body.
            if response.status() != StatusCode::OK
                || response.headers().contains_key(header::CONTENT_ENCODING)
            {
                return Err(denied(
                    "KMS rejected the request or returned an invalid response",
                ));
            }
            let mut incoming = response.into_body();
            let limit = incoming
                .size_hint()
                .upper()
                .unwrap_or(MAX_RESPONSE_BYTES as u64);
            if limit > MAX_RESPONSE_BYTES as u64 {
                return Err(denied("KMS response is too large"));
            }
            // Reserve before receiving secrets, so no reallocation leaves a copy.
            let mut bytes = Zeroizing::new(Vec::with_capacity(limit as usize));
            while let Some(frame) = incoming.frame().await {
                let data = frame
                    .map_err(|_| denied("KMS response is incomplete"))?
                    .into_data()
                    .map_err(|_| denied("unexpected KMS response trailers"))?;
                let fits = data.len() <= limit as usize - bytes.len();
                if fits {
                    bytes.extend_from_slice(&data);
                }
                // Hyper's stream buffer may share a frame. Clear it when we
                // have sole ownership; our assembly buffer is always cleared.
                if let Ok(mut unshared) = data.try_into_mut() {
                    unshared[..].zeroize();
                }
                if !fits {
                    return Err(denied("KMS response is too large"));
                }
            }
            Ok(bytes)
        };
        tokio::pin!(read);
        tokio::select! {
            biased;
            response = &mut read => response,
            _ = connection => read.await,
        }
    }
}

fn check_ciphertext(blob: &str) -> io::Result<()> {
    // Reject malformed or oversized base64 before a Decrypt or disk write.
    let mut bytes = [0; MAX_CIPHERTEXT_BYTES];
    match STANDARD.decode_slice(blob, &mut bytes) {
        Ok(1..) => Ok(()),
        _ => Err(denied("invalid KMS wrapped ciphertext")),
    }
}
