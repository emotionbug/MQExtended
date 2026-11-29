//! Native AWS IoT authorizer metadata and callback policy validation.
//! Only public metadata crosses the replicated control plane.

mod control;
mod protocol;

pub(super) use control::{Store, action, set_default_resource};
pub use protocol::{Callback, Event, Http, Mqtt, Policy, Tls, event, test_event};

use std::collections::BTreeMap;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::pkey::{Id, PKey};
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, RsaPublicKeyComponents};
use serde::{Deserialize, Serialize};

pub const NAME_FIELD: &str = "x-amz-customauthorizer-name";
pub const SIGNATURE_FIELD: &str = "x-amz-customauthorizer-signature";

/// AWS IoT Data Publish wire fields, shared by ingress and the broker fence.
pub const PUBLISH_QUERY_FIELDS: &[&str] = &[
    "qos",
    "retain",
    "messageExpiry",
    "contentType",
    "responseTopic",
];
pub const PUBLISH_HEADER_FIELDS: &[&str] = &[
    "x-amz-mqtt5-correlation-data",
    "x-amz-mqtt5-user-properties",
    "x-amz-mqtt5-payload-format-indicator",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    pub function_arn: String,
    pub revision: u64,
    pub incarnation: u64,
    pub token_key: Option<String>,
    pub signing_disabled: bool,
    pub cache_http: bool,
    keys: BTreeMap<String, SigningKey>,
}

impl Definition {
    /// Tokens are verified over the raw UTF-8 bytes after the transport decodes URL escaping.
    pub fn verify(&self, token: Option<&str>, signature: Option<&str>) -> Option<bool> {
        if token.is_some_and(|token| !(1..=6144).contains(&token.len())) {
            return None;
        }
        if self.signing_disabled {
            return Some(false);
        }
        let token = token?;
        let signature = signature.filter(|s| (1..=2560).contains(&s.len()))?;
        // The largest configured key has a 512-byte signature.
        let mut decoded = [0; 516];
        let size = STANDARD.decode_slice(signature, &mut decoded).ok()?;
        self.keys
            .values()
            .any(|key| {
                RsaPublicKeyComponents {
                    n: &key.modulus,
                    e: &key.exponent,
                }
                .verify(
                    &RSA_PKCS1_2048_8192_SHA256,
                    token.as_bytes(),
                    &decoded[..size],
                )
                .is_ok()
            })
            .then_some(true)
    }
}

pub fn resolve(
    store: &crate::Store,
    name: Option<&str>,
    region: &str,
    account: &str,
) -> Option<Definition> {
    store.accepts_namespace(region, account).then_some(())?;
    store.authorizers.active(name).cloned()
}

pub fn is_current(
    store: &crate::Store,
    name: &str,
    revision: u64,
    region: &str,
    account: &str,
) -> bool {
    store.accepts_namespace(region, account)
        && store
            .authorizers
            .active(Some(name))
            .is_some_and(|d| d.revision == revision)
}

pub fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_=,@-".contains(&b))
}

fn valid_key_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        && !lower.starts_with("x-amz-")
        && !lower.starts_with("sec-websocket-")
        && !lower.starts_with("x-forwarded-")
        && !PUBLISH_QUERY_FIELDS
            .iter()
            .any(|key| key.eq_ignore_ascii_case(name))
        && !matches!(
            lower.as_str(),
            "authorization"
                | "forwarded"
                | "host"
                | "cookie"
                | "proxy-authorization"
                | "connection"
                | "upgrade"
                | "content-length"
                | "content-type"
                | "transfer-encoding"
        )
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SigningKey {
    pem: String,
    modulus: Vec<u8>,
    exponent: Vec<u8>,
}

fn public_key(pem: String) -> Option<SigningKey> {
    if pem.len() > 5120 {
        return None;
    }
    let text = pem.trim_ascii();
    let body = text
        .strip_prefix("-----BEGIN PUBLIC KEY-----\n")
        .or_else(|| text.strip_prefix("-----BEGIN PUBLIC KEY-----\r\n"))?
        .strip_suffix("\n-----END PUBLIC KEY-----")?;
    let content: Vec<_> = body
        .bytes()
        .filter(|b| !matches!(b, b'\r' | b'\n'))
        .collect();
    let der = STANDARD.decode(content).ok()?;
    let key = PKey::public_key_from_der(&der).ok()?;
    if key.id() != Id::RSA
        || !(2048..=4096).contains(&key.bits())
        || key.public_key_to_der().ok()? != der
    {
        return None;
    }
    let rsa = key.rsa().ok()?;
    Some(SigningKey {
        pem,
        modulus: rsa.n().to_vec(),
        exponent: rsa.e().to_vec(),
    })
}

/// Return the region of a fully qualified Lambda function ARN. The function name
/// and optional qualifier cannot add a path segment to an Invoke request.
pub fn function_region(arn: &str) -> Option<&str> {
    let mut parts = arn.split(':');
    let valid_lambda_name = |value: &str, max: usize| {
        (1..=max).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    };
    (parts.next()? == "arn").then_some(())?;
    matches!(
        parts.next()?,
        "aws"
            | "aws-cn"
            | "aws-us-gov"
            | "aws-iso"
            | "aws-iso-b"
            | "aws-iso-e"
            | "aws-iso-f"
            | "aws-eusc"
    )
    .then_some(())?;
    (parts.next()? == "lambda").then_some(())?;
    let region = parts.next()?;
    ((1..=32).contains(&region.len())
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'))
    .then_some(())?;
    let account = parts.next()?;
    (account.len() == 12 && account.bytes().all(|b| b.is_ascii_digit())).then_some(())?;
    (parts.next()? == "function" && valid_lambda_name(parts.next()?, 64)).then_some(())?;
    if parts
        .next()
        .is_some_and(|qualifier| !valid_lambda_name(qualifier, 128) && qualifier != "$LATEST")
        || parts.next().is_some()
    {
        return None;
    }
    Some(region)
}

#[cfg(test)]
mod tests;
