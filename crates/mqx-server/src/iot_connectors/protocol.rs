use std::{fmt::Write, str};

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Method, Request, Uri,
    header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderValue},
    http::{
        request::Builder,
        uri::{Authority, Parts, PathAndQuery, Scheme},
    },
};
use mqx_iot::{destinations, sigv4::sign};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use serde::{Deserialize, Serialize, de::IgnoredAny};
use serde_json::Value;

use super::{
    DeliveryError,
    destination::{Binding, Resource, Selector, Service, valid_key},
    extended,
};

const UNRESERVED: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');
const S3_KEY_PATH: &AsciiSet = &UNRESERVED.remove(b'/');
const MIB: usize = 1024 * 1024;
const OCTETS: &str = "application/octet-stream";
const JSON: &str = "application/json";

#[derive(Clone, Copy, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum CannedAcl {
    Private,
    PublicRead,
    PublicReadWrite,
    AuthenticatedRead,
    AwsExecRead,
    BucketOwnerRead,
    BucketOwnerFullControl,
}

impl CannedAcl {
    fn header(self) -> HeaderValue {
        HeaderValue::from_static(match self {
            Self::Private => "private",
            Self::PublicRead => "public-read",
            Self::PublicReadWrite => "public-read-write",
            Self::AuthenticatedRead => "authenticated-read",
            Self::AwsExecRead => "aws-exec-read",
            Self::BucketOwnerRead => "bucket-owner-read",
            Self::BucketOwnerFullControl => "bucket-owner-full-control",
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(super) enum MessageFormat {
    Raw,
    Json,
}

pub(super) enum Action {
    Base(BaseAction),
    Extended(mqx_iot::rule_actions::Action),
}

impl Action {
    pub(super) fn decode(value: Value) -> Result<Self, DeliveryError> {
        let name = value
            .as_object()
            .filter(|map| map.len() == 1)
            .and_then(|map| map.keys().next())
            .ok_or(DeliveryError::Action)?;
        if matches!(name.as_str(), "s3" | "sqs" | "sns" | "lambda" | "http") {
            return serde_json::from_value(value)
                .map(Self::Base)
                .map_err(|_| DeliveryError::Action);
        }
        let action: mqx_iot::rule_actions::Action =
            serde_json::from_value(value).map_err(|_| DeliveryError::Action)?;
        action.validate().map_err(|_| DeliveryError::Action)?;
        Ok(Self::Extended(action))
    }

    pub(super) fn selector(&self) -> Selector<'_> {
        match self {
            Self::Base(action) => action.selector(),
            Self::Extended(action) => {
                let (kind, role, resource, secondary) = action.destination();
                (Service::Extended(kind), Some(role), resource, secondary)
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub(super) enum BaseAction {
    S3 {
        role_arn: String,
        bucket_name: String,
        key: String,
        #[serde(rename = "cannedAcl")]
        canned_acl: Option<CannedAcl>,
    },
    Sqs {
        role_arn: String,
        queue_url: String,
        #[serde(default)]
        use_base64: bool,
    },
    Sns {
        role_arn: String,
        target_arn: String,
        message_format: Option<MessageFormat>,
    },
    Lambda {
        function_arn: String,
    },
    Http {
        url: String,
        #[serde(rename = "confirmationUrl")]
        confirmation_url: Option<String>,
        #[serde(default)]
        enable_batching: bool,
    },
}

impl BaseAction {
    pub(super) fn selector(&self) -> Selector<'_> {
        match self {
            Self::S3 {
                role_arn,
                bucket_name,
                ..
            } => (Service::S3, Some(role_arn), bucket_name, None),
            Self::Sqs {
                role_arn,
                queue_url,
                ..
            } => (Service::Sqs, Some(role_arn), queue_url, None),
            Self::Sns {
                role_arn,
                target_arn,
                ..
            } => (Service::Sns, Some(role_arn), target_arn, None),
            Self::Lambda { function_arn } => (Service::Lambda, None, function_arn, None),
            Self::Http { url, .. } => (Service::Http, None, url, None),
        }
    }
}

pub(super) fn request(
    binding: &Binding,
    action: Action,
    payload: Vec<u8>,
    processed_at_ms: i64,
) -> Result<Request<Full<Bytes>>, DeliveryError> {
    let action = match action {
        Action::Base(action) => action,
        Action::Extended(action) => {
            return extended::request(binding, action, payload, processed_at_ms);
        }
    };
    let mut builder = Request::builder();
    let (method, target, body, content_type) = match (action, &binding.resource) {
        (
            BaseAction::S3 {
                key, canned_acl, ..
            },
            Resource::Bucket {
                bucket,
                account,
                key_prefix,
                allowed_canned_acls,
                ..
            },
        ) => {
            if !valid_key(&key) || !key.starts_with(key_prefix.as_str()) {
                return Err(DeliveryError::NotApproved);
            }
            if let Some(acl) = canned_acl {
                if !allowed_canned_acls.contains(&acl) {
                    return Err(DeliveryError::NotApproved);
                }
                builder = builder.header("x-amz-acl", acl.header());
            }
            builder = builder.header("x-amz-expected-bucket-owner", account.as_str());
            let target = path(format!(
                "/{bucket}/{}",
                utf8_percent_encode(&key, S3_KEY_PATH)
            ))?;
            (Method::PUT, target, payload, OCTETS)
        }
        (BaseAction::Sqs { use_base64, .. }, Resource::Queue { queue_url, .. }) => {
            builder = builder
                .header("x-amz-target", "AmazonSQS.SendMessage")
                .header("x-amzn-query-mode", "true");
            (
                Method::POST,
                PathAndQuery::from_static("/"),
                sqs(queue_url, &payload, use_base64)?,
                "application/x-amz-json-1.0",
            )
        }
        (BaseAction::Sns { message_format, .. }, Resource::Topic { topic_arn, .. }) => (
            Method::POST,
            PathAndQuery::from_static("/"),
            sns(topic_arn, &payload, message_format)?,
            "application/x-www-form-urlencoded; charset=utf-8",
        ),
        (BaseAction::Lambda { .. }, Resource::Function { function_arn }) => {
            if payload.len() > MIB || !is_json(&payload) {
                return Err(DeliveryError::Payload);
            }
            builder = builder.header("x-amz-invocation-type", "Event");
            let target = path(format!(
                "/2015-03-31/functions/{}/invocations",
                utf8_percent_encode(function_arn, UNRESERVED),
            ))?;
            (Method::POST, target, payload, JSON)
        }
        (
            BaseAction::Http {
                enable_batching,
                confirmation_url,
                ..
            },
            Resource::Webhook { url, target },
        ) => {
            if enable_batching
                || confirmation_url.as_deref().is_some_and(|confirmation| {
                    !destinations::confirmation_uri(confirmation)
                        .is_some_and(|base| destinations::within_scope(url, &base))
                })
            {
                return Err(DeliveryError::Action);
            }
            let content_type = if is_json(&payload) { JSON } else { OCTETS };
            (Method::POST, target.clone(), payload, content_type)
        }
        _ => return Err(DeliveryError::NotApproved),
    };
    finish(
        binding,
        &binding.authority,
        builder,
        method,
        target,
        body,
        content_type,
    )
}

pub(super) fn finish(
    binding: &Binding,
    authority: &Authority,
    builder: Builder,
    method: Method,
    target: PathAndQuery,
    body: Vec<u8>,
    content_type: &'static str,
) -> Result<Request<Full<Bytes>>, DeliveryError> {
    let uri = Uri::from(target);
    let (mut parts, body) = builder
        .method(method)
        .uri(uri)
        .header(HOST, authority.as_str())
        .header(CONTENT_TYPE, content_type)
        .body(body)
        .map_err(|_| DeliveryError::Action)?
        .into_parts();
    if let Some(signing) = &binding.signing {
        // Sign the same path and Host that the origin-form HTTP exchange uses.
        let mut absolute: Parts = parts.uri.clone().into_parts();
        absolute.scheme = Some(Scheme::HTTPS);
        absolute.authority = Some(authority.clone());
        let absolute = Uri::from_parts(absolute).map_err(|_| DeliveryError::Signing)?;
        sign(
            &parts.method,
            &absolute,
            &mut parts.headers,
            &body,
            &signing.credential,
            chrono::Utc::now(),
            &signing.region,
            binding.selector().0.name(),
        )
        .map_err(|_| DeliveryError::Signing)?;
    }
    parts
        .headers
        .insert(CONTENT_LENGTH, HeaderValue::from(body.len()));
    parts
        .headers
        .insert(CONNECTION, HeaderValue::from_static("close"));
    Ok(Request::from_parts(parts, Full::new(Bytes::from(body))))
}

pub(super) fn path(s: String) -> Result<PathAndQuery, DeliveryError> {
    PathAndQuery::try_from(s).map_err(|_| DeliveryError::Action)
}

pub(super) fn is_json(payload: &[u8]) -> bool {
    str::from_utf8(payload).is_ok() && serde_json::from_slice::<IgnoredAny>(payload).is_ok()
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct SendMessage<'a> {
    queue_url: &'a str,
    message_body: &'a str,
}

fn sqs(queue_url: &str, payload: &[u8], use_base64: bool) -> Result<Vec<u8>, DeliveryError> {
    let encoded;
    let message_body: &str = if use_base64 {
        if payload.len().div_ceil(3) * 4 > MIB {
            return Err(DeliveryError::Payload);
        }
        encoded = STANDARD.encode(payload);
        &encoded
    } else {
        let text = str::from_utf8(payload).map_err(|_| DeliveryError::Payload)?;
        if !text.chars().all(|c| {
            matches!(c,
                '\u{9}' | '\u{a}' | '\u{d}' | '\u{20}'..='\u{d7ff}' | '\u{e000}'..='\u{fffd}'
                    | '\u{10000}'..='\u{10ffff}'
            )
        }) {
            return Err(DeliveryError::Payload);
        }
        text
    };
    if message_body.is_empty() || message_body.len() > MIB {
        return Err(DeliveryError::Payload);
    }
    let mut body = Vec::with_capacity(queue_url.len() + message_body.len() + 32);
    serde_json::to_writer(
        &mut body,
        &SendMessage {
            queue_url,
            message_body,
        },
    )
    .map_err(|_| DeliveryError::Payload)?;
    Ok(body)
}

#[derive(Deserialize)]
struct StructuredMessage<'a> {
    #[serde(rename = "default", borrow)]
    _default_message: std::borrow::Cow<'a, str>,
}

fn sns(
    topic_arn: &str,
    payload: &[u8],
    format: Option<MessageFormat>,
) -> Result<Vec<u8>, DeliveryError> {
    if payload.is_empty() || payload.len() > 256 * 1024 {
        return Err(DeliveryError::Payload);
    }
    let message = str::from_utf8(payload).map_err(|_| DeliveryError::Payload)?;
    let mut body = String::with_capacity(payload.len() + topic_arn.len() + 64);
    body.push_str("Action=Publish&Version=2010-03-31");
    if matches!(format, Some(MessageFormat::Json)) {
        serde_json::from_str::<StructuredMessage<'_>>(message)
            .map_err(|_| DeliveryError::Payload)?;
        body.push_str("&MessageStructure=json");
    }
    write!(
        body,
        "&TopicArn={}&Message={}",
        utf8_percent_encode(topic_arn, UNRESERVED),
        utf8_percent_encode(message, UNRESERVED),
    )
    .expect("writing to a String cannot fail");
    Ok(body.into_bytes())
}
