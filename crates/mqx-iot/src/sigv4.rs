//! AWS Signature Version 4, with raw HTTP request targets as input.

use std::borrow::Cow;
use std::fmt::{self, Write};

use chrono::{DateTime, NaiveDateTime, TimeDelta, Utc};
use http::header::{AUTHORIZATION, DATE, HOST, HeaderName, HeaderValue};
use http::uri::Authority;
use http::{HeaderMap, Method, Uri};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use ring::{digest, hmac};
use zeroize::Zeroizing;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
const TERMINATOR: &str = "aws4_request";
const AMZ_DATE: &str = "x-amz-date";
const AMZ_TOKEN: &str = "x-amz-security-token";
const AMZ_HASH: &str = "x-amz-content-sha256";
const UNSIGNED_PAYLOAD: &str = "UNSIGNED-PAYLOAD";
const TIMESTAMP: &str = "%Y%m%dT%H%M%SZ";
const CLOCK_SKEW: TimeDelta = TimeDelta::minutes(5);
const MAX_QUERY_EXPIRY: i64 = 7 * 24 * 60 * 60;
const QUERY_ENCODE: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');
const PATH_ENCODE: &AsciiSet = &QUERY_ENCODE.remove(b'/');

#[derive(Clone)]
pub struct Credential {
    pub access_key: String,
    pub secret_key: String,
    pub session_token: Option<String>,
}

impl fmt::Debug for Credential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credential").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    MissingAuthorization,
    AmbiguousAuthorization,
    MalformedAuthorization,
    UnsupportedAlgorithm,
    InvalidCredential,
    ScopeMismatch,
    InvalidTimestamp,
    RequestInFuture,
    Expired,
    InvalidExpiry,
    InvalidTarget,
    InvalidHost,
    InvalidSignedHeaders,
    InvalidToken,
    UnsupportedPayload,
    PayloadMismatch,
    SignatureMismatch,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::MissingAuthorization => "missing SigV4 authorization",
            Self::AmbiguousAuthorization => "multiple or conflicting SigV4 authorization fields",
            Self::MalformedAuthorization => "malformed SigV4 authorization",
            Self::UnsupportedAlgorithm => "unsupported SigV4 algorithm",
            Self::InvalidCredential => "invalid SigV4 credential",
            Self::ScopeMismatch => "SigV4 credential scope does not match the request",
            Self::InvalidTimestamp => "invalid SigV4 timestamp",
            Self::RequestInFuture => "SigV4 timestamp is too far in the future",
            Self::Expired => "SigV4 request has expired",
            Self::InvalidExpiry => "invalid SigV4 presigning expiry",
            Self::InvalidTarget => "invalid SigV4 request target",
            Self::InvalidHost => "missing, invalid, or conflicting SigV4 host",
            Self::InvalidSignedHeaders => "missing or invalid SigV4 signed headers",
            Self::InvalidToken => "invalid SigV4 session token",
            Self::UnsupportedPayload => "unsupported SigV4 payload mode",
            Self::PayloadMismatch => "SigV4 payload hash does not match the body",
            Self::SignatureMismatch => "SigV4 signature does not match the request",
        })
    }
}

impl std::error::Error for Error {}

/// Extracts the untrusted access key ID for lookup. Authenticate with [`verify`]
/// before using the credential or processing the request.
pub fn access_key(uri: &Uri, headers: &HeaderMap) -> Result<String, Error> {
    let auth = authorization(uri, headers)?;
    Ok(Scope::parse(&auth.credential)?.access_key.to_owned())
}

/// Extracts the untrusted access key ID and signing service, in that order.
/// Select only a configured route and pass its expected scope to [`verify`].
pub fn signing_scope(uri: &Uri, headers: &HeaderMap) -> Result<(String, String), Error> {
    let auth = authorization(uri, headers)?;
    let scope = Scope::parse(&auth.credential)?;
    Ok((scope.access_key.to_owned(), scope.service.to_owned()))
}

/// Verifies header or query SigV4 using the exact region and signing service
/// selected by the caller. The body must be the byte sequence sent by the signer.
#[allow(clippy::too_many_arguments)]
pub fn verify(
    method: &Method,
    uri: &Uri,
    headers: &HeaderMap,
    body: &[u8],
    credential: &Credential,
    now: DateTime<Utc>,
    region: &str,
    service: &str,
) -> Result<(), Error> {
    let auth = authorization(uri, headers)?;
    let scope = Scope::parse(&auth.credential)?;
    if scope.access_key != credential.access_key || credential.secret_key.is_empty() {
        return Err(Error::InvalidCredential);
    }
    if scope.region != region || scope.service != service {
        return Err(Error::ScopeMismatch);
    }
    let path = canonical_path(uri, service)?;
    let iot_websocket = auth.presigned
        && service == "iotdevicegateway"
        && method == Method::GET
        && uri.path() == "/mqtt";
    let date = auth.date.as_ref();
    let signed_at = parse_date(date)?;
    if scope.date != &date[..8] {
        return Err(Error::ScopeMismatch);
    }
    check_expiry(signed_at, now, &auth, iot_websocket)?;

    let signature = decode_hash(&auth.signature).ok_or(Error::MalformedAuthorization)?;
    let host = request_host(uri, headers)?;
    let signed_headers = auth.signed_headers.as_ref();
    validate_signed_headers(headers, signed_headers, auth.presigned, service)?;
    let key = signing_key(credential, scope.date, region, service);
    check_token(
        &key,
        credential.session_token.as_deref(),
        auth.token.as_deref(),
    )?;

    let supplied_hash = header(headers, AMZ_HASH)?;
    let s3_unsigned_read = auth.presigned
        && service == "s3"
        && (method == Method::GET || method == Method::HEAD)
        && body.is_empty();
    let payload_hash = sha256_hex(body);
    let payload = match supplied_hash {
        None if s3_unsigned_read => UNSIGNED_PAYLOAD,
        None => hex_text(&payload_hash),
        Some(UNSIGNED_PAYLOAD) if s3_unsigned_read => UNSIGNED_PAYLOAD,
        Some(value) if !valid_hash(value) => return Err(Error::UnsupportedPayload),
        Some(value) if value != hex_text(&payload_hash) => return Err(Error::PayloadMismatch),
        Some(value) => value,
    };
    if iot_websocket && !body.is_empty() {
        return Err(Error::UnsupportedPayload);
    }

    let query = CanonicalQuery::new(uri)?;
    let verify_signature = |omit_token| -> Result<bool, Error> {
        let mut request = CanonicalRequest::new(method, &path);
        query.append(&mut request.digest, omit_token);
        let hash = request.finish(headers, host, signed_headers, payload)?;
        let string = string_to_sign(date, scope.value, &hash);
        Ok(hmac::verify(&key, string.as_bytes(), &signature).is_ok())
    };
    // AWS IoT Device SDKs add the session token after signing the /mqtt URL.
    // Only this transport can omit it, and only after checking it above.
    if (iot_websocket && auth.token.is_some() && verify_signature(true)?)
        || verify_signature(false)?
    {
        return Ok(());
    }
    Err(Error::SignatureMismatch)
}

/// Adds the headers for a SigV4-signed request. An absolute URI supplies Host
/// when absent. Pass the wire URI (percent-encoded once) and the wire body.
/// A retry replaces the previous signing headers.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &Method,
    uri: &Uri,
    headers: &mut HeaderMap,
    body: &[u8],
    credential: &Credential,
    now: DateTime<Utc>,
    region: &str,
    service: &str,
) -> Result<(), Error> {
    if !valid_access_key(&credential.access_key) || credential.secret_key.is_empty() {
        return Err(Error::InvalidCredential);
    }
    if !valid_scope_part(region) || !valid_scope_part(service) {
        return Err(Error::ScopeMismatch);
    }
    if QueryAuth::parse(uri)?.present() {
        return Err(Error::AmbiguousAuthorization);
    }
    let path = canonical_path(uri, service)?;
    let query = CanonicalQuery::new(uri)?;
    let host = request_host(uri, headers)?;
    let add_host = if headers.contains_key(HOST) {
        None
    } else {
        Some(HeaderValue::from_str(host).map_err(|_| Error::InvalidHost)?)
    };
    let date = now.format(TIMESTAMP).to_string();
    parse_date(&date)?;
    let token = credential
        .session_token
        .as_deref()
        .map(|value| {
            if !valid_token(value) {
                return Err(Error::InvalidToken);
            }
            let mut header = HeaderValue::from_str(value).map_err(|_| Error::InvalidToken)?;
            header.set_sensitive(true);
            Ok(header)
        })
        .transpose()?;
    reject_streaming(headers)?;
    if headers.contains_key("x-amz-region-set") {
        return Err(Error::UnsupportedAlgorithm);
    }
    if header(headers, AMZ_HASH)?.is_some_and(|value| !valid_hash(value)) {
        return Err(Error::UnsupportedPayload);
    }
    let payload = sha256_hex(body);
    let payload = hex_text(&payload);

    if let Some(host) = add_host {
        headers.insert(HOST, host);
    }
    headers.insert(
        AMZ_DATE,
        HeaderValue::from_str(&date).expect("validated timestamp"),
    );
    headers.remove(AMZ_TOKEN);
    if let Some(token) = token {
        headers.insert(AMZ_TOKEN, token);
    }
    if service == "s3" || headers.contains_key(AMZ_HASH) {
        headers.insert(
            AMZ_HASH,
            HeaderValue::from_str(payload).expect("SHA256 hex"),
        );
    }
    let mut names: Vec<&str> = headers
        .keys()
        .map(HeaderName::as_str)
        .filter(|name| {
            !matches!(
                *name,
                "authorization"
                    | "connection"
                    | "expect"
                    | "keep-alive"
                    | "proxy-authenticate"
                    | "proxy-authorization"
                    | "sec-websocket-key"
                    | "sec-websocket-protocol"
                    | "sec-websocket-version"
                    | "te"
                    | "trailer"
                    | "transfer-encoding"
                    | "upgrade"
                    | "user-agent"
                    | "x-amz-user-agent"
                    | "x-amzn-trace-id"
            )
        })
        .collect();
    names.sort_unstable();
    let signed_headers = names.join(";");
    let mut request = CanonicalRequest::new(method, &path);
    query.append(&mut request.digest, false);
    let host = header(headers, HOST.as_str())?.expect("validated Host or populated from URI");
    let hash = request.finish(headers, host, &signed_headers, payload)?;
    let day = &date[..8];
    let scope = format!("{day}/{region}/{service}/{TERMINATOR}");
    let key = signing_key(credential, day, region, service);
    let signature = hmac::sign(&key, string_to_sign(&date, &scope, &hash).as_bytes());
    let mut encoded = [0; 64];
    hex::encode_to_slice(signature.as_ref(), &mut encoded).expect("SHA256 hex length");
    let mut authorization = HeaderValue::try_from(format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={}",
        credential.access_key,
        hex_text(&encoded),
    ))
    .map_err(|_| Error::MalformedAuthorization)?;
    authorization.set_sensitive(true);
    headers.insert(AUTHORIZATION, authorization);
    Ok(())
}

struct Authorization<'a> {
    credential: Cow<'a, str>,
    signed_headers: Cow<'a, str>,
    signature: Cow<'a, str>,
    date: Cow<'a, str>,
    token: Option<Cow<'a, str>>,
    expires: Option<Cow<'a, str>>,
    presigned: bool,
}

fn authorization<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Result<Authorization<'a>, Error> {
    let query = QueryAuth::parse(uri)?;
    let raw = header(headers, AUTHORIZATION.as_str())?;
    let date = header(headers, AMZ_DATE)?;
    let token = header(headers, AMZ_TOKEN)?;
    if query.present() {
        if raw.is_some() || date.is_some() || token.is_some() {
            return Err(Error::AmbiguousAuthorization);
        }
        return query.into_authorization();
    }
    let raw = raw.ok_or(Error::MissingAuthorization)?;
    let (scheme, fields) = raw.split_once(' ').ok_or(Error::MalformedAuthorization)?;
    if scheme != ALGORITHM {
        return Err(Error::UnsupportedAlgorithm);
    }
    let mut credential = None;
    let mut signed_headers = None;
    let mut signature = None;
    for field in fields.split(',') {
        let (name, value) = field
            .trim_ascii()
            .split_once('=')
            .ok_or(Error::MalformedAuthorization)?;
        let slot = match name {
            "Credential" => &mut credential,
            "SignedHeaders" => &mut signed_headers,
            "Signature" => &mut signature,
            _ => return Err(Error::MalformedAuthorization),
        };
        if slot.replace(Cow::Borrowed(value)).is_some() {
            return Err(Error::AmbiguousAuthorization);
        }
    }
    let date = match date {
        Some(date) => Cow::Borrowed(date),
        None => {
            let date = header(headers, DATE.as_str())?.ok_or(Error::InvalidTimestamp)?;
            let date = DateTime::parse_from_rfc2822(date).map_err(|_| Error::InvalidTimestamp)?;
            Cow::Owned(date.with_timezone(&Utc).format(TIMESTAMP).to_string())
        }
    };
    Ok(Authorization {
        credential: credential.ok_or(Error::MalformedAuthorization)?,
        signed_headers: signed_headers.ok_or(Error::MalformedAuthorization)?,
        signature: signature.ok_or(Error::MalformedAuthorization)?,
        date,
        token: token.map(Cow::Borrowed),
        expires: None,
        presigned: false,
    })
}

const QUERY_ALGORITHM: &str = "X-Amz-Algorithm";
const QUERY_CREDENTIAL: &str = "X-Amz-Credential";
const QUERY_DATE: &str = "X-Amz-Date";
const QUERY_SIGNED: &str = "X-Amz-SignedHeaders";
const QUERY_SIGNATURE: &str = "X-Amz-Signature";
const QUERY_EXPIRES: &str = "X-Amz-Expires";
const QUERY_TOKEN: &str = "X-Amz-Security-Token";

#[derive(Default)]
struct QueryAuth<'a> {
    algorithm: Option<Cow<'a, str>>,
    credential: Option<Cow<'a, str>>,
    date: Option<Cow<'a, str>>,
    signed_headers: Option<Cow<'a, str>>,
    signature: Option<Cow<'a, str>>,
    expires: Option<Cow<'a, str>>,
    token: Option<Cow<'a, str>>,
}

impl<'a> QueryAuth<'a> {
    fn parse(uri: &'a Uri) -> Result<Self, Error> {
        let mut auth = Self::default();
        for (name, value) in query_pairs(uri) {
            let name = decoded_query_component(name)?;
            let slot = match std::str::from_utf8(&name).ok() {
                Some(QUERY_ALGORITHM) => &mut auth.algorithm,
                Some(QUERY_CREDENTIAL) => &mut auth.credential,
                Some(QUERY_DATE) => &mut auth.date,
                Some(QUERY_SIGNED) => &mut auth.signed_headers,
                Some(QUERY_SIGNATURE) => &mut auth.signature,
                Some(QUERY_EXPIRES) => &mut auth.expires,
                Some(QUERY_TOKEN) => &mut auth.token,
                _ if name.eq_ignore_ascii_case(b"X-Amz-Region-Set") => {
                    return Err(Error::UnsupportedAlgorithm);
                }
                _ if name.eq_ignore_ascii_case(b"X-Amz-Content-Sha256") => {
                    return Err(Error::UnsupportedPayload);
                }
                _ if [
                    QUERY_ALGORITHM,
                    QUERY_CREDENTIAL,
                    QUERY_DATE,
                    QUERY_SIGNED,
                    QUERY_SIGNATURE,
                    QUERY_EXPIRES,
                    QUERY_TOKEN,
                ]
                .iter()
                .any(|field| name.eq_ignore_ascii_case(field.as_bytes())) =>
                {
                    return Err(Error::MalformedAuthorization);
                }
                _ => continue,
            };
            let value = match decoded_query_component(value)? {
                Cow::Borrowed(bytes) => Cow::Borrowed(
                    std::str::from_utf8(bytes).map_err(|_| Error::MalformedAuthorization)?,
                ),
                Cow::Owned(bytes) => {
                    Cow::Owned(String::from_utf8(bytes).map_err(|_| Error::MalformedAuthorization)?)
                }
            };
            if slot.replace(value).is_some() {
                return Err(Error::AmbiguousAuthorization);
            }
        }
        Ok(auth)
    }

    fn present(&self) -> bool {
        self.algorithm.is_some()
            || self.credential.is_some()
            || self.date.is_some()
            || self.signed_headers.is_some()
            || self.signature.is_some()
            || self.expires.is_some()
            || self.token.is_some()
    }

    fn into_authorization(self) -> Result<Authorization<'a>, Error> {
        let algorithm = self.algorithm.ok_or(Error::MalformedAuthorization)?;
        if algorithm != ALGORITHM {
            return Err(Error::UnsupportedAlgorithm);
        }
        Ok(Authorization {
            credential: self.credential.ok_or(Error::MalformedAuthorization)?,
            signed_headers: self.signed_headers.ok_or(Error::MalformedAuthorization)?,
            signature: self.signature.ok_or(Error::MalformedAuthorization)?,
            date: self.date.ok_or(Error::InvalidTimestamp)?,
            token: self.token,
            expires: self.expires,
            presigned: true,
        })
    }
}

struct Scope<'a> {
    access_key: &'a str,
    date: &'a str,
    region: &'a str,
    service: &'a str,
    value: &'a str,
}

impl<'a> Scope<'a> {
    fn parse(credential: &'a str) -> Result<Self, Error> {
        let (access_key, value) = credential
            .split_once('/')
            .ok_or(Error::MalformedAuthorization)?;
        let mut parts = value.splitn(4, '/');
        let (Some(date), Some(region), Some(service), Some(TERMINATOR)) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::MalformedAuthorization);
        };
        if !valid_access_key(access_key) || !valid_scope_part(region) || !valid_scope_part(service)
        {
            return Err(Error::MalformedAuthorization);
        }
        Ok(Self {
            access_key,
            date,
            region,
            service,
            value,
        })
    }
}

fn valid_access_key(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn valid_scope_part(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse_date(value: &str) -> Result<DateTime<Utc>, Error> {
    let bytes = value.as_bytes();
    if bytes.len() != 16
        || bytes[8] != b'T'
        || bytes[15] != b'Z'
        || !bytes[..8]
            .iter()
            .chain(&bytes[9..15])
            .all(u8::is_ascii_digit)
        || &bytes[13..15] == b"60"
    {
        return Err(Error::InvalidTimestamp);
    }
    NaiveDateTime::parse_from_str(value, TIMESTAMP)
        .map(|date| date.and_utc())
        .map_err(|_| Error::InvalidTimestamp)
}

fn check_expiry(
    timestamp: DateTime<Utc>,
    now: DateTime<Utc>,
    auth: &Authorization<'_>,
    iot_websocket: bool,
) -> Result<(), Error> {
    let max_age = match auth.expires.as_deref() {
        Some(value) => {
            let seconds = value.parse::<i64>().map_err(|_| Error::InvalidExpiry)?;
            if !value.bytes().all(|b| b.is_ascii_digit())
                || !(1..=MAX_QUERY_EXPIRY).contains(&seconds)
            {
                return Err(Error::InvalidExpiry);
            }
            TimeDelta::seconds(seconds)
        }
        None if !auth.presigned || iot_websocket => CLOCK_SKEW,
        None => return Err(Error::InvalidExpiry),
    };
    let age = now.signed_duration_since(timestamp);
    if age < -CLOCK_SKEW {
        return Err(Error::RequestInFuture);
    }
    if age > max_age {
        return Err(Error::Expired);
    }
    Ok(())
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Error> {
    let values = headers.get_all(name);
    let mut values = values.iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::AmbiguousAuthorization);
    }
    let value = std::str::from_utf8(value.as_bytes()).map_err(|_| Error::MalformedAuthorization)?;
    Ok(Some(value.trim_ascii()))
}

fn request_host<'a>(uri: &'a Uri, headers: &'a HeaderMap) -> Result<&'a str, Error> {
    let wire_host = header(headers, HOST.as_str()).map_err(|_| Error::InvalidHost)?;
    let uri_authority = uri.authority();
    if let Some(authority) = uri_authority {
        validate_authority(authority)?;
    }
    let Some(value) = wire_host else {
        return uri_authority
            .map(Authority::as_str)
            .ok_or(Error::InvalidHost);
    };
    let host = value.parse::<Authority>().map_err(|_| Error::InvalidHost)?;
    validate_authority(&host)?;
    if let Some(target) = uri_authority {
        let default_port = match uri.scheme_str() {
            Some("http" | "ws") => Some(80),
            Some("https" | "wss") => Some(443),
            _ => None,
        };
        if !host.host().eq_ignore_ascii_case(target.host())
            || host.port_u16().or(default_port) != target.port_u16().or(default_port)
        {
            return Err(Error::InvalidHost);
        }
    }
    Ok(value)
}

fn validate_authority(authority: &Authority) -> Result<(), Error> {
    let value = authority.as_str();
    if value.contains(['@', ','])
        || authority.host().is_empty()
        || value.len() != authority.host().len() && authority.port_u16().is_none()
    {
        return Err(Error::InvalidHost);
    }
    Ok(())
}

fn validate_signed_headers(
    headers: &HeaderMap,
    signed: &str,
    presigned: bool,
    service: &str,
) -> Result<(), Error> {
    let date = if headers.contains_key(AMZ_DATE) {
        AMZ_DATE
    } else {
        "date"
    };
    let required = |name: &str| {
        (name.starts_with("x-amz-") || name == "x-amzn-principal")
            && name != "x-amz-user-agent"
            && !(service == "s3" && name == AMZ_HASH)
    };
    let mut previous = "";
    let mut has_host = false;
    let mut has_date = presigned;
    let mut signed_required = 0;
    for name in signed.split(';') {
        if name <= previous
            || name == AUTHORIZATION.as_str()
            || name.bytes().any(|b| b.is_ascii_uppercase())
        {
            return Err(Error::InvalidSignedHeaders);
        }
        previous = name;
        has_host |= name == HOST.as_str();
        has_date |= name == date;
        signed_required += usize::from(required(name) && headers.contains_key(name));
    }
    if !has_host || !has_date {
        return Err(Error::InvalidSignedHeaders);
    }
    reject_streaming(headers)?;
    if headers.contains_key("x-amz-region-set") {
        return Err(Error::UnsupportedAlgorithm);
    }
    let required_count = headers
        .keys()
        .filter(|name| required(name.as_str()))
        .count();
    if signed_required != required_count {
        return Err(Error::InvalidSignedHeaders);
    }
    Ok(())
}

fn reject_streaming(headers: &HeaderMap) -> Result<(), Error> {
    if headers.contains_key("x-amz-trailer")
        || headers.contains_key("x-amz-decoded-content-length")
        || headers.get_all("content-encoding").iter().any(|encoding| {
            encoding
                .as_bytes()
                .split(|b| *b == b',')
                .any(|value| value.trim_ascii().eq_ignore_ascii_case(b"aws-chunked"))
        })
    {
        return Err(Error::UnsupportedPayload);
    }
    Ok(())
}

fn valid_token(value: &str) -> bool {
    !value.is_empty() && value.bytes().all(|b| b.is_ascii_graphic())
}

fn check_token(
    key: &hmac::Key,
    expected: Option<&str>,
    received: Option<&str>,
) -> Result<(), Error> {
    match (expected, received) {
        (None, None) => Ok(()),
        (Some(expected), Some(received)) if valid_token(expected) && valid_token(received) => {
            let expected = hmac::sign(key, expected.as_bytes());
            hmac::verify(key, received.as_bytes(), expected.as_ref())
                .map_err(|_| Error::InvalidToken)
        }
        _ => Err(Error::InvalidToken),
    }
}

fn query_pairs(uri: &Uri) -> impl Iterator<Item = (&str, &str)> {
    uri.query()
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| pair.split_once('=').unwrap_or((pair, "")))
}

fn validate_escapes(value: &str) -> Result<(), Error> {
    if value.match_indices('%').any(|(i, _)| {
        !value
            .as_bytes()
            .get(i + 1..i + 3)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
    }) {
        return Err(Error::InvalidTarget);
    }
    Ok(())
}

fn decoded_query_component(raw: &str) -> Result<Cow<'_, [u8]>, Error> {
    validate_escapes(raw)?;
    // A bare '+' can mean a literal plus or a form-encoded space. AWS's
    // query encoding uses %2B and %20, so neither interpretation is needed.
    if raw.contains('+') {
        return Err(Error::InvalidTarget);
    }
    Ok(percent_decode_str(raw).into())
}

fn encoded_query_component(raw: &str) -> Result<Cow<'_, str>, Error> {
    match decoded_query_component(raw)? {
        Cow::Borrowed(value) => Ok(percent_encoding::percent_encode(value, QUERY_ENCODE).into()),
        Cow::Owned(value) => Ok(Cow::Owned(
            percent_encoding::percent_encode(&value, QUERY_ENCODE).to_string(),
        )),
    }
}

struct CanonicalQuery<'a>(Vec<(Cow<'a, str>, Cow<'a, str>)>);

impl<'a> CanonicalQuery<'a> {
    fn new(uri: &'a Uri) -> Result<Self, Error> {
        let mut pairs = Vec::new();
        for (name, value) in query_pairs(uri) {
            let name = encoded_query_component(name)?;
            let value = encoded_query_component(value)?;
            if name != QUERY_SIGNATURE {
                pairs.push((name, value));
            }
        }
        pairs.sort_unstable();
        Ok(Self(pairs))
    }

    fn append(&self, digest: &mut digest::Context, omit_token: bool) {
        let mut first = true;
        for (name, value) in &self.0 {
            if omit_token && name == QUERY_TOKEN {
                continue;
            }
            if !first {
                digest.update(b"&");
            }
            first = false;
            digest.update(name.as_bytes());
            digest.update(b"=");
            digest.update(value.as_bytes());
        }
        digest.update(b"\n");
    }
}

fn canonical_path<'a>(uri: &'a Uri, service: &str) -> Result<Cow<'a, str>, Error> {
    let path = uri.path();
    if path.is_empty() && uri.scheme().is_some() {
        return Ok(Cow::Borrowed("/"));
    }
    if !path.starts_with('/') {
        return Err(Error::InvalidTarget);
    }
    validate_escapes(path)?;
    // S3 treats the wire path as an object key, preserving adjacent slashes
    // and dot segments and not encoding an already-encoded path again.
    if service == "s3" {
        return Ok(Cow::Borrowed(path));
    }
    if !path.contains("//") && path.split('/').all(|part| part != "." && part != "..") {
        return Ok(utf8_percent_encode(path, PATH_ENCODE).into());
    }
    let mut normalized = String::with_capacity(path.len());
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => normalized.truncate(normalized.rfind('/').unwrap_or(0)),
            _ => {
                normalized.push('/');
                write!(normalized, "{}", utf8_percent_encode(part, PATH_ENCODE))
                    .expect("write to String");
            }
        }
    }
    if normalized.is_empty() || path.ends_with('/') {
        normalized.push('/');
    }
    Ok(Cow::Owned(normalized))
}

struct CanonicalRequest {
    digest: digest::Context,
}

impl CanonicalRequest {
    fn new(method: &Method, path: &str) -> Self {
        let mut digest = digest::Context::new(&digest::SHA256);
        digest.update(method.as_str().as_bytes());
        digest.update(b"\n");
        digest.update(path.as_bytes());
        digest.update(b"\n");
        Self { digest }
    }

    fn finish(
        mut self,
        headers: &HeaderMap,
        host: &str,
        signed: &str,
        payload: &str,
    ) -> Result<[u8; 64], Error> {
        // Verify validated the list; sign constructs it from sorted unique header names.
        for name in signed.split(';') {
            self.digest.update(name.as_bytes());
            self.digest.update(b":");
            if name == HOST.as_str() {
                self.digest.update(host.as_bytes());
            } else {
                let values = headers.get_all(name);
                let mut values = values.iter();
                let first = values.next().ok_or(Error::InvalidSignedHeaders)?;
                append_header(&mut self.digest, first);
                for value in values {
                    self.digest.update(b",");
                    append_header(&mut self.digest, value);
                }
            }
            self.digest.update(b"\n");
        }
        self.digest.update(b"\n");
        self.digest.update(signed.as_bytes());
        self.digest.update(b"\n");
        self.digest.update(payload.as_bytes());
        Ok(encode_digest(self.digest.finish()))
    }
}

fn append_header(digest: &mut digest::Context, value: &HeaderValue) {
    let value = value.as_bytes().trim_ascii();
    if !value.contains(&b'\t') && !value.windows(2).any(|pair| pair == b"  ") {
        digest.update(value);
        return;
    }
    let mut words = value
        .split(|b| matches!(b, b' ' | b'\t'))
        .filter(|word| !word.is_empty());
    if let Some(word) = words.next() {
        digest.update(word);
        for word in words {
            digest.update(b" ");
            digest.update(word);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> [u8; 64] {
    encode_digest(digest::digest(&digest::SHA256, bytes))
}

fn encode_digest(digest: digest::Digest) -> [u8; 64] {
    let mut output = [0; 64];
    hex::encode_to_slice(digest.as_ref(), &mut output).expect("SHA256 hex length");
    output
}

fn hex_text(bytes: &[u8; 64]) -> &str {
    std::str::from_utf8(bytes).expect("ASCII hex")
}

fn decode_hash(value: &str) -> Option<[u8; 32]> {
    let mut bytes = [0; 32];
    hex::decode_to_slice(value, &mut bytes).ok()?;
    Some(bytes)
}

fn valid_hash(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn string_to_sign(date: &str, scope: &str, canonical_hash: &[u8; 64]) -> String {
    format!("{ALGORITHM}\n{date}\n{scope}\n{}", hex_text(canonical_hash))
}

fn signing_key(credential: &Credential, date: &str, region: &str, service: &str) -> hmac::Key {
    let secret = credential.secret_key.as_bytes();
    let mut key = if secret.len() <= 60 {
        let mut root = Zeroizing::new([0; 64]);
        root[..4].copy_from_slice(b"AWS4");
        root[4..4 + secret.len()].copy_from_slice(secret);
        hmac::Key::new(hmac::HMAC_SHA256, &root[..4 + secret.len()])
    } else {
        // HMAC hashes keys longer than the SHA-256 block size before use.
        let mut hash = digest::Context::new(&digest::SHA256);
        hash.update(b"AWS4");
        hash.update(secret);
        hmac::Key::new(hmac::HMAC_SHA256, hash.finish().as_ref())
    };
    for part in [date, region, service, TERMINATOR] {
        let tag = hmac::sign(&key, part.as_bytes());
        key = hmac::Key::new(hmac::HMAC_SHA256, tag.as_ref());
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    const REGION: &str = "us-east-1";
    const VANILLA_AUTH: &str = "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31";
    const VANILLA_QUERY: &str = "/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIDEXAMPLE%2F20150830%2Fus-east-1%2Fservice%2Faws4_request&X-Amz-Date=20150830T123600Z&X-Amz-SignedHeaders=host&X-Amz-Expires=3600&X-Amz-Signature=e93c787ed7f371d5c6b165c1b38ede9550f4dce4144713e844b25b7192d3865d";
    const WSS_QUERY: &str = concat!(
        "/mqtt?X-Amz-Algorithm=AWS4-HMAC-SHA256",
        "&X-Amz-Credential=AKIDEXAMPLE%2F20150830%2Fus-east-1%2Fiotdevicegateway%2Faws4_request",
        "&X-Amz-Date=20150830T123600Z&X-Amz-SignedHeaders=host",
        "&X-Amz-Signature=9aa17792b1329adb7ca5325dc1e779b2f5c87bc7566db688598a840081feca5e",
    );

    fn example_key() -> Credential {
        Credential {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        }
    }

    fn example_time() -> DateTime<Utc> {
        parse_date("20150830T123600Z").unwrap()
    }

    fn example_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, HeaderValue::from_static("example.amazonaws.com"));
        headers
    }

    #[test]
    fn signed_header_coverage_requires_each_distinct_aws_header() {
        let mut headers = example_headers();
        headers.insert(AMZ_DATE, HeaderValue::from_static("20150830T123600Z"));
        headers.append("x-amz-meta-sensor", HeaderValue::from_static("1"));
        headers.append("x-amz-meta-sensor", HeaderValue::from_static("2"));
        headers.insert("x-amzn-principal", HeaderValue::from_static("sensor"));
        headers.insert("x-amz-user-agent", HeaderValue::from_static("sdk"));
        let full = "host;x-amz-date;x-amz-meta-sensor;x-amzn-principal";
        assert_eq!(
            validate_signed_headers(&headers, full, false, "iot"),
            Ok(())
        );
        for incomplete in [
            "host;x-amz-date;x-amz-meta-sensor",
            "host;x-amz-date;x-amz-meta-sensor;x-amz-meta-sensor",
            "host;x-amz-date;x-amzn-principal;x-amz-meta-sensor",
            "host;x-amz-date;x-amz-meta-other;x-amz-meta-sensor",
        ] {
            assert_eq!(
                validate_signed_headers(&headers, incomplete, false, "iot"),
                Err(Error::InvalidSignedHeaders),
            );
        }
    }

    #[test]
    fn aws_c_auth_header_vectors() {
        // AWS CRT suite: get-vanilla, get-relative-relative-normalized,
        // get-vanilla-query-order-encoded, and get-header-key-duplicate.
        let credential = example_key();
        let now = example_time();
        for (target, expected) in [
            ("/", VANILLA_AUTH),
            ("/example1/example2/../..", VANILLA_AUTH),
            (
                "/?Param-3=Value3&Param=Value2&%E1%88%B4=Value1",
                "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=371d3713e185cc334048618a97f809c9ffe339c62934c032af5a0e595648fcac",
            ),
        ] {
            let uri = target.parse().unwrap();
            let mut headers = example_headers();
            sign(
                &Method::GET,
                &uri,
                &mut headers,
                b"",
                &credential,
                now,
                REGION,
                "service",
            )
            .unwrap();
            assert_eq!(headers[AUTHORIZATION], expected);
            assert_eq!(
                verify(
                    &Method::GET,
                    &uri,
                    &headers,
                    b"",
                    &credential,
                    now,
                    REGION,
                    "service"
                ),
                Ok(())
            );
        }

        let uri = Uri::from_static("/");
        let mut headers = example_headers();
        for value in [" value2  ", "value2", "value1"] {
            headers.append("my-header1", HeaderValue::from_static(value));
        }
        sign(
            &Method::GET,
            &uri,
            &mut headers,
            b"",
            &credential,
            now,
            REGION,
            "service",
        )
        .unwrap();
        let signature = "c9d5ea9f3f72853aea855b47ea873832890dbdd183b4468f858259531a5138ea";
        assert!(
            headers[AUTHORIZATION]
                .to_str()
                .unwrap()
                .ends_with(signature)
        );
        headers.insert(
            "my-header1",
            HeaderValue::from_static("value1,value2,value2"),
        );
        assert_eq!(
            verify(
                &Method::GET,
                &uri,
                &headers,
                b"",
                &credential,
                now,
                REGION,
                "service"
            ),
            Err(Error::SignatureMismatch)
        );
    }

    #[test]
    fn aws_c_auth_presigning_vector() {
        let uri = Uri::from_static(VANILLA_QUERY);
        let headers = example_headers();
        let credential = example_key();
        let now = example_time();
        assert_eq!(access_key(&uri, &headers).as_deref(), Ok("AKIDEXAMPLE"));
        assert_eq!(
            signing_scope(&uri, &headers),
            Ok(("AKIDEXAMPLE".into(), "service".into()))
        );
        let check = |target: &Uri, headers: &HeaderMap, at| {
            verify(
                &Method::GET,
                target,
                headers,
                b"",
                &credential,
                at,
                REGION,
                "service",
            )
        };
        assert_eq!(
            check(&uri, &headers, now + TimeDelta::seconds(3599)),
            Ok(())
        );
        assert_eq!(
            check(&uri, &headers, now + TimeDelta::seconds(3601)),
            Err(Error::Expired)
        );
        assert_eq!(
            check(&uri, &headers, now - TimeDelta::seconds(301)),
            Err(Error::RequestInFuture)
        );
        let no_expiry = VANILLA_QUERY
            .replace("&X-Amz-Expires=3600", "")
            .parse()
            .unwrap();
        assert_eq!(check(&no_expiry, &headers, now), Err(Error::InvalidExpiry));
        let too_long = VANILLA_QUERY
            .replace("Expires=3600", "Expires=604801")
            .parse()
            .unwrap();
        assert_eq!(check(&too_long, &headers, now), Err(Error::InvalidExpiry));
        let duplicate = format!("{VANILLA_QUERY}&X%2DAmz-Expires=3600")
            .parse()
            .unwrap();
        assert_eq!(
            check(&duplicate, &headers, now),
            Err(Error::AmbiguousAuthorization)
        );
        let mut mixed = headers;
        mixed.insert(AUTHORIZATION, HeaderValue::from_static(VANILLA_AUTH));
        assert_eq!(check(&uri, &mixed, now), Err(Error::AmbiguousAuthorization));
    }

    #[test]
    fn aws_iot_device_sdk_presigned_websocket() {
        // Device SDK canonical query has no expiry and does not sign the STS token.
        // The verifier accepts it only as the configured token, never as a substitute.
        let headers = example_headers();
        let uri = Uri::from_static(WSS_QUERY);
        let with_token: Uri = format!("{WSS_QUERY}&X-Amz-Security-Token=test%2BToken%2F%3D")
            .parse()
            .unwrap();
        let altered: Uri = format!("{WSS_QUERY}&X-Amz-Security-Token=other")
            .parse()
            .unwrap();
        let now = example_time();
        let mut credential = example_key();
        let check = |uri: &Uri, credential: &Credential, at| {
            verify(
                &Method::GET,
                uri,
                &headers,
                b"",
                credential,
                at,
                REGION,
                "iotdevicegateway",
            )
        };
        assert_eq!(check(&uri, &credential, now), Ok(()));
        assert_eq!(
            check(&with_token, &credential, now),
            Err(Error::InvalidToken)
        );
        credential.session_token = Some("test+Token/=".into());
        assert_eq!(check(&with_token, &credential, now), Ok(()));
        assert_eq!(
            check(&with_token, &credential, now + TimeDelta::seconds(301)),
            Err(Error::Expired)
        );
        assert_eq!(check(&altered, &credential, now), Err(Error::InvalidToken));
        assert_eq!(check(&uri, &credential, now), Err(Error::InvalidToken));
        assert_eq!(
            verify(
                &Method::GET,
                &with_token,
                &headers,
                b"body",
                &credential,
                now,
                REGION,
                "iotdevicegateway"
            ),
            Err(Error::UnsupportedPayload),
        );
        assert_eq!(
            verify(
                &Method::GET,
                &with_token,
                &headers,
                b"",
                &credential,
                now,
                REGION,
                "iotdata"
            ),
            Err(Error::ScopeMismatch),
        );
    }

    #[test]
    fn aws_iot_http_signs_wire_target_and_binary_body() {
        let uri = Uri::from_static(
            "https://example.amazonaws.com/topics/my%2Ftopic%2Bname?x=%2f&x=%20&x=%2B&a",
        );
        let body = b"\x00\xffMQTT";
        let credential = example_key();
        let now = example_time();
        let mut headers = HeaderMap::new();
        headers.insert(
            "content-type",
            HeaderValue::from_static("application/octet-stream"),
        );
        sign(
            &Method::POST,
            &uri,
            &mut headers,
            body,
            &credential,
            now,
            REGION,
            "iotdata",
        )
        .unwrap();
        assert_eq!(headers[HOST], "example.amazonaws.com");
        assert!(headers[AUTHORIZATION].is_sensitive());
        let signature = "538aa061d4173236e4b012242c76119e0474eb6247783dfcdf3d84244787b137";
        assert!(
            headers[AUTHORIZATION]
                .to_str()
                .unwrap()
                .ends_with(signature)
        );
        let equivalent = Uri::from_static("/topics/my%2Ftopic%2Bname?a=&x=%2B&x=%20&x=%2F");
        let wrong_path = Uri::from_static("/topics/another?a=&x=%2B&x=%20&x=%2F");
        let wrong_host = Uri::from_static(
            "https://other.example.com/topics/my%2Ftopic%2Bname?a=&x=%2B&x=%20&x=%2F",
        );
        let check = |uri: &Uri, headers: &HeaderMap, body: &[u8], when, region| {
            verify(
                &Method::POST,
                uri,
                headers,
                body,
                &credential,
                when,
                region,
                "iotdata",
            )
        };
        assert_eq!(check(&equivalent, &headers, body, now, REGION), Ok(()));
        assert_eq!(
            check(&wrong_path, &headers, body, now, REGION),
            Err(Error::SignatureMismatch)
        );
        assert_eq!(
            check(&wrong_host, &headers, body, now, REGION),
            Err(Error::InvalidHost)
        );
        assert_eq!(
            check(&uri, &headers, b"changed", now, REGION),
            Err(Error::SignatureMismatch)
        );
        assert_eq!(
            check(&uri, &headers, body, now, "us-west-2"),
            Err(Error::ScopeMismatch)
        );
        assert_eq!(
            check(&uri, &headers, body, now + TimeDelta::seconds(301), REGION),
            Err(Error::Expired)
        );
        for name in ["x-amzn-principal", "x-amz-mqtt5-correlation-data"] {
            let mut injected = headers.clone();
            injected.insert(name, HeaderValue::from_static("unsigned"));
            assert_eq!(
                check(&uri, &injected, body, now, REGION),
                Err(Error::InvalidSignedHeaders)
            );
        }
    }

    #[test]
    fn sts_header_and_payload_checks_fail_closed() {
        let uri = Uri::from_static("/things/item");
        let body = b"{}";
        let now = example_time();
        let mut credential = example_key();
        credential.session_token = Some("test+Token/=".into());
        let mut headers = example_headers();
        headers.insert(
            AMZ_HASH,
            HeaderValue::from_str(hex_text(&sha256_hex(body))).unwrap(),
        );
        sign(
            &Method::POST,
            &uri,
            &mut headers,
            body,
            &credential,
            now,
            REGION,
            "iot",
        )
        .unwrap();
        assert!(headers[AMZ_TOKEN].is_sensitive());
        assert_eq!(format!("{credential:?}"), "Credential { .. }");
        let check = |headers: &HeaderMap, body: &[u8]| {
            verify(
                &Method::POST,
                &uri,
                headers,
                body,
                &credential,
                now,
                REGION,
                "iot",
            )
        };
        assert_eq!(check(&headers, body), Ok(()));
        assert_eq!(check(&headers, b"[]"), Err(Error::PayloadMismatch));
        let mut stream = headers.clone();
        stream.insert(
            AMZ_HASH,
            HeaderValue::from_static("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        );
        assert_eq!(check(&stream, body), Err(Error::UnsupportedPayload));
        headers.insert(AMZ_TOKEN, HeaderValue::from_static("wrong-token"));
        assert_eq!(check(&headers, body), Err(Error::InvalidToken));
    }

    #[test]
    fn s3_documentation_header_example() {
        // The S3 documentation key uses '/', not '+' as in the AWS CRT suite.
        let credential = Credential {
            access_key: "AKIAIOSFODNN7EXAMPLE".into(),
            secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            session_token: None,
        };
        let uri = Uri::from_static("https://examplebucket.s3.amazonaws.com/test.txt");
        let now = parse_date("20130524T000000Z").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("range", HeaderValue::from_static("bytes=0-9"));
        sign(
            &Method::GET,
            &uri,
            &mut headers,
            b"",
            &credential,
            now,
            REGION,
            "s3",
        )
        .unwrap();
        let signature = "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";
        assert!(
            headers[AUTHORIZATION]
                .to_str()
                .unwrap()
                .ends_with(signature)
        );
        assert_eq!(
            verify(
                &Method::GET,
                &uri,
                &headers,
                b"",
                &credential,
                now,
                REGION,
                "s3"
            ),
            Ok(())
        );
        let key = Uri::from_static("/folder//../key%2Fpart");
        let presigned = Uri::from_static(concat!(
            "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host",
            "&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404",
        ));
        assert_eq!(
            verify(
                &Method::GET,
                &presigned,
                &HeaderMap::new(),
                b"",
                &credential,
                now,
                REGION,
                "s3"
            ),
            Ok(()),
        );
        assert_eq!(
            verify(
                &Method::GET,
                &presigned,
                &HeaderMap::new(),
                b"unsigned",
                &credential,
                now,
                REGION,
                "s3"
            ),
            Err(Error::SignatureMismatch),
        );
        assert_eq!(
            canonical_path(&key, "s3").as_deref(),
            Ok("/folder//../key%2Fpart")
        );
        assert_eq!(canonical_path(&key, "iot").as_deref(), Ok("/key%252Fpart"));
    }
}
