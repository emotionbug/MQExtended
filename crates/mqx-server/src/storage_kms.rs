//! Operator-pinned AWS KMS envelope keys for broker storage.

use std::{
    fmt, io,
    marker::PhantomData,
    path::{Component, Path, PathBuf},
};

use hyper::http::Uri;
use mqx_atrest::DataKey;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod envelope;
#[cfg(all(
    test,
    any(target_os = "linux", target_os = "android", target_vendor = "apple")
))]
mod tests;
#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
mod transport;

/// Fixed KMS binding. Credentials are named here, never held in the config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub key_arn: String,
    region: String,
    origin: String,
    ca_file: Option<PathBuf>,
    pub envelope_file: PathBuf,
    credentials: Credentials,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigFields {
    key_arn: String,
    region: String,
    origin: String,
    #[serde(default, deserialize_with = "present")]
    ca_file: Option<PathBuf>,
    envelope_file: PathBuf,
    #[serde(deserialize_with = "deserialize_object")]
    credentials: Credentials,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Credentials {
    access_key_id_env: String,
    secret_access_key_env: String,
    #[serde(default, deserialize_with = "present")]
    session_token_env: Option<String>,
}

impl<'de> Deserialize<'de> for Config {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let fields: ConfigFields = deserialize_object(deserializer)?;
        Ok(Self {
            key_arn: fields.key_arn,
            region: fields.region,
            origin: fields.origin,
            ca_file: fields.ca_file,
            envelope_file: fields.envelope_file,
            credentials: fields.credentials,
        })
    }
}

// Omission selects the default; an explicit value must have the declared type.
fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

fn deserialize_object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<T, D::Error> {
    struct Object<T>(PhantomData<T>);

    impl<'de, T: Deserialize<'de>> Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a JSON object")
        }

        fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<T, A::Error> {
            T::deserialize(MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(PhantomData))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}

impl Config {
    /// Validate the static binding without accessing files, credentials, or the network.
    pub fn validate(&self) -> io::Result<()> {
        self.checked_origin().map(drop)
    }

    fn checked_origin(&self) -> io::Result<Uri> {
        if !valid_region(&self.region) || !valid_key_arn(&self.key_arn, &self.region) {
            return Err(invalid(
                "KMS requires an immutable key ARN in the configured region",
            ));
        }
        if !absolute_path(&self.envelope_file) {
            return Err(invalid(
                "KMS envelope_file must be a normalized absolute UTF-8 file path",
            ));
        }
        if self
            .ca_file
            .as_deref()
            .is_some_and(|path| !absolute_path(path))
        {
            return Err(invalid(
                "KMS ca_file must be a normalized absolute UTF-8 file path",
            ));
        }
        self.credentials.validate()?;
        fixed_origin(&self.origin).ok_or_else(|| {
            invalid("KMS origin must be a fixed HTTPS origin with no path, query, fragment, or user information")
        })
    }

    /// Unlock an existing wrapped data key, or provision one for a new store when allowed.
    #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
    pub async fn unlock(&self, create: bool) -> io::Result<DataKey> {
        self.unlock_using(create, || self.credentials.load()).await
    }

    /// Unlock requires descriptor-relative private access and atomic no-replace publication.
    #[cfg(not(any(target_os = "linux", target_os = "android", target_vendor = "apple")))]
    pub async fn unlock(&self, _create: bool) -> io::Result<DataKey> {
        self.validate()?;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "KMS storage envelopes are unsupported on this platform",
        ))
    }
}

impl Credentials {
    fn validate(&self) -> io::Result<()> {
        let access = self.access_key_id_env.as_str();
        let secret = self.secret_access_key_env.as_str();
        if !valid_env_name(access)
            || !valid_env_name(secret)
            || access == secret
            || self
                .session_token_env
                .as_deref()
                .is_some_and(|token| !valid_env_name(token) || token == access || token == secret)
        {
            return Err(invalid(
                "KMS credentials require distinct environment variable names",
            ));
        }
        Ok(())
    }
}

fn valid_env_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 128
        && bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn absolute_path(path: &Path) -> bool {
    let Some(raw) = path.to_str() else {
        return false;
    };
    if !path.is_absolute()
        || path.file_name().is_none()
        || raw.len() > 4096
        || raw.chars().any(char::is_control)
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return false;
    }
    // Component iteration strips repeated separators, embedded `.`, and trailing `/`.
    path.components().collect::<PathBuf>().as_os_str() == path.as_os_str()
}

fn valid_region(region: &str) -> bool {
    let Some((prefix, number)) = region.rsplit_once('-') else {
        return false;
    };
    region.len() <= 32
        && prefix.contains('-')
        && prefix.split('-').all(arn_word)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

fn arn_word(part: &str) -> bool {
    !part.is_empty()
        && part
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

fn valid_key_arn(arn: &str, region: &str) -> bool {
    let mut fields = arn.split(':');
    let [
        Some("arn"),
        Some(partition),
        Some("kms"),
        Some(arn_region),
        Some(account),
        Some(key),
    ] = std::array::from_fn(|_| fields.next())
    else {
        return false;
    };
    if fields.next().is_some()
        || partition.len() > 32
        || !(partition == "aws"
            || partition
                .strip_prefix("aws-")
                .is_some_and(|suffix| suffix.split('-').all(arn_word)))
        || arn_region != region
        || account.len() != 12
        || !account.bytes().all(|b| b.is_ascii_digit())
    {
        return false;
    }
    let Some(id) = key.strip_prefix("key/") else {
        return false;
    };
    let hex = |b: u8| b.is_ascii_digit() || matches!(b, b'a'..=b'f');
    if let Some(mrk) = id.strip_prefix("mrk-") {
        mrk.len() == 32 && mrk.bytes().all(hex)
    } else {
        id.len() == 36
            && id.bytes().enumerate().all(|(i, b)| {
                if matches!(i, 8 | 13 | 18 | 23) {
                    b == b'-'
                } else {
                    hex(b)
                }
            })
    }
}

fn fixed_origin(raw: &str) -> Option<Uri> {
    if raw.len() > 512 || !raw.starts_with("https://") || raw.contains(['?', '#', '@', '%', '\\']) {
        return None;
    }
    let uri: Uri = raw.parse().ok()?;
    let authority = uri.authority()?;
    let host = authority.host();
    let port = authority.as_str().strip_prefix(host)?;
    if uri.path() != "/" || (!port.is_empty() && port.strip_prefix(':')?.parse::<u16>().ok()? == 0)
    {
        return None;
    }
    if let Some(ip) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        ip.parse::<std::net::Ipv6Addr>().ok()?;
    } else if host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    Some(uri)
}
