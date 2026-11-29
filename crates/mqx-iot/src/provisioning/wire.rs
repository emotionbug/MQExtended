use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};

use super::{MAX_PAYLOAD, Response, Result, internal, invalid, valid_name};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Json,
    Cbor,
}

impl Format {
    fn parse(s: &str) -> Option<Self> {
        match s {
            "json" => Some(Self::Json),
            "cbor" => Some(Self::Cbor),
            _ => None,
        }
    }

    pub(super) fn decode<T: DeserializeOwned>(self, bytes: &[u8]) -> Result<T> {
        let malformed = || invalid("Malformed fleet provisioning payload");
        match self {
            Self::Json => serde_json::from_slice(bytes).map_err(|_| malformed()),
            Self::Cbor => {
                let mut decoder = Cbor(bytes);
                let fields = decoder
                    .map(0)
                    .filter(|_| decoder.0.is_empty())
                    .ok_or_else(malformed)?;
                serde_json::from_value(Value::Object(fields)).map_err(|_| malformed())
            }
        }
    }

    pub fn reply(self, response: Response) -> (bool, Vec<u8>) {
        let accepted = response.status == 200;
        let mut value: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        if !accepted {
            value = json!({
                "statusCode": response.status,
                "errorCode": response.headers.get("x-amzn-errortype").map(String::as_str).unwrap_or("InternalFailureException"),
                "errorMessage": value["message"].as_str().unwrap_or("Fleet provisioning failed"),
            });
        }
        let mut encoded = Vec::new();
        match self {
            Self::Json => {
                encoded =
                    serde_json::to_vec(&value).expect("provisioning wire value is serializable")
            }
            Self::Cbor => {
                encode(&value, &mut encoded);
            }
        }
        if encoded.len() > MAX_PAYLOAD {
            return self.reply(internal());
        }
        (accepted, encoded)
    }
}

pub enum Topic<'a> {
    Create { format: Format, csr: bool },
    Register { format: Format, template: &'a str },
}

impl<'a> Topic<'a> {
    pub fn request(topic: &'a str) -> Option<Self> {
        let mut pieces = topic.split('/');
        if pieces.next()? != "$aws" {
            return None;
        }
        let request = match pieces.next()? {
            "certificates" => {
                let csr = match pieces.next()? {
                    "create" => false,
                    "create-from-csr" => true,
                    _ => return None,
                };
                Self::Create {
                    csr,
                    format: Format::parse(pieces.next()?)?,
                }
            }
            "provisioning-templates" => {
                let template = pieces.next()?;
                if !valid_name(template, 36) || pieces.next()? != "provision" {
                    return None;
                }
                Self::Register {
                    template,
                    format: Format::parse(pieces.next()?)?,
                }
            }
            _ => return None,
        };
        pieces.next().is_none().then_some(request)
    }

    pub fn format(&self) -> Format {
        match self {
            Self::Create { format, .. } | Self::Register { format, .. } => *format,
        }
    }
}

pub fn reserved(topic: &str) -> bool {
    let Some(rest) = topic.strip_prefix("$aws/") else {
        return false;
    };
    matches!(
        rest.split('/').next(),
        Some("certificates" | "provisioning-templates")
    )
}

pub(super) fn reply_filter(filter: &str) -> bool {
    let Some((topic, suffix)) = filter.rsplit_once('/') else {
        return false;
    };
    matches!(suffix, "accepted" | "rejected") && Topic::request(topic).is_some()
}

// The AWS MQTT payload schema uses only text, maps of text, and integer
// statusCode. Reject other CBOR types, duplicate fields and trailing items.
// No serializer for arbitrary CBOR values is needed on this protocol surface.
struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, rest) = self.0.split_at_checked(n)?;
        self.0 = rest;
        Some(head)
    }

    fn header(&mut self, major: u8) -> Option<Option<usize>> {
        let byte = self.take(1)?[0];
        if byte >> 5 != major {
            return None;
        }
        let n = match byte & 31 {
            n @ 0..=23 => u64::from(n),
            24 => u64::from(self.take(1)?[0]),
            25 => u64::from(u16::from_be_bytes(self.take(2)?.try_into().ok()?)),
            26 => u64::from(u32::from_be_bytes(self.take(4)?.try_into().ok()?)),
            27 => u64::from_be_bytes(self.take(8)?.try_into().ok()?),
            31 => return Some(None),
            _ => return None,
        };
        Some(Some(usize::try_from(n).ok()?))
    }

    fn ended(&mut self) -> bool {
        if self.0.first() != Some(&255) {
            return false;
        }
        self.0 = &self.0[1..];
        true
    }

    fn text(&mut self) -> Option<String> {
        let string = match self.header(3)? {
            Some(n) => std::str::from_utf8(self.take(n)?).ok()?.into(),
            None => {
                let mut text = String::new();
                while !self.ended() {
                    let n = self.header(3)??;
                    text.push_str(std::str::from_utf8(self.take(n)?).ok()?);
                }
                text
            }
        };
        Some(string)
    }

    fn map(&mut self, depth: u8) -> Option<Map<String, Value>> {
        let len = self.header(5)?;
        if depth > 1 || len.is_some_and(|n| n > 64) {
            return None;
        }
        let mut map = Map::new();
        loop {
            if len == Some(map.len()) || (len.is_none() && self.ended()) {
                return Some(map);
            }
            if map.len() == 64 {
                return None;
            }
            let key = self.text()?;
            let value = match self.0.first()? >> 5 {
                3 => self.text()?.into(),
                5 => Value::Object(self.map(depth + 1)?),
                _ => return None,
            };
            if map.insert(key, value).is_some() {
                return None;
            }
        }
    }
}

fn header(major: u8, n: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    match n {
        0..=23 => out.push(prefix | n as u8),
        24..=255 => out.extend([prefix | 24, n as u8]),
        256..=65535 => {
            out.push(prefix | 25);
            out.extend((n as u16).to_be_bytes());
        }
        65536..=4294967295 => {
            out.push(prefix | 26);
            out.extend((n as u32).to_be_bytes());
        }
        _ => {
            out.push(prefix | 27);
            out.extend(n.to_be_bytes());
        }
    }
}

fn text(value: &str, out: &mut Vec<u8>) {
    header(3, value.len() as u64, out);
    out.extend(value.as_bytes());
}

fn encode(value: &Value, out: &mut Vec<u8>) {
    match value {
        Value::Object(map) => {
            header(5, map.len() as u64, out);
            for (key, value) in map {
                text(key, out);
                encode(value, out);
            }
        }
        Value::String(s) => text(s, out),
        Value::Number(n) => header(0, n.as_u64().expect("fleet status code is unsigned"), out),
        _ => unreachable!("fleet MQTT replies contain only maps, text and status codes"),
    }
}
