use serde_json::{json, value::RawValue};

use super::*;
use crate::{
    Request, Response,
    policy::document::{Arn, Context, Document, Effect},
};

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Http {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub headers: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_string: Option<String>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Mqtt {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Tls {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_name: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    token: Option<String>,
    signature_verified: bool,
    protocols: Vec<&'static str>,
    protocol_data: ProtocolData,
    connection_metadata: ConnectionMetadata,
}

#[derive(Serialize)]
struct ConnectionMetadata {
    id: uuid::Uuid,
}

#[derive(Serialize)]
struct ProtocolData {
    #[serde(skip_serializing_if = "Option::is_none")]
    tls: Option<Tls>,
    #[serde(skip_serializing_if = "Option::is_none")]
    http: Option<Http>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mqtt: Option<Mqtt>,
}

pub fn event(
    definition: &Definition,
    token: Option<String>,
    signature: Option<&str>,
    tls: Option<Tls>,
    http: Option<Http>,
    mqtt: Option<Mqtt>,
    connection_id: [u8; 16],
) -> Option<Event> {
    let verified = definition.verify(token.as_deref(), signature)?;
    let mut protocols = Vec::with_capacity(3);
    if tls.is_some() {
        protocols.push("tls");
    }
    if http.is_some() {
        protocols.push("http");
    }
    if mqtt.is_some() {
        protocols.push("mqtt");
    }
    Some(Event {
        token,
        signature_verified: verified,
        protocols,
        protocol_data: ProtocolData { tls, http, mqtt },
        connection_metadata: ConnectionMetadata {
            id: uuid::Uuid::from_bytes(connection_id),
        },
    })
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Test {
    token: Option<String>,
    token_signature: Option<String>,
    tls_context: Option<Tls>,
    http_context: Option<Http>,
    mqtt_context: Option<Mqtt>,
}

fn present(value: Option<&str>, max: usize) -> bool {
    value.is_none_or(|v| (1..=max).contains(&v.len()))
}

/// IAM authentication must precede this operation; it never goes through Store::apply.
pub fn test_event(request: &Request, definition: &Definition) -> Result<Event, Response> {
    let invalid = || {
        Response::error(
            400,
            "InvalidRequestException",
            "Invalid test invocation context or token signature",
        )
    };
    if request.mqtt
        || !request.query.is_empty()
        || request.body.len() > 262_144
        || request
            .body
            .iter()
            .copied()
            .find(|b| !b.is_ascii_whitespace())
            != Some(b'{')
    {
        return Err(invalid());
    }
    let test: Test = serde_json::from_slice(&request.body).map_err(|_| invalid())?;
    if !present(test.token.as_deref(), 6144)
        || !present(test.token_signature.as_deref(), 2560)
        || test
            .tls_context
            .as_ref()
            .is_some_and(|tls| !present(tls.server_name.as_deref(), 253))
        || test.http_context.as_ref().is_some_and(|http| {
            !present(http.query_string.as_deref(), 4096)
                || http.headers.len() > 32
                || http
                    .headers
                    .iter()
                    .any(|(key, value)| !present(Some(key), 256) || value.len() > 8192)
        })
        || test.mqtt_context.as_ref().is_some_and(|mqtt| {
            !present(mqtt.username.as_deref(), 65_535)
                || !present(mqtt.client_id.as_deref(), 65_535)
                || mqtt.password.as_ref().is_some_and(|p| {
                    p.len() > 87_380
                        || STANDARD
                            .decode(p)
                            .map_or(true, |p| !(1..=65_535).contains(&p.len()))
                })
        })
    {
        return Err(invalid());
    }
    event(
        definition,
        test.token,
        test.token_signature.as_deref(),
        test.tls_context,
        test.http_context,
        test.mqtt_context,
        request.nonce,
    )
    .ok_or_else(invalid)
}

const LOWEST_TTL: u32 = 300;
const MAX_TTL: u32 = 86_400;
const MAX_CALLBACK_BYTES: usize = 32 * 1024;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RawCallback<'a> {
    is_authenticated: bool,
    principal_id: Option<String>,
    #[serde(default, borrow)]
    policy_documents: Option<Vec<&'a RawValue>>,
    disconnect_after_in_seconds: Option<u32>,
    refresh_after_in_seconds: Option<u32>,
}

/// Only validated principal information and executable policies can be replicated.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy(Vec<Document>);

impl Policy {
    pub fn allows(&self, client_id: Option<&str>, action: &str, resource: &str) -> bool {
        if !matches!(
            action,
            "iot:Connect" | "iot:Publish" | "iot:Subscribe" | "iot:Receive"
        ) {
            return false;
        }
        let Some(arn) = Arn::parse(resource) else {
            return false;
        };
        let context = Context::custom(client_id);
        let mut allowed = false;
        for document in &self.0 {
            match document.decision_with_conservative_denies(action, Some(&arn), context) {
                Some(Effect::Deny) => return false,
                Some(Effect::Allow) => allowed = true,
                None => (),
            }
        }
        allowed
    }
}

pub struct Callback {
    pub is_authenticated: bool,
    pub principal_id: Option<String>,
    pub policy: Policy,
    pub disconnect_after: u32,
    pub refresh_after: Option<u32>,
    raw_documents: Vec<String>,
}

impl Callback {
    pub const MAX_BYTES: usize = MAX_CALLBACK_BYTES;

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > Self::MAX_BYTES
            || bytes.iter().copied().find(|b| !b.is_ascii_whitespace()) != Some(b'{')
        {
            return None;
        }
        let callback: RawCallback = serde_json::from_slice(bytes).ok()?;
        let principal = callback.principal_id;
        if principal.as_ref().is_some_and(|value| {
            !(1..=128).contains(&value.len()) || !value.bytes().all(|b| b.is_ascii_alphanumeric())
        }) || (callback.is_authenticated && principal.is_none())
        {
            return None;
        }
        let disconnect = callback.disconnect_after_in_seconds.unwrap_or(MAX_TTL);
        let refresh = callback.refresh_after_in_seconds;
        if !(LOWEST_TTL..=MAX_TTL).contains(&disconnect)
            || refresh.is_some_and(|value| !(LOWEST_TTL..=MAX_TTL).contains(&value))
            || (callback.is_authenticated && refresh.is_none())
        {
            return None;
        }
        let raw_documents = callback.policy_documents.unwrap_or_default();
        if raw_documents.len() > 10 || (callback.is_authenticated && raw_documents.is_empty()) {
            return None;
        }
        let mut originals = Vec::with_capacity(raw_documents.len());
        let mut compiled = Vec::with_capacity(raw_documents.len());
        for raw in raw_documents {
            let value = if raw.get().starts_with('"') {
                serde_json::from_str::<String>(raw.get()).ok()?
            } else {
                raw.get().to_owned()
            };
            if value.chars().take(2049).count() > 2048 {
                return None;
            }
            let document = Document::compile(&value).ok()?;
            compiled.push(document);
            originals.push(value);
        }
        Some(Self {
            is_authenticated: callback.is_authenticated,
            principal_id: principal,
            policy: Policy(compiled),
            disconnect_after: disconnect,
            refresh_after: refresh,
            raw_documents: originals,
        })
    }

    pub fn test_response(&self) -> Response {
        let mut value = json!({"isAuthenticated": self.is_authenticated, "policyDocuments": self.raw_documents});
        if let Some(principal) = &self.principal_id {
            value["principalId"] = json!(principal);
        }
        if let Some(refresh) = self.refresh_after {
            value["refreshAfterInSeconds"] = json!(refresh);
        }
        value["disconnectAfterInSeconds"] = json!(self.disconnect_after);
        Response::json(200, value)
    }
}
