//! AWS IoT V2 logging control and the credential-free committed delivery binding.

use std::{collections::BTreeMap, net::IpAddr};

use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{Dispatch, Request, Response, role_aliases::valid_local_role_arn};

const LOGGING_DISPATCH: &str = "$aws/iot/logging"; // Not a valid rule name.
const MAX_OVERRIDES: usize = 1_000;
const MAX_PAGE: usize = 250;
const MAX_CLIENT_ID: usize = 128;

type Result<T, E = Response> = std::result::Result<T, E>;

pub(crate) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    let [path] = path else { return None };
    match (method, path.as_str()) {
        ("GET", "v2LoggingOptions") => Some("GetV2LoggingOptions"),
        ("POST", "v2LoggingOptions") => Some("SetV2LoggingOptions"),
        ("GET", "v2LoggingLevel") => Some("ListV2LoggingLevels"),
        ("POST", "v2LoggingLevel") => Some("SetV2LoggingLevel"),
        ("DELETE", "v2LoggingLevel") => Some("DeleteV2LoggingLevel"),
        _ => None,
    }
}

pub fn handles(action: &str) -> bool {
    matches!(
        action,
        "GetV2LoggingOptions"
            | "SetV2LoggingOptions"
            | "ListV2LoggingLevels"
            | "SetV2LoggingLevel"
            | "DeleteV2LoggingLevel"
    )
}

pub fn is_dispatch(dispatch: &Dispatch) -> bool {
    dispatch.rule == LOGGING_DISPATCH
}

/// Non-secret description of a connector validated at startup. The fingerprint
/// fences pending records if the serving node's fixed delivery binding changes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sink {
    pub role_arn: String,
    pub region: String,
    pub log_group_name: String,
    pub fingerprint: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub(crate) enum Level {
    Disabled,
    Error,
    Warn,
    Info,
    Debug,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Target {
    Default,
    ThingGroup,
    ClientId,
    SourceIp,
    PrincipalId,
}

impl Target {
    const TYPES: [Self; 4] = [
        Self::ThingGroup,
        Self::ClientId,
        Self::SourceIp,
        Self::PrincipalId,
    ];

    fn parse(raw: &str) -> Result<Self> {
        match raw {
            "DEFAULT" => Ok(Self::Default),
            "THING_GROUP" => Ok(Self::ThingGroup),
            "CLIENT_ID" => Ok(Self::ClientId),
            "SOURCE_IP" => Ok(Self::SourceIp),
            "PRINCIPAL_ID" => Ok(Self::PrincipalId),
            _ => Err(invalid("Invalid logging target type")),
        }
    }

    fn name(self, raw: &str) -> Result<String> {
        let valid = |max| !raw.is_empty() && raw.len() <= max && !raw.chars().any(char::is_control);
        match self {
            Self::Default => Err(invalid(
                "Use SetV2LoggingOptions to change the default log level",
            )),
            Self::SourceIp => raw
                .parse::<IpAddr>()
                .map(|ip| ip.to_string())
                .map_err(|_| invalid("Expected a single IPv4 or IPv6 address")),
            Self::ThingGroup
                if valid(128)
                    && raw
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_:-".contains(&b)) =>
            {
                Ok(raw.into())
            }
            Self::ClientId
                if !raw.is_empty()
                    && raw.chars().take(MAX_CLIENT_ID + 1).count() <= MAX_CLIENT_ID
                    && !raw.chars().any(char::is_control) =>
            {
                Ok(raw.into())
            }
            Self::PrincipalId if raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Ok(raw.to_ascii_lowercase())
            }
            Self::PrincipalId => Err(invalid(
                "Only registered certificate IDs are supported for PRINCIPAL_ID",
            )),
            _ => Err(invalid("Invalid logging target name")),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OptionsPatch {
    role_arn: Option<String>,
    default_log_level: Option<Level>,
    disable_all_logs: Option<bool>,
}

impl OptionsPatch {
    fn only_disables(&self) -> bool {
        self.disable_all_logs == Some(true)
            && self.default_log_level.is_none()
            && self.role_arn.is_none()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LevelPatch {
    log_target: TargetInput,
    log_level: Level,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TargetInput {
    target_type: Target,
    target_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum Operation {
    Get,
    SetOptions(OptionsPatch),
    List {
        target: Option<Target>,
        after: usize,
        limit: usize,
    },
    SetLevel(Target, String, Level),
    DeleteLevel(Target, String),
}

/// Parse before replication: unmodeled headers, body data and unknown fields do
/// not enter the logging command, snapshot or outbox.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Control {
    region: String,
    account: String,
    nonce: [u8; 16],
    operation: Operation,
}

impl Control {
    pub fn parse(r: &Request) -> Result<Self> {
        let query = |keys: &[&str]| {
            if r.query.keys().all(|key| keys.contains(&key.as_str())) {
                Ok(())
            } else {
                Err(invalid("Unsupported logging query parameter"))
            }
        };
        let no_body = || {
            if r.body.is_empty() {
                Ok(())
            } else {
                Err(invalid("Unexpected request body"))
            }
        };
        let operation = match r.action.as_str() {
            "GetV2LoggingOptions" => {
                query(&["verbose"])?;
                no_body()?;
                match r.query.get("verbose").map(String::as_str) {
                    None | Some("false") => Operation::Get,
                    _ => {
                        return Err(invalid(
                            "Verbose event-level logging configuration is not supported",
                        ));
                    }
                }
            }
            "SetV2LoggingOptions" => {
                query(&[])?;
                let patch: OptionsPatch = serde_json::from_slice(&r.body).map_err(|_| {
                    invalid("Expected roleArn, defaultLogLevel or disableAllLogs; eventConfigurations is not supported")
                })?;
                if patch
                    .role_arn
                    .as_deref()
                    .is_some_and(|role| !valid_local_role_arn(role, &r.region, &r.account))
                {
                    return Err(invalid("Expected an exact role ARN in the local account"));
                }
                if patch.role_arn.is_none()
                    && patch.default_log_level.is_none()
                    && patch.disable_all_logs.is_none()
                {
                    return Err(invalid("No V2 logging options supplied"));
                }
                Operation::SetOptions(patch)
            }
            "ListV2LoggingLevels" => {
                query(&["targetType", "nextToken", "maxResults"])?;
                no_body()?;
                let target = r
                    .query
                    .get("targetType")
                    .map(|s| Target::parse(s))
                    .transpose()?;
                let after = r
                    .query
                    .get("nextToken")
                    .map(|s| decode_cursor(s, target))
                    .transpose()?
                    .unwrap_or(0);
                let limit = match r.query.get("maxResults") {
                    None => MAX_PAGE,
                    Some(raw) => raw
                        .parse::<usize>()
                        .ok()
                        .filter(|v| (1..=MAX_PAGE).contains(v))
                        .ok_or_else(|| invalid("maxResults must be between 1 and 250"))?,
                };
                Operation::List {
                    target,
                    after,
                    limit,
                }
            }
            "SetV2LoggingLevel" => {
                query(&[])?;
                let patch: LevelPatch = serde_json::from_slice(&r.body).map_err(|_| {
                    invalid("Expected logLevel and logTarget with targetType and targetName")
                })?;
                let target = patch.log_target.target_type;
                Operation::SetLevel(
                    target,
                    target.name(patch.log_target.target_name.as_deref().unwrap_or(""))?,
                    patch.log_level,
                )
            }
            "DeleteV2LoggingLevel" => {
                query(&["targetType", "targetName"])?;
                no_body()?;
                let target = Target::parse(r.query.get("targetType").map_or("", String::as_str))?;
                Operation::DeleteLevel(
                    target,
                    target.name(r.query.get("targetName").map_or("", String::as_str))?,
                )
            }
            _ => return Err(invalid("Unsupported logging operation")),
        };
        if r.mqtt {
            return Err(invalid(
                "V2 logging is available only on the IoT control endpoint",
            ));
        }
        Ok(Self {
            region: r.region.clone(),
            account: r.account.clone(),
            nonce: r.nonce,
            operation,
        })
    }

    pub fn namespace(&self) -> (&str, &str) {
        (&self.region, &self.account)
    }

    pub fn action(&self) -> &'static str {
        match self.operation {
            Operation::Get => "iot:GetV2LoggingOptions",
            Operation::SetOptions(_) => "iot:SetV2LoggingOptions",
            Operation::List { .. } => "iot:ListV2LoggingLevels",
            Operation::SetLevel(..) => "iot:SetV2LoggingLevel",
            Operation::DeleteLevel(..) => "iot:DeleteV2LoggingLevel",
        }
    }

    pub fn mutates(&self) -> bool {
        !matches!(self.operation, Operation::Get | Operation::List { .. })
    }

    pub fn requires_binding(&self) -> bool {
        match &self.operation {
            Operation::SetLevel(..) => true,
            Operation::SetOptions(patch) => !patch.only_disables(),
            _ => false,
        }
    }

    pub fn pass_role(&self) -> Option<&str> {
        match &self.operation {
            Operation::SetOptions(patch) => patch.role_arn.as_deref(),
            _ => None,
        }
    }
}

fn cursor_prefix(target: Option<Target>) -> &'static str {
    match target {
        None => "all",
        Some(Target::Default) => "default",
        Some(Target::ThingGroup) => "group",
        Some(Target::ClientId) => "client",
        Some(Target::SourceIp) => "ip",
        Some(Target::PrincipalId) => "principal",
    }
}

fn decode_cursor(raw: &str, target: Option<Target>) -> Result<usize> {
    raw.split_once(':')
        .filter(|(prefix, _)| *prefix == cursor_prefix(target))
        .and_then(|(_, offset)| offset.parse().ok())
        .filter(|n| (1..=MAX_OVERRIDES).contains(n))
        .ok_or_else(|| invalid("Invalid logging nextToken"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Options {
    sink: Sink,
    level: Level,
    disabled: bool,
    generation: [u8; 16],
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Store {
    options: Option<Options>,
    levels: BTreeMap<Target, BTreeMap<String, Level>>,
}

impl Store {
    pub(crate) fn configured(&self) -> bool {
        self.options.is_some()
    }

    pub(crate) fn apply(
        &mut self,
        control: Control,
        binding: Option<&Sink>,
        has_group: impl FnOnce(&str) -> bool,
    ) -> Response {
        self.run(control, binding, has_group).unwrap_or_else(|e| e)
    }

    fn run(
        &mut self,
        control: Control,
        binding: Option<&Sink>,
        has_group: impl FnOnce(&str) -> bool,
    ) -> Result<Response> {
        let response = match control.operation {
            Operation::Get => {
                let options = self.options.as_ref().ok_or_else(not_configured)?;
                Response::json(
                    200,
                    json!({"roleArn": options.sink.role_arn, "defaultLogLevel": options.level, "disableAllLogs": options.disabled}),
                )
            }
            Operation::SetOptions(patch) => {
                if patch.only_disables() {
                    let options = self.options.as_mut().ok_or_else(|| invalid(
                        "roleArn and defaultLogLevel are required for initial V2 logging configuration",
                    ))?;
                    if !options.disabled {
                        options.disabled = true;
                        options.generation = control.nonce;
                    }
                    return Ok(Response::empty(200));
                }
                let current = self.options.as_ref();
                let binding = binding.ok_or_else(no_binding)?;
                if binding.region != control.region
                    || !valid_local_role_arn(&binding.role_arn, &control.region, &control.account)
                {
                    return Err(no_binding());
                }
                if let Some(role) = patch.role_arn {
                    if role != binding.role_arn {
                        return Err(invalid(
                            "The supplied role is not the fixed V2 logging role",
                        ));
                    }
                } else if current.is_none() {
                    return Err(invalid(
                        "roleArn is required for initial V2 logging configuration",
                    ));
                } else if current.is_some_and(|options| &options.sink != binding) {
                    return Err(invalid("Supply the approved roleArn to rebind V2 logging"));
                }
                let level = patch
                    .default_log_level
                    .or(current.map(|options| options.level))
                    .ok_or_else(|| {
                        invalid("defaultLogLevel is required for initial V2 logging configuration")
                    })?;
                let disabled = patch
                    .disable_all_logs
                    .or(current.map(|options| options.disabled))
                    .unwrap_or(false);
                let generation = current
                    .filter(|options| &options.sink == binding && options.disabled == disabled)
                    .map_or(control.nonce, |options| options.generation);
                self.options = Some(Options {
                    sink: binding.clone(),
                    level,
                    disabled,
                    generation,
                });
                Response::empty(200)
            }
            Operation::List {
                target,
                after,
                limit,
            } => self.list(target, after, limit)?,
            Operation::SetLevel(target, name, level) => {
                let options = self.options.as_ref().ok_or_else(not_configured)?;
                if binding != Some(&options.sink) {
                    return Err(no_binding());
                }
                if target == Target::ThingGroup && !has_group(&name) {
                    return Err(invalid("The logging target thing group does not exist"));
                }
                let total = self.levels.values().map(BTreeMap::len).sum::<usize>();
                if total >= MAX_OVERRIDES
                    && !self
                        .levels
                        .get(&target)
                        .is_some_and(|entries| entries.contains_key(&name))
                {
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "Too many V2 logging overrides",
                    ));
                }
                self.levels.entry(target).or_default().insert(name, level);
                Response::empty(200)
            }
            Operation::DeleteLevel(target, name) => {
                if let Some(entries) = self.levels.get_mut(&target) {
                    entries.remove(&name);
                    if entries.is_empty() {
                        self.levels.remove(&target);
                    }
                }
                Response::empty(200)
            }
        };
        Ok(response)
    }

    fn list(&self, target: Option<Target>, after: usize, limit: usize) -> Result<Response> {
        let options = self.options.as_ref().ok_or_else(not_configured)?;
        let entries = std::iter::once((Target::Default, None, options.level)).chain(
            Target::TYPES.into_iter().flat_map(|target| {
                self.levels
                    .get(&target)
                    .into_iter()
                    .flatten()
                    .map(move |(name, level)| (target, Some(name.as_str()), *level))
            }),
        );
        let mut page = entries
            .filter(|(kind, _, _)| target.is_none_or(|target| target == *kind))
            .skip(after);
        let rows = page
            .by_ref()
            .take(limit)
            .map(|(kind, name, level)| {
                let mut target = json!({"targetType": kind});
                if let Some(name) = name {
                    target["targetName"] = json!(name);
                }
                json!({"logTarget": target, "logLevel": level})
            })
            .collect::<Vec<_>>();
        let mut body = json!({"logTargetConfigurations": rows});
        if page.next().is_some() {
            body["nextToken"] = json!(format!("{}:{}", cursor_prefix(target), after + limit));
        }
        Ok(Response::json(200, body))
    }

    pub(crate) fn enabled(&self) -> bool {
        self.options.as_ref().is_some_and(|options| {
            !options.disabled
                && (options.level != Level::Disabled
                    || self.levels.values().any(|entries| !entries.is_empty()))
        })
    }

    pub(crate) fn dispatch_allowed(
        &self,
        dispatch: &Dispatch,
        fingerprint: Option<[u8; 32]>,
    ) -> bool {
        self.options.as_ref().is_some_and(|o| {
            !o.disabled
                && fingerprint == Some(o.sink.fingerprint)
                && dispatch.destination_generation == Some(o.generation)
        })
    }

    pub(crate) fn record(
        &self,
        account: &str,
        event: Event<'_>,
        groups: impl FnOnce(&BTreeMap<String, Level>) -> Option<Level>,
    ) -> Option<Dispatch> {
        let options = self.options.as_ref().filter(|options| !options.disabled)?;
        let lookup = |target, name: &str| {
            self.levels
                .get(&target)
                .and_then(|entries| entries.get(name))
                .copied()
        };
        let direct = [
            lookup(Target::ClientId, event.client_id),
            event
                .principal_id
                .and_then(|name| lookup(Target::PrincipalId, name)),
            self.levels.get(&Target::SourceIp).and_then(|entries| {
                let ip = event.source_ip?;
                // Match IPv4 clients identically on native IPv4 and dual-stack sockets.
                let alternate = match ip {
                    IpAddr::V4(ip) => Some(IpAddr::V6(ip.to_ipv6_mapped())),
                    IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4),
                };
                ip_level(entries, ip).max(alternate.and_then(|ip| ip_level(entries, ip)))
            }),
        ]
        .into_iter()
        .flatten()
        .max();
        let (event_type, severity, reason) = event.kind.attributes();
        if direct.is_none_or(|level| level < severity) {
            // Use the most permissive matching override. A direct match
            // that already admits this event cannot be vetoed by its groups.
            let group = self
                .levels
                .get(&Target::ThingGroup)
                .filter(|entries| !entries.is_empty())
                .and_then(groups);
            if direct.max(group).unwrap_or(options.level) < severity {
                return None;
            }
        }
        let timestamp = chrono::DateTime::from_timestamp_millis(event.timestamp_ms)?;
        let record = Record {
            timestamp: Timestamp(timestamp),
            account_id: account,
            event_type,
            log_level: severity,
            status: if reason.is_some() {
                "Failure"
            } else {
                "Success"
            },
            protocol: "MQTT",
            client_id: (event.client_id.chars().take(MAX_CLIENT_ID + 1).count() <= MAX_CLIENT_ID)
                .then_some(event.client_id),
            source_ip: event.source_ip,
            principal_id: event.principal_id,
            reason,
        };
        Some(Dispatch {
            rule: LOGGING_DISPATCH.into(),
            action: json!({"cloudwatchLogs": {"roleArn": options.sink.role_arn, "logGroupName": options.sink.log_group_name}}),
            payload: serde_json::to_vec(&record).expect("logging record serializes"),
            processed_at_ms: event.timestamp_ms,
            destination_generation: Some(options.generation),
        })
    }
}

fn ip_level(entries: &BTreeMap<String, Level>, ip: IpAddr) -> Option<Level> {
    use std::io::Write as _;

    let mut buffer = [0_u8; 39]; // Eight groups of four hex digits plus seven colons.
    let mut remaining = buffer.as_mut_slice();
    write!(remaining, "{ip}").expect("IP address fits in the buffer");
    let length = 39 - remaining.len();
    let key = std::str::from_utf8(&buffer[..length]).expect("IP address is ASCII");
    entries.get(key).copied()
}

fn invalid(message: &'static str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn not_configured() -> Response {
    Response::error(
        404,
        "NotConfiguredException",
        "V2 logging is not configured",
    )
}

fn no_binding() -> Response {
    Response::error(
        503,
        "ServiceUnavailableException",
        "No matching fixed V2 logging delivery binding is enabled",
    )
}

/// Enumerated outcomes, so logging callers cannot forward a topic, packet body,
/// auth token, document, provider response or arbitrary error string.
#[derive(Clone, Copy)]
pub enum EventKind {
    Connect,
    ConnectDenied,
    Disconnect,
    Publish,
    PublishDenied,
    PublishThrottled,
    Subscribe,
    SubscribeDenied,
    Unsubscribe,
}

impl EventKind {
    fn attributes(self) -> (&'static str, Level, Option<&'static str>) {
        match self {
            Self::Connect => ("Connect", Level::Info, None),
            Self::ConnectDenied => ("Connect", Level::Error, Some("AUTHORIZATION_FAILED")),
            Self::Disconnect => ("Disconnect", Level::Info, None),
            Self::Publish => ("Publish-In", Level::Info, None),
            Self::PublishDenied => ("Publish-In", Level::Error, Some("AUTHORIZATION_FAILED")),
            Self::PublishThrottled => ("Publish-In", Level::Warn, Some("THROTTLED")),
            Self::Subscribe => ("Subscribe", Level::Info, None),
            Self::SubscribeDenied => ("Subscribe", Level::Error, Some("AUTHORIZATION_FAILED")),
            Self::Unsubscribe => ("Unsubscribe", Level::Info, None),
        }
    }
}

#[derive(Clone, Copy)]
pub struct Event<'a> {
    pub kind: EventKind,
    pub timestamp_ms: i64,
    pub client_id: &'a str,
    pub principal_id: Option<&'a str>,
    pub source_ip: Option<IpAddr>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Record<'a> {
    timestamp: Timestamp,
    account_id: &'a str,
    event_type: &'static str,
    log_level: Level,
    status: &'static str,
    protocol: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<IpAddr>,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

struct Timestamp(chrono::DateTime<chrono::Utc>);

impl Serialize for Timestamp {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.collect_str(&self.0.format("%Y-%m-%d %H:%M:%S%.3f"))
    }
}

#[cfg(test)]
mod tests;
