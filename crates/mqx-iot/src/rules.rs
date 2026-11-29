//! AWS IoT topic rules. Parsing and action resolution are deterministic;
//! external execution belongs to the consumer of `Dispatch`.

pub(crate) mod action;
mod sql;
mod tags;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::fmt;
use std::ops::Bound::{Excluded, Unbounded};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};

use crate::{Dispatch, Event, Request, Response};

use action::{Action, Target};
use sql::{Input, MAX_PAYLOAD, Payload, Query, Version};

const BASIC_PREFIX: &str = "$aws/rules/";
const DEFAULT_VERSION: &str = "2015-10-08";
const MAX_RULES: usize = 256;
const MAX_CONFIG_BYTES: usize = 64 * 1024;
const MAX_EFFECTS: usize = 64;
const MAX_EFFECT_BYTES: usize = 1024 * 1024;

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("GET", [rules]) if rules == "rules" => Some("ListTopicRules"),
        (method, [rules, _]) if rules == "rules" => match method {
            "GET" => Some("GetTopicRule"),
            "POST" => Some("CreateTopicRule"),
            "PATCH" => Some("ReplaceTopicRule"),
            "DELETE" => Some("DeleteTopicRule"),
            _ => None,
        },
        ("POST", [rules, _, toggle]) if rules == "rules" => match toggle.as_str() {
            "enable" => Some("EnableTopicRule"),
            "disable" => Some("DisableTopicRule"),
            _ => None,
        },
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Context<'a> {
    pub account: &'a str,
    pub client_id: &'a str,
    pub now: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(super) struct Store {
    rules: BTreeMap<String, Rule>,
}

#[derive(Clone, Serialize)]
struct Rule {
    config: Config,
    created_at: u64,
    tags: BTreeMap<String, String>,
    #[serde(skip)]
    query: Query,
    #[serde(skip)]
    version: Version,
    #[serde(skip)]
    actions: Vec<Action>,
    #[serde(skip)]
    error_action: Option<Action>,
}

impl fmt::Debug for Rule {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Action targets can be private and HTTP query strings can contain credentials.
        f.debug_struct("Rule")
            .field("created_at", &self.created_at)
            .field("disabled", &self.config.rule_disabled)
            .field("actions", &self.actions.len())
            .finish_non_exhaustive()
    }
}

impl<'de> Deserialize<'de> for Rule {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        struct Snapshot {
            config: Config,
            created_at: u64,
            #[serde(default)]
            tags: BTreeMap<String, String>,
        }
        let Snapshot {
            config,
            created_at,
            tags,
        } = Snapshot::deserialize(deserializer)?;
        let mut rule = Self::new(config, created_at)
            .map_err(|error| serde::de::Error::custom(error.message()))?;
        rule.tags = tags;
        Ok(rule)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    sql: String,
    actions: Vec<Value>,
    #[serde(default)]
    rule_disabled: bool,
    #[serde(default = "default_version")]
    aws_iot_sql_version: String,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    error_action: Option<Value>,
}

fn default_version() -> String {
    DEFAULT_VERSION.to_owned()
}

enum ConfigError {
    Invalid(&'static str),
    Sql(&'static str),
}

impl ConfigError {
    fn message(&self) -> &'static str {
        match *self {
            Self::Invalid(message) | Self::Sql(message) => message,
        }
    }

    fn response(&self) -> Response {
        match *self {
            Self::Invalid(message) => invalid(message),
            Self::Sql(message) => Response::error(400, "SqlParseException", message),
        }
    }
}

impl Rule {
    fn new(config: Config, created_at: u64) -> Result<Self, ConfigError> {
        let version = match config.aws_iot_sql_version.as_str() {
            DEFAULT_VERSION => Version::V1,
            "2016-03-23" => Version::V2,
            _ => return Err(ConfigError::Invalid("unsupported AWS IoT SQL version")),
        };
        if !(1..=10).contains(&config.actions.len()) {
            return Err(ConfigError::Invalid(
                "a rule must specify between 1 and 10 actions",
            ));
        }
        if config
            .description
            .as_ref()
            .is_some_and(|value| value.len() > 4096)
        {
            return Err(ConfigError::Invalid(
                "rule description exceeds the size limit",
            ));
        }
        let query = Query::parse(&config.sql, version).map_err(ConfigError::Sql)?;
        let actions = config
            .actions
            .iter()
            .map(|action| Action::parse(action, version))
            .collect::<Result<Vec<_>, _>>()
            .map_err(ConfigError::Invalid)?;
        let error_action = config
            .error_action
            .as_ref()
            .map(|action| Action::parse(action, version))
            .transpose()
            .map_err(ConfigError::Invalid)?;
        if error_action.is_some() && actions.iter().any(|action| !action.is_republish()) {
            return Err(ConfigError::Invalid(
                "errorAction requires only republish primary actions; asynchronous action failures cannot be routed",
            ));
        }
        Ok(Self {
            config,
            created_at,
            tags: BTreeMap::new(),
            query,
            version,
            actions,
            error_action,
        })
    }

    fn matches(&self, topic: &str, basic: bool) -> bool {
        !self.config.rule_disabled
            && match &self.query.filter {
                Some(filter) => mqx_topic::matches(filter, topic).unwrap_or(false),
                None => basic,
            }
    }

    fn get(&self, r: &Request, name: &str) -> Response {
        let mut rule = json!({
            "ruleName": name,
            "sql": self.config.sql,
            "actions": self.config.actions,
            "createdAt": self.created_at,
            "ruleDisabled": self.config.rule_disabled,
            "awsIotSqlVersion": self.config.aws_iot_sql_version,
        });
        if let Some(description) = &self.config.description {
            rule["description"] = json!(description);
        }
        if let Some(error) = &self.config.error_action {
            rule["errorAction"] = json!(error);
        }
        Response::json(200, json!({"ruleArn": arn(r, name), "rule": rule}))
    }

    fn list_item(&self, r: &Request, name: &str) -> Value {
        let mut item = json!({
            "ruleArn": arn(r, name),
            "ruleName": name,
            "createdAt": self.created_at,
            "ruleDisabled": self.config.rule_disabled,
        });
        if let Some(filter) = &self.query.filter {
            item["topicPattern"] = json!(filter);
        }
        item
    }
}

fn arn(r: &Request, name: &str) -> String {
    let partition = if r.region.starts_with("cn-") {
        "aws-cn"
    } else if r.region.starts_with("us-gov-") {
        "aws-us-gov"
    } else {
        "aws"
    };
    format!("arn:{partition}:iot:{}:{}:rule/{name}", r.region, r.account)
}

fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn not_found() -> Response {
    Response::error(404, "ResourceNotFoundException", "topic rule not found")
}

impl Store {
    pub(super) fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    pub(super) fn apply(&mut self, r: &Request, _events: &mut Vec<Event>) -> Response {
        if r.action == "ListTopicRules" {
            return self.list(r);
        }
        let Some(name) = r.path.get(1).filter(|name| valid_name(name)) else {
            return invalid("invalid topic rule name");
        };
        match r.action.as_str() {
            "CreateTopicRule" | "ReplaceTopicRule" => {
                let create = r.action == "CreateTopicRule";
                let existing = self.rules.get(name);
                if create && existing.is_some() {
                    return Response::error(
                        409,
                        "ResourceAlreadyExistsException",
                        "topic rule already exists",
                    );
                }
                if !create && existing.is_none() {
                    return not_found();
                }
                if create && self.rules.len() >= MAX_RULES {
                    return invalid("topic rule store is full");
                }
                if !create && r.query.contains_key("x-amz-tagging") {
                    return invalid("ReplaceTopicRule does not take tags");
                }
                if r.body.len() > MAX_CONFIG_BYTES {
                    return invalid("topic rule definition exceeds the size limit");
                }
                let Ok(config) = serde_json::from_slice(&r.body) else {
                    return invalid("invalid topic rule definition");
                };
                let mut rule =
                    match Rule::new(config, existing.map_or(r.now, |rule| rule.created_at)) {
                        Ok(rule) => rule,
                        Err(error) => return error.response(),
                    };
                if let Some(header) = r.query.get("x-amz-tagging") {
                    rule.tags = match tags::header(header) {
                        Ok(tags) => tags,
                        Err(error) => return error,
                    };
                } else if let Some(previous) = self.rules.get_mut(name) {
                    rule.tags = std::mem::take(&mut previous.tags);
                }
                self.rules.insert(name.clone(), rule);
                Response::empty(200)
            }
            "GetTopicRule" => self
                .rules
                .get(name)
                .map_or_else(not_found, |rule| rule.get(r, name)),
            "DeleteTopicRule" => {
                self.rules.remove(name);
                Response::empty(200)
            }
            "EnableTopicRule" | "DisableTopicRule" => {
                let Some(rule) = self.rules.get_mut(name) else {
                    return not_found();
                };
                rule.config.rule_disabled = r.action == "DisableTopicRule";
                Response::empty(200)
            }
            _ => invalid("unknown topic rule operation"),
        }
    }

    fn list(&self, r: &Request) -> Response {
        let max_results = match r.query.get("maxResults") {
            None => 100,
            Some(value) => match value.parse::<usize>() {
                Ok(value @ 1..=10_000) => value,
                _ => return invalid("maxResults must be between 1 and 10000"),
            },
        };
        let disabled = match r.query.get("ruleDisabled").map(String::as_str) {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => return invalid("ruleDisabled must be true or false"),
        };
        let topic = r.query.get("topic").map(String::as_str);
        if topic.is_some_and(|value| {
            value.contains('\0') || mqx_topic::validate_topic_filter(value).is_err()
        }) {
            return invalid("invalid topic filter");
        }
        let cursor = if let Some(token) = r.query.get("nextToken") {
            let token = (token.len() <= 171)
                .then(|| URL_SAFE_NO_PAD.decode(token).ok())
                .flatten();
            let Some(after) = token
                .and_then(|token| String::from_utf8(token).ok())
                .filter(|s| valid_name(s))
            else {
                return invalid("invalid nextToken");
            };
            Some(after)
        } else {
            None
        };
        let mut matching = self
            .rules
            .range::<str, _>((cursor.as_deref().map_or(Unbounded, Excluded), Unbounded))
            .filter(|(_, rule)| {
                disabled.is_none_or(|d| rule.config.rule_disabled == d)
                    && topic.is_none_or(|topic| rule.query.filter.as_deref() == Some(topic))
            });
        let mut last = "";
        let mut items = Vec::new();
        for (name, rule) in matching.by_ref().take(max_results) {
            last = name;
            items.push(rule.list_item(r, name));
        }
        let mut response = json!({"rules": items});
        if matching.next().is_some() {
            response["nextToken"] = json!(URL_SAFE_NO_PAD.encode(last));
        }
        Response::json(200, response)
    }

    /// Returns false if an applicable route exceeds input, processing or output limits.
    /// On rejection neither vector retains effects from this publication.
    pub(super) fn evaluate(
        &self,
        topic: &str,
        payload: &[u8],
        context: Context<'_>,
        events: &mut Vec<Event>,
        work: &mut Vec<Dispatch>,
    ) -> bool {
        if self.is_empty() {
            return true;
        }
        let start = (events.len(), work.len());
        let mut output = Output {
            events,
            work,
            remaining: MAX_EFFECTS,
            bytes: MAX_EFFECT_BYTES,
            processed_at_ms: i64::try_from(context.now)
                .ok()
                .and_then(|now| now.checked_mul(1000)),
        };
        let payload = Payload::new(payload);
        let admitted = if let Some(rest) = topic.strip_prefix(BASIC_PREFIX) {
            let (name, topic) = rest.split_once('/').unwrap_or((rest, ""));
            self.rules
                .get(name)
                .filter(|rule| rule.matches(topic, true))
                .is_none_or(|rule| run_rule(name, rule, topic, &payload, context, &mut output))
        } else {
            topic == "$aws/rules"
                || self.rules.iter().all(|(name, rule)| {
                    !rule.matches(topic, false)
                        || run_rule(name, rule, topic, &payload, context, &mut output)
                })
        };
        if !admitted {
            output.events.truncate(start.0);
            output.work.truncate(start.1);
        }
        admitted
    }
}

struct Output<'a> {
    events: &'a mut Vec<Event>,
    work: &'a mut Vec<Dispatch>,
    remaining: usize,
    bytes: usize,
    processed_at_ms: Option<i64>,
}

impl Output<'_> {
    fn emit(&mut self, name: &str, target: Target, payload: Cow<'_, [u8]>) -> bool {
        let bytes = payload.len() + name.len() + target.size();
        if self.remaining == 0 || bytes > self.bytes {
            return false;
        }
        self.remaining -= 1;
        self.bytes -= bytes;
        match target {
            Target::Republish { topic, qos } => self.events.push(Event {
                topic,
                qos,
                payload: payload.into_owned(),
                retain: false,
            }),
            Target::External { action, .. } => {
                let Some(processed_at_ms) = self.processed_at_ms else {
                    return false;
                };
                self.work.push(Dispatch {
                    rule: name.to_owned(),
                    action,
                    payload: payload.into_owned(),
                    processed_at_ms,
                    destination_generation: None,
                });
            }
        }
        true
    }
}

fn run_rule(
    name: &str,
    rule: &Rule,
    topic: &str,
    payload: &Payload<'_>,
    context: Context<'_>,
    output: &mut Output<'_>,
) -> bool {
    if payload.raw().len() > MAX_PAYLOAD {
        return false;
    }
    let input = Input {
        payload,
        topic,
        account: context.account,
        client_id: context.client_id,
        now: context.now,
        version: rule.version,
    };
    let projected = rule.query.project(&input);
    if payload.limit_exceeded() {
        return false;
    }
    if matches!(&projected, Ok(None)) {
        return true;
    }
    let mut failures = 0;
    // Move the projected bytes into the final target; only fanout needs copies.
    let mut pending = None;
    for (action, definition) in rule.actions.iter().zip(&rule.config.actions) {
        let target = action.resolve(definition, &input);
        if payload.limit_exceeded() {
            return false;
        }
        if let Some(target) = target {
            let Ok(Some(projected)) = &projected else {
                return false;
            };
            if let Some(previous) = pending.replace(target)
                && !output.emit(name, previous, Cow::Borrowed(projected))
            {
                return false;
            }
        } else {
            failures += 1;
        }
    }
    if let Some(target) = pending {
        let Ok(Some(projected)) = projected else {
            return false;
        };
        if !output.emit(name, target, projected) {
            return false;
        }
    }
    let error_target = if failures > 0 {
        rule.error_action
            .as_ref()
            .zip(rule.config.error_action.as_ref())
            .and_then(|(action, definition)| action.resolve(definition, &input))
    } else {
        None
    };
    if payload.limit_exceeded() {
        return false;
    }
    if let Some(target) = error_target {
        // Only republish target resolution can trigger this path. Failure of the
        // error action does not recurse; downstream delivery is not synchronous.
        let failure = json!({
            "failedAction": "RepublishAction",
            "failedResource": "",
            "errorMessage": "republish topic substitution is undefined or invalid",
        });
        let envelope = json!({
            "ruleName": name,
            "topic": topic,
            "clientId": context.client_id,
            "base64OriginalPayload": STANDARD.encode(payload.raw()),
            "failures": vec![failure; failures],
        });
        return sql::encode(&envelope, MAX_PAYLOAD)
            .is_some_and(|body| output.emit(name, target, Cow::Owned(body)));
    }
    true
}

#[cfg(test)]
mod tests;
