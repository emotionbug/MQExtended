mod condition;
mod context;

use std::{collections::BTreeSet, fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

use condition::{Condition, RawConditions};
pub(crate) use context::Context;
use context::{Input, Key, Mode};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum Effect {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct Document {
    statements: Vec<Statement>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Statement {
    effect: Effect,
    actions: Vec<Glob>,
    resources: Vec<Resource>,
    conditions: Vec<Condition>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
enum Resource {
    All,
    Arn {
        partition: String,
        region: Glob,
        account: Glob,
        name: Glob,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
struct Glob(Vec<Atom>);

#[derive(Debug, Clone, Deserialize, Serialize)]
enum Atom {
    Literal(String),
    Many,
    One,
    Variable(Key),
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

impl<T> OneOrMany<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::One(one) => vec![one],
            Self::Many(many) => many,
        }
    }
}

// Serde's derived structs can also accept positional sequences. IAM requires JSON objects here.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(ObjectVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct RawDocument {
    #[serde(default, deserialize_with = "present")]
    version: Option<String>,
    #[serde(rename = "Id")]
    _id: Option<String>,
    statement: OneOrMany<Object<RawStatement>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
struct RawStatement {
    #[serde(rename = "Sid")]
    _sid: Option<String>,
    effect: Effect,
    action: OneOrMany<String>,
    resource: OneOrMany<String>,
    #[serde(default, deserialize_with = "present")]
    condition: Option<RawConditions>,
}

fn present<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(deserializer).map(Some)
}

impl Document {
    pub(crate) fn compile(raw: &str) -> Result<Self, &'static str> {
        const MAX_DOCUMENT_LENGTH: usize = 404_600;
        const MAX_NON_WHITESPACE: usize = 2_048;
        if raw.len() > MAX_DOCUMENT_LENGTH
            || raw
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .take(MAX_NON_WHITESPACE + 1)
                .count()
                > MAX_NON_WHITESPACE
        {
            return Err("Policy documents must contain at most 2048 non-whitespace characters");
        }
        let Object(raw): Object<RawDocument> = serde_json::from_str(raw)
            .map_err(|_| "Invalid policy JSON or unsupported policy statement")?;
        let variables = match raw.version.as_deref() {
            Some("2012-10-17") => true,
            None | Some("2008-10-17") => false,
            _ => return Err("Unsupported policy language version"),
        };
        let statements = raw.statement.into_vec();
        if statements.is_empty() {
            return Err("Policy must contain a statement");
        }
        let statements = statements
            .into_iter()
            .map(|Object(s)| Statement::compile(s, variables))
            .collect::<Result<_, _>>()?;
        Ok(Self { statements })
    }

    pub(crate) fn decision(
        &self,
        action: &str,
        arn: Option<&Arn<'_>>,
        cx: Context<'_>,
    ) -> Option<Effect> {
        self.decision_using(action, arn, cx, Mode::Exact)
    }

    pub(crate) fn decision_with_conservative_denies(
        &self,
        action: &str,
        arn: Option<&Arn<'_>>,
        cx: Context<'_>,
    ) -> Option<Effect> {
        self.decision_using(action, arn, cx, Mode::ConservativeDeny)
    }

    fn decision_using(
        &self,
        action: &str,
        arn: Option<&Arn<'_>>,
        cx: Context<'_>,
        deny_mode: Mode,
    ) -> Option<Effect> {
        let mut decision = None;
        for s in self.statements.iter().filter(|s| {
            s.matches(
                action,
                arn,
                cx,
                if s.effect == Effect::Deny {
                    deny_mode
                } else {
                    Mode::Exact
                },
            )
        }) {
            if s.effect == Effect::Deny {
                return Some(Effect::Deny);
            }
            decision = Some(Effect::Allow);
        }
        decision
    }

    pub(super) fn inspect(
        &self,
        action: &str,
        arn: Option<&Arn<'_>>,
        cx: Context<'_>,
        missing: &mut BTreeSet<String>,
    ) -> (bool, bool) {
        let (mut allow, mut deny) = (false, false);
        for s in &self.statements {
            if s.matches(action, arn, cx, Mode::Exact) {
                match s.effect {
                    Effect::Allow => allow = true,
                    Effect::Deny => deny = true,
                }
            } else if s.matches(action, arn, cx, Mode::Diagnose) {
                s.record_missing(arn, cx, missing);
            }
        }
        (allow, deny)
    }
}

impl Statement {
    fn compile(raw: RawStatement, variables: bool) -> Result<Self, &'static str> {
        let actions = raw.action.into_vec();
        let resources = raw.resource.into_vec();
        if actions.is_empty() || resources.is_empty() {
            return Err("Action and Resource must be nonempty");
        }
        let actions = actions
            .into_iter()
            .map(|action| {
                if action != "*"
                    && !action.split_once(':').is_some_and(|(service, name)| {
                        service.eq_ignore_ascii_case("iot")
                            && !name.is_empty()
                            && name
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'*' | b'?'))
                    })
                {
                    return Err("Action must be * or an AWS IoT action pattern");
                }
                Glob::compile(&action, true, false)
            })
            .collect::<Result<_, _>>()?;
        let resources = resources
            .iter()
            .map(|resource| Resource::compile(resource, variables))
            .collect::<Result<_, _>>()?;
        let conditions = raw
            .condition
            .map(|c| c.compile(variables))
            .transpose()?
            .unwrap_or_default();
        Ok(Self {
            effect: raw.effect,
            actions,
            resources,
            conditions,
        })
    }

    fn matches(&self, action: &str, arn: Option<&Arn<'_>>, cx: Context<'_>, mode: Mode) -> bool {
        self.actions
            .iter()
            .any(|g| g.matches(action, cx, true, mode))
            && self.resources.iter().any(|r| r.matches(arn, cx, mode))
            && self.conditions.iter().all(|c| c.matches(cx, mode))
    }

    fn record_missing(&self, arn: Option<&Arn<'_>>, cx: Context<'_>, keys: &mut BTreeSet<String>) {
        if !self
            .resources
            .iter()
            .any(|r| r.matches(arn, cx, Mode::Exact))
        {
            for resource in &self.resources {
                if resource.matches(arn, cx, Mode::Diagnose)
                    && let Resource::Arn { name, .. } = resource
                {
                    name.record_missing(cx, keys);
                }
            }
        }
        for condition in &self.conditions {
            if !condition.matches(cx, Mode::Exact) {
                condition.record_missing(cx, keys);
            }
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Arn<'a> {
    pub(super) partition: &'a str,
    pub(super) region: &'a str,
    pub(super) account: &'a str,
    pub(super) name: &'a str,
}

impl<'a> Arn<'a> {
    pub(crate) fn parse(s: &'a str) -> Option<Self> {
        let mut pieces = s.splitn(6, ':');
        if pieces.next()? != "arn" {
            return None;
        }
        let partition = pieces.next()?;
        if !(partition == "aws" || partition.starts_with("aws-")) || pieces.next()? != "iot" {
            return None;
        }
        let region = pieces.next()?;
        let account = pieces.next()?;
        let name = pieces.next()?;
        if region.is_empty() || account.is_empty() || name.is_empty() {
            return None;
        }
        Some(Self {
            partition,
            region,
            account,
            name,
        })
    }

    pub(super) fn same_scope(&self, other: &Self) -> bool {
        self.partition == other.partition
            && self.region == other.region
            && self.account == other.account
    }
}

impl Resource {
    fn compile(pattern: &str, variables: bool) -> Result<Self, &'static str> {
        if pattern == "*" {
            return Ok(Self::All);
        }
        let arn = Arn::parse(pattern).ok_or("Resource must be * or an AWS IoT ARN")?;
        if !arn
            .partition
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b == b'-')
            || !arn.region.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'*' | b'?')
            })
            || !arn
                .account
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'*' | b'?'))
            || arn.name.chars().any(char::is_control)
        {
            return Err("Invalid ARN or variable outside the ARN resource segment");
        }
        Ok(Self::Arn {
            partition: arn.partition.to_owned(),
            region: Glob::compile(arn.region, true, false)?,
            account: Glob::compile(arn.account, true, false)?,
            name: Glob::compile(arn.name, true, variables)?,
        })
    }

    fn matches(&self, arn: Option<&Arn<'_>>, cx: Context<'_>, mode: Mode) -> bool {
        match self {
            Self::All => true,
            Self::Arn {
                partition,
                region,
                account,
                name,
            } => arn.is_some_and(|arn| {
                partition == arn.partition
                    && region.matches(arn.region, cx, false, mode)
                    && account.matches(arn.account, cx, false, mode)
                    && name.matches(arn.name, cx, false, mode)
            }),
        }
    }
}

impl Glob {
    fn compile(mut value: &str, wildcards: bool, variables: bool) -> Result<Self, &'static str> {
        let mut atoms = Vec::new();
        while !value.is_empty() {
            let special = value.char_indices().find(|&(i, ch)| {
                (wildcards && matches!(ch, '*' | '?'))
                    || (ch == '$' && matches!(value.as_bytes().get(i + 1), Some(b'{' | b'(')))
            });
            let Some((at, ch)) = special else {
                atoms.push(Atom::Literal(value.to_owned()));
                break;
            };
            if at != 0 {
                atoms.push(Atom::Literal(value[..at].to_owned()));
            }
            value = &value[at + 1..];
            match ch {
                '*' if !matches!(atoms.last(), Some(Atom::Many)) => atoms.push(Atom::Many),
                '*' => {}
                '?' => atoms.push(Atom::One),
                '$' => {
                    let end = if value.starts_with('{') { '}' } else { ')' };
                    let (key, rest) = value[1..]
                        .split_once(end)
                        .ok_or("Unclosed policy variable")?;
                    let atom = match key {
                        "*" | "?" | "$" if variables => Atom::Literal(key.to_owned()),
                        _ if variables && end == '}' => Atom::Variable(Key::parse(key)?),
                        _ => return Err("Unsupported policy variable or language version"),
                    };
                    atoms.push(atom);
                    value = rest;
                }
                _ => unreachable!(),
            }
        }
        Ok(Self(atoms))
    }

    // Consume the fixed suffix once, before letting any star search the remaining value.
    // A resolved variable remains a literal, even if the value contains '*' or '?'.
    fn matches(&self, mut value: &str, cx: Context<'_>, ignore_case: bool, mode: Mode) -> bool {
        let mut atoms = self.0.as_slice();
        while let Some((atom, rest)) = atoms.split_last() {
            let next = match atom.resolve(cx, mode) {
                Some(Match::Many) => break,
                Some(Match::One) => value
                    .chars()
                    .next_back()
                    .map(|ch| &value[..value.len() - ch.len_utf8()]),
                Some(Match::Literal(needle)) if !ignore_case => value.strip_suffix(needle),
                Some(Match::Literal(needle)) => value
                    .len()
                    .checked_sub(needle.len())
                    .and_then(|offset| value.split_at_checked(offset))
                    .filter(|(_, suffix)| suffix.eq_ignore_ascii_case(needle))
                    .map(|(prefix, _)| prefix),
                None => None,
            };
            let Some(next) = next else {
                return false;
            };
            value = next;
            atoms = rest;
        }
        if atoms.is_empty() {
            return value.is_empty();
        }

        // At most one backtracking cursor is needed for mixed '?' and literal chunks.
        let mut i = 0;
        let mut star = None;
        loop {
            let next = match atoms.get(i).and_then(|atom| atom.resolve(cx, mode)) {
                None => return false,
                Some(Match::Many) => {
                    i += 1;
                    if i == atoms.len() {
                        return true;
                    }
                    if !ignore_case && let [Atom::Literal(needle), Atom::Many, ..] = &atoms[i..] {
                        // A whole literal between two stars can use a substring
                        // search instead of rechecking its prefix at each position.
                        let Some(at) = value.find(needle.as_str()) else {
                            return false;
                        };
                        value = &value[at + needle.len()..];
                        i += 1;
                        continue;
                    }
                    star = Some((i, value));
                    continue;
                }
                Some(Match::One) => drop_char(value),
                Some(Match::Literal(needle)) => {
                    if ignore_case {
                        match value.get(..needle.len()) {
                            Some(prefix) if prefix.eq_ignore_ascii_case(needle) => {
                                Some(&value[needle.len()..])
                            }
                            _ => None,
                        }
                    } else {
                        value.strip_prefix(needle)
                    }
                }
            };
            if let Some(remaining) = next {
                i += 1;
                value = remaining;
            } else if let Some((resume, remaining)) = star {
                let Some(remaining) = drop_char(remaining) else {
                    return false;
                };
                i = resume;
                value = remaining;
                star = Some((i, remaining));
            } else {
                return false;
            }
        }
    }

    fn uses_unavailable(&self, cx: Context<'_>) -> bool {
        self.0.iter().any(|atom| {
            atom.key()
                .is_some_and(|key| key.input(cx) == Input::Unavailable)
        })
    }

    fn record_missing(&self, cx: Context<'_>, keys: &mut BTreeSet<String>) {
        for atom in &self.0 {
            if let Some(key) = atom.key() {
                key.record_missing(cx, keys);
            }
        }
    }
}

impl Atom {
    fn resolve<'a>(&'a self, cx: Context<'a>, mode: Mode) -> Option<Match<'a>> {
        Some(match self {
            Self::Literal(value) => Match::Literal(value),
            Self::Many => Match::Many,
            Self::One => Match::One,
            Self::Variable(key) => {
                let input = key.input(cx);
                if mode.substitutable(input) {
                    Match::Many
                } else {
                    Match::Literal(input.value()?)
                }
            }
        })
    }
    fn key(&self) -> Option<&Key> {
        match self {
            Self::Variable(key) => Some(key),
            _ => None,
        }
    }
}

enum Match<'a> {
    Literal(&'a str),
    Many,
    One,
}

fn drop_char(s: &str) -> Option<&str> {
    s.chars().next().map(|c| &s[c.len_utf8()..])
}
