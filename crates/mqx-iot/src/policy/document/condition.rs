use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
    marker::PhantomData,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{Error, MapAccess, Visitor},
};

use super::{Context, Glob, Input, Key, Mode, OneOrMany};

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) enum Condition {
    // Preserve the existing compiled snapshot variants and their discriminator order.
    Attached { yes: bool, no: bool },
    ThingName(Vec<Glob>),
    ClientId(Vec<Glob>),
    Predicate { key: Key, check: Check },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub(super) enum Check {
    String {
        patterns: Vec<Glob>,
        negate: bool,
        if_exists: bool,
    },
    Bool {
        values: Booleans,
        if_exists: bool,
    },
    Null(Booleans),
}

#[derive(Debug, Clone, Copy, Default, Deserialize, Serialize)]
pub(super) struct Booleans {
    yes: bool,
    no: bool,
}

impl Booleans {
    fn matches(self, candidate: bool) -> bool {
        if candidate { self.yes } else { self.no }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Value {
    Bool(bool),
    String(String),
}

// Keep duplicate keys visible: serde's built-in map would silently overwrite them.
struct UniqueObject<T>(BTreeMap<String, T>);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for UniqueObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for UniqueVisitor<T> {
            type Value = UniqueObject<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a policy condition object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = BTreeMap::new();
                while let Some((key, value)) = map.next_entry()? {
                    if values.insert(key, value).is_some() {
                        return Err(A::Error::custom("Duplicate policy condition key"));
                    }
                }
                if values.is_empty() {
                    return Err(A::Error::custom("Empty policy condition object"));
                }
                Ok(UniqueObject(values))
            }
        }

        deserializer.deserialize_map(UniqueVisitor(PhantomData))
    }
}

#[derive(Deserialize)]
#[serde(transparent)]
pub(super) struct RawConditions(UniqueObject<UniqueObject<OneOrMany<Value>>>);

impl RawConditions {
    pub(super) fn compile(self, variables: bool) -> Result<Vec<Condition>, &'static str> {
        let mut conditions = Vec::new();
        for (operator, keys) in self.0.0 {
            let mut seen = BTreeSet::new();
            let (op, if_exists) = operator
                .strip_suffix("IfExists")
                .map_or((operator.as_str(), false), |op| (op, true));
            for (key, values) in keys.0 {
                let key = Key::parse(&key)?;
                if !seen.insert(key.clone()) {
                    return Err("Duplicate policy condition key");
                }
                let values = values.into_vec();
                if values.is_empty() {
                    return Err("A policy condition must have at least one value");
                }
                let check = match op {
                    "StringEquals" | "StringLike" | "StringNotEquals" | "StringNotLike" => {
                        let wildcards = matches!(op, "StringLike" | "StringNotLike");
                        let patterns = values
                            .into_iter()
                            .map(|value| match value {
                                Value::String(s) => Glob::compile(&s, wildcards, variables),
                                Value::Bool(_) => Err("String condition requires string values"),
                            })
                            .collect::<Result<_, _>>()?;
                        Check::String {
                            patterns,
                            negate: op.starts_with("StringNot"),
                            if_exists,
                        }
                    }
                    "Bool" if matches!(key, Key::Attached | Key::IncludeSocketInformation) => {
                        Check::Bool {
                            values: booleans(values)?,
                            if_exists,
                        }
                    }
                    "Null" if !if_exists => Check::Null(booleans(values)?),
                    _ => return Err("Unsupported policy condition operator or context key"),
                };
                conditions.push(match (key, check) {
                    (
                        Key::Attached,
                        Check::Bool {
                            values: Booleans { yes, no },
                            if_exists: false,
                        },
                    ) => Condition::Attached { yes, no },
                    (
                        Key::ThingName,
                        Check::String {
                            patterns,
                            negate: false,
                            if_exists: false,
                        },
                    ) => Condition::ThingName(patterns),
                    (
                        Key::ClientId,
                        Check::String {
                            patterns,
                            negate: false,
                            if_exists: false,
                        },
                    ) => Condition::ClientId(patterns),
                    (key, check) => Condition::Predicate { key, check },
                });
            }
        }
        Ok(conditions)
    }
}

fn booleans(values: Vec<Value>) -> Result<Booleans, &'static str> {
    let mut result = Booleans::default();
    for value in values {
        match value {
            Value::Bool(true) => result.yes = true,
            Value::Bool(false) => result.no = true,
            Value::String(s) if s == "true" => result.yes = true,
            Value::String(s) if s == "false" => result.no = true,
            _ => return Err("Bool or Null condition requires true or false"),
        }
    }
    Ok(result)
}

enum CheckRef<'a> {
    String(&'a [Glob], bool, bool),
    Bool(Booleans, bool),
    Null(Booleans),
}

impl Condition {
    fn parts(&self) -> (&Key, CheckRef<'_>) {
        match self {
            Self::Attached { yes, no } => (
                &Key::Attached,
                CheckRef::Bool(Booleans { yes: *yes, no: *no }, false),
            ),
            Self::ThingName(patterns) => {
                (&Key::ThingName, CheckRef::String(patterns, false, false))
            }
            Self::ClientId(patterns) => (&Key::ClientId, CheckRef::String(patterns, false, false)),
            Self::Predicate { key, check } => (
                key,
                match check {
                    Check::String {
                        patterns,
                        negate,
                        if_exists,
                    } => CheckRef::String(patterns, *negate, *if_exists),
                    Check::Bool { values, if_exists } => CheckRef::Bool(*values, *if_exists),
                    Check::Null(values) => CheckRef::Null(*values),
                },
            ),
        }
    }

    pub(super) fn matches(&self, cx: Context<'_>, mode: Mode) -> bool {
        let (key, check) = self.parts();
        let actual = key.input(cx);
        match check {
            CheckRef::Null(values) => match actual {
                Input::Present(_) => values.matches(false),
                Input::Absent => values.matches(true),
                Input::Unavailable => mode.substitutable(actual),
            },
            CheckRef::Bool(values, if_exists) => match actual {
                Input::Present(value) => values.matches(value == "true"),
                Input::Absent => if_exists || mode.substitutable(actual),
                Input::Unavailable => mode.substitutable(actual),
            },
            CheckRef::String(patterns, negate, if_exists) => {
                let Some(actual_value) = actual.value() else {
                    return match actual {
                        Input::Absent => negate || if_exists || mode.substitutable(actual),
                        Input::Unavailable => mode.substitutable(actual),
                        Input::Present(_) => unreachable!(),
                    };
                };
                if negate {
                    // A known match makes the negation false even if another policy value is missing.
                    !patterns
                        .iter()
                        .any(|pat| pat.matches(actual_value, cx, false, Mode::Exact))
                        && (!matches!(mode, Mode::Exact)
                            || !patterns.iter().any(|pat| {
                                pat.uses_unavailable(cx)
                                    && pat.matches(actual_value, cx, false, Mode::ConservativeDeny)
                            }))
                } else {
                    patterns
                        .iter()
                        .any(|pat| pat.matches(actual_value, cx, false, mode))
                }
            }
        }
    }

    pub(super) fn record_missing(&self, cx: Context<'_>, keys: &mut BTreeSet<String>) {
        let (key, check) = self.parts();
        key.record_missing(cx, keys);
        if let CheckRef::String(patterns, ..) = check {
            let value = key.input(cx).value();
            for pattern in patterns {
                if value.is_none_or(|value| pattern.matches(value, cx, false, Mode::Diagnose)) {
                    pattern.record_missing(cx, keys);
                }
            }
        }
    }
}
