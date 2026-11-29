mod builtins;
mod regexp;

#[cfg(test)]
mod tests;

use std::borrow::Cow;
use std::cell::{Cell, OnceCell};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::io::{self, Write};

use serde::Serialize;
use serde_json::{Map, Number, Value};

use builtins::{Builtin, Cast};

pub(super) const MAX_PAYLOAD: usize = 128 * 1024;
const MAX_SQL_BYTES: usize = 4096;
const MAX_TOKENS: usize = 192;
const MAX_DEPTH: usize = 24;
// Shared by every query and substitution for one publication; bytes of scans,
// copies and serialization count alongside expression dispatch and JSON nodes.
const EVAL_BUDGET: usize = 8 * 1024 * 1024;

#[derive(Clone, Copy)]
pub(super) enum Version {
    V1,
    V2,
}

pub(super) struct Payload<'a> {
    raw: &'a [u8],
    json: OnceCell<Option<Value>>,
    budget: Cell<Option<usize>>,
}

impl<'a> Payload<'a> {
    pub(super) fn new(raw: &'a [u8]) -> Self {
        Self {
            raw,
            json: OnceCell::new(),
            budget: Cell::new(Some(EVAL_BUDGET)),
        }
    }

    pub(super) fn raw(&self) -> &'a [u8] {
        self.raw
    }

    pub(super) fn limit_exceeded(&self) -> bool {
        self.budget.get().is_none()
    }

    fn charge(&self, units: usize) -> Option<()> {
        let remaining = self.budget.get()?.checked_sub(units);
        self.budget.set(remaining);
        remaining.map(|_| ())
    }

    fn charge_value(&self, value: &Value) -> Option<()> {
        self.charge(8)?;
        match value {
            Value::String(value) => self.charge(value.len())?,
            Value::Array(values) => {
                for value in values {
                    self.charge_value(value)?;
                }
            }
            Value::Object(values) => {
                for (key, value) in values {
                    self.charge(key.len())?;
                    self.charge_value(value)?;
                }
            }
            _ => {}
        }
        Some(())
    }

    fn own(&self, value: Cow<'_, Value>) -> Option<Value> {
        match value {
            Cow::Borrowed(value) => {
                self.charge_value(value)?;
                Some(value.clone())
            }
            Cow::Owned(value) => Some(value),
        }
    }

    fn serialize(&self, value: &impl Serialize) -> Option<Vec<u8>> {
        encode_inner(value, MAX_PAYLOAD, Some(self))
    }

    fn json(&self) -> Option<&Value> {
        self.json
            .get_or_init(|| {
                self.charge(self.raw.len())?;
                serde_json::from_slice(self.raw).ok()
            })
            .as_ref()
    }
}

pub(super) struct Input<'a> {
    pub payload: &'a Payload<'a>,
    pub topic: &'a str,
    pub account: &'a str,
    pub client_id: &'a str,
    pub now: u64,
    pub version: Version,
}

#[derive(Clone)]
pub(super) struct Query {
    pub filter: Option<String>,
    condition: Option<Expr>,
    projection: Projection,
}

#[derive(Clone)]
enum Projection {
    All,
    Value(Expr),
    Object {
        all: bool,
        fields: Vec<(Vec<String>, Expr)>,
    },
}

// Borrow original aggregate fields until final serialization; projecting the same
// object under multiple aliases must not clone all of its contents.
#[derive(Serialize)]
#[serde(untagged)]
enum Projected<'a> {
    Value(Cow<'a, Value>),
    Object(BTreeMap<&'a str, Projected<'a>>),
}

fn insert<'a>(
    fields: &mut BTreeMap<&'a str, Projected<'a>>,
    alias: &'a [String],
    value: Cow<'a, Value>,
    payload: &Payload<'_>,
) -> Option<()> {
    let (key, rest) = alias.split_first()?;
    if rest.is_empty() {
        fields.insert(key, Projected::Value(value));
        return Some(());
    }
    let field = fields
        .entry(key)
        .or_insert_with(|| Projected::Object(BTreeMap::new()));
    if let Projected::Value(existing) = field {
        let mut object = BTreeMap::new();
        // An existing value here can only be borrowed from SELECT *: explicit
        // aliases that are prefixes of each other are rejected by the parser.
        if let &mut Cow::Borrowed(Value::Object(entries)) = existing {
            payload.charge(entries.len().saturating_mul(16))?;
            object.extend(
                entries
                    .iter()
                    .map(|(key, value)| (key.as_str(), Projected::Value(Cow::Borrowed(value)))),
            );
        }
        *field = Projected::Object(object);
    }
    let Projected::Object(object) = field else {
        unreachable!()
    };
    insert(object, rest, value, payload)
}

pub(super) struct ProjectionTooLarge;

impl Query {
    pub(super) fn parse(sql: &str, version: Version) -> Result<Self, &'static str> {
        if sql.len() > MAX_SQL_BYTES {
            return Err("SQL exceeds the statement size limit");
        }
        let mut p = Parser::new(sql, version)?;
        p.require_keyword("SELECT")?;
        let projection = p.projection()?;
        let filter = if p.take_keyword("FROM")? {
            let Token::String(filter, '\'') = p.advance()? else {
                return Err("FROM needs a single-quoted MQTT topic filter");
            };
            if filter.contains('\0')
                || filter == "$aws/rules"
                || filter.starts_with(super::BASIC_PREFIX)
                || mqx_topic::validate_topic_filter(&filter).is_err()
            {
                return Err("invalid MQTT topic filter in FROM");
            }
            Some(filter)
        } else {
            None
        };
        let condition = if p.take_keyword("WHERE")? {
            Some(p.expression(0, 0)?)
        } else {
            None
        };
        p.take(&Token::Semicolon)?;
        if p.token != Token::End {
            return Err("unexpected or unsupported SQL clause");
        }
        Ok(Self {
            filter,
            condition,
            projection,
        })
    }

    pub(super) fn project<'a>(
        &'a self,
        input: &'a Input<'_>,
    ) -> Result<Option<Cow<'a, [u8]>>, ProjectionTooLarge> {
        if self.condition.as_ref().is_some_and(|condition| {
            condition.eval(input).as_deref().and_then(boolean) != Some(true)
        }) {
            return Ok(None);
        }
        match &self.projection {
            Projection::All => Ok(Some(Cow::Borrowed(input.payload.raw))),
            Projection::Value(expr) => {
                let Some(value) = expr.eval(input) else {
                    return Ok(Some(Cow::Borrowed(&[])));
                };
                if matches!(input.version, Version::V1) && value.is_array() {
                    return Ok(None);
                }
                input
                    .payload
                    .serialize(&value)
                    .map(|bytes| Some(Cow::Owned(bytes)))
                    .ok_or(ProjectionTooLarge)
            }
            Projection::Object { all, fields } => {
                let mut result = BTreeMap::new();
                if *all && !input.payload.raw.is_empty() {
                    let Some(object) = input.payload.json().and_then(Value::as_object) else {
                        return Ok(None);
                    };
                    input
                        .payload
                        .charge(object.len().saturating_mul(16))
                        .ok_or(ProjectionTooLarge)?;
                    result.extend(object.iter().map(|(key, value)| {
                        (key.as_str(), Projected::Value(Cow::Borrowed(value)))
                    }));
                }
                for (name, expr) in fields {
                    if let Some(value) = expr.eval(input) {
                        insert(&mut result, name, value, input.payload)
                            .ok_or(ProjectionTooLarge)?;
                    }
                }
                input
                    .payload
                    .serialize(&result)
                    .map(|bytes| Some(Cow::Owned(bytes)))
                    .ok_or(ProjectionTooLarge)
            }
        }
    }
}

#[derive(Clone)]
pub(super) enum Expr {
    Literal(Value),
    Undefined,
    WholePayload,
    Array(Vec<Expr>),
    Object(Vec<(String, Expr)>),
    ArrayIndex(Box<Expr>, Box<Expr>),
    Case {
        selector: Option<Box<Expr>>,
        branches: Vec<(Expr, Expr)>,
        default: Option<Box<Expr>>,
    },
    Predicate(Predicate, Box<Expr>),
    Cast(Cast, Box<Expr>),
    Call(Builtin, Vec<Expr>),
    Regexp(Box<regexp::Call>),
    Property(String),
    Member(Box<Expr>, String),
    Get(Box<Expr>, Box<Expr>),
    Topic(Option<Box<Expr>>),
    ClientId,
    Timestamp,
    Not(Box<Expr>),
    Negate(Box<Expr>),
    Binary(Op, Box<Expr>, Box<Expr>),
}

#[derive(Clone, Copy)]
pub(super) enum Predicate {
    Null,
    Undefined,
}

impl Expr {
    pub(super) fn template(source: &str, version: Version) -> Result<(Self, &str), &'static str> {
        let mut p = Parser::new(source, version)?;
        let expr = p.expression(0, 0)?;
        if p.token != Token::CloseObject {
            return Err("substitution must end in '}' after a supported expression");
        }
        Ok((expr, p.remaining))
    }

    pub(super) fn eval<'a>(&'a self, input: &'a Input<'_>) -> Option<Cow<'a, Value>> {
        input.payload.charge(16)?;
        let value = match self {
            Self::Literal(value) => Cow::Borrowed(value),
            Self::Undefined => return None,
            Self::WholePayload => Cow::Borrowed(input.payload.json()?),
            Self::Array(items) => {
                let mut values = Vec::with_capacity(items.len());
                for item in items {
                    values.push(match item.eval(input) {
                        Some(value) => input.payload.own(value)?,
                        None => Value::Null,
                    });
                }
                Cow::Owned(Value::Array(values))
            }
            Self::Object(fields) => {
                let mut values = Map::new();
                for (key, expr) in fields {
                    if let Some(value) = expr.eval(input) {
                        input.payload.charge(key.len())?;
                        values.insert(key.clone(), input.payload.own(value)?);
                    }
                }
                Cow::Owned(Value::Object(values))
            }
            Self::ArrayIndex(target, index) => {
                let target = target.eval(input)?;
                if !target.is_array() {
                    return None;
                }
                let index =
                    usize::try_from(integer(index.eval(input)?.as_ref(), input.version)?).ok()?;
                take_member(target, "", Some(index))?
            }
            Self::Case {
                selector,
                branches,
                default,
            } => {
                let selector = match selector {
                    Some(selector) => Some(selector.eval(input)?),
                    None => None,
                };
                for (test, then) in branches {
                    let Some(test) = test.eval(input) else {
                        continue;
                    };
                    let found = if let Some(selector) = &selector {
                        equal(selector, &test, input.payload)?
                    } else {
                        boolean(&test) == Some(true)
                    };
                    if found {
                        return then.eval(input);
                    }
                }
                return default.as_ref()?.eval(input);
            }
            Self::Predicate(predicate, arg) => {
                let arg = arg.eval(input);
                Cow::Owned(Value::Bool(match predicate {
                    Predicate::Null => arg.as_deref().is_some_and(Value::is_null),
                    Predicate::Undefined => arg.is_none(),
                }))
            }
            Self::Cast(cast, expr) => cast.eval(expr.eval(input)?, input)?,
            Self::Call(func, args) => func.eval(args, input)?,
            Self::Regexp(call) => call.eval(input)?,
            Self::Property(name) => {
                input.payload.charge(name.len())?;
                Cow::Borrowed(input.payload.json()?.get(name)?)
            }
            Self::Member(expr, name) => {
                let target = expr.eval(input)?;
                input.payload.charge(name.len())?;
                take_member(target, name, None)?
            }
            Self::Get(expr, key) => {
                let target = expr.eval(input)?;
                let key = key.eval(input)?;
                if target.is_object() {
                    let name = key.as_str()?;
                    input.payload.charge(name.len())?;
                    take_member(target, name, None)?
                } else {
                    let index = usize::try_from(coerce_int(&key)?).ok()?;
                    if let Value::String(text) = target.as_ref() {
                        input.payload.charge(text.len())?;
                        Cow::Owned(Value::String(text.chars().nth(index)?.to_string()))
                    } else {
                        take_member(target, "", Some(index))?
                    }
                }
            }
            Self::Topic(index) => {
                let topic = if let Some(index) = index {
                    let index = usize::try_from(coerce_int(index.eval(input)?.as_ref())?).ok()?;
                    input.payload.charge(input.topic.len())?;
                    input.topic.split('/').nth(index.checked_sub(1)?)?
                } else {
                    input.topic
                };
                input.payload.charge(topic.len())?;
                Cow::Owned(Value::String(topic.to_owned()))
            }
            Self::ClientId => {
                input.payload.charge(input.client_id.len())?;
                Cow::Owned(Value::String(input.client_id.to_owned()))
            }
            Self::Timestamp => Cow::Owned(Value::from(input.now.checked_mul(1000)?)),
            Self::Not(expr) => Cow::Owned(Value::Bool(!boolean(expr.eval(input)?.as_ref())?)),
            Self::Negate(expr) => {
                let value = expr.eval(input)?;
                Cow::Owned(if let Some(n) = integer(&value, input.version) {
                    from_integer(-n)?
                } else {
                    finite(-decimal(&value)?)?
                })
            }
            Self::Binary(op, left, right) => Cow::Owned(op.eval(
                left.eval(input)?.as_ref(),
                right.eval(input)?.as_ref(),
                input,
            )?),
        };
        if matches!(input.version, Version::V2)
            && let Value::Number(number) = value.as_ref()
            && number.is_f64()
            && let Some(n) = number.as_f64().and_then(whole)
        {
            return Some(Cow::Owned(from_integer(n)?));
        }
        Some(value)
    }
}

fn take_member<'a>(
    value: Cow<'a, Value>,
    key: &str,
    index: Option<usize>,
) -> Option<Cow<'a, Value>> {
    match (value, index) {
        (Cow::Borrowed(value), Some(index)) => Some(Cow::Borrowed(value.get(index)?)),
        (Cow::Borrowed(value), None) => Some(Cow::Borrowed(value.get(key)?)),
        (Cow::Owned(Value::Array(values)), Some(index)) => {
            Some(Cow::Owned(values.into_iter().nth(index)?))
        }
        (Cow::Owned(Value::Object(mut fields)), None) => Some(Cow::Owned(fields.remove(key)?)),
        _ => None,
    }
}

#[derive(Clone, Copy)]
pub(super) enum Op {
    Or,
    And,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    In,
    Add,
    Sub,
    Mul,
    Div,
    Mod,
}

impl Op {
    fn precedence(self) -> u8 {
        match self {
            Self::Or => 1,
            Self::And => 2,
            Self::Eq | Self::Ne | Self::Gt | Self::Ge | Self::Lt | Self::Le | Self::In => 4,
            Self::Add | Self::Sub => 5,
            Self::Mul | Self::Div | Self::Mod => 6,
        }
    }

    fn eval(self, left: &Value, right: &Value, input: &Input<'_>) -> Option<Value> {
        let version = input.version;
        match self {
            Self::And | Self::Or => {
                let (left, right) = (boolean(left)?, boolean(right)?);
                Some(Value::Bool(if matches!(self, Self::And) {
                    left && right
                } else {
                    left || right
                }))
            }
            Self::Eq | Self::Ne => Some(Value::Bool(
                equal(left, right, input.payload)? == matches!(self, Self::Eq),
            )),
            Self::In => {
                for value in right.as_array()? {
                    if equal(left, value, input.payload)? {
                        return Some(Value::Bool(true));
                    }
                }
                Some(Value::Bool(false))
            }
            Self::Gt | Self::Ge | Self::Lt | Self::Le => {
                let ordering = numeric_order(left, right)?;
                Some(Value::Bool(match self {
                    Self::Gt => ordering.is_gt(),
                    Self::Ge => !ordering.is_lt(),
                    Self::Lt => ordering.is_lt(),
                    Self::Le => !ordering.is_gt(),
                    _ => unreachable!(),
                }))
            }
            Self::Add if left.is_string() || right.is_string() => {
                let left = string(left, input)?;
                let right = string(right, input)?;
                ensure_size(left.len() + right.len(), input)?;
                let mut result = String::with_capacity(left.len() + right.len());
                result.push_str(&left);
                result.push_str(&right);
                Some(Value::String(result))
            }
            Self::Add | Self::Sub | Self::Mul | Self::Div | Self::Mod => {
                if let (Some(left), Some(right)) = (integer(left, version), integer(right, version))
                {
                    return from_integer(match self {
                        Self::Add => left.checked_add(right),
                        Self::Sub => left.checked_sub(right),
                        Self::Mul => left.checked_mul(right),
                        Self::Div => left.checked_div(right),
                        Self::Mod => left.checked_rem(right),
                        _ => unreachable!(),
                    }?);
                }
                let (left, right) = (decimal(left)?, decimal(right)?);
                let result = match self {
                    Self::Add => left + right,
                    Self::Sub => left - right,
                    Self::Mul => left * right,
                    Self::Div => left / right,
                    Self::Mod => left % right,
                    _ => unreachable!(),
                };
                if matches!(version, Version::V2)
                    && let Some(n) = whole(result)
                {
                    return from_integer(n);
                }
                finite(result)
            }
        }
    }
}

fn boolean(value: &Value) -> Option<bool> {
    if let Some(value) = value.as_bool() {
        Some(value)
    } else {
        let value = value.as_str()?;
        if value.eq_ignore_ascii_case("true") {
            Some(true)
        } else if value.eq_ignore_ascii_case("false") {
            Some(false)
        } else {
            None
        }
    }
}

fn json_integer(value: &Value) -> Option<i128> {
    value
        .as_i64()
        .map(i128::from)
        .or_else(|| value.as_u64().map(i128::from))
}

fn whole(value: f64) -> Option<i128> {
    // Use the exactly representable integer range when converting a binary float.
    if value.fract() == 0.0 && value.abs() <= (1_u64 << 53) as f64 {
        Some(value as i128)
    } else {
        None
    }
}

fn integer(value: &Value, version: Version) -> Option<i128> {
    json_integer(value).or_else(|| match version {
        Version::V1 => None,
        Version::V2 => whole(value.as_f64()?),
    })
}

fn from_integer(value: i128) -> Option<Value> {
    if let Ok(value) = i64::try_from(value) {
        Some(Value::from(value))
    } else {
        Some(Value::from(u64::try_from(value).ok()?))
    }
}

fn finite(value: f64) -> Option<Value> {
    Number::from_f64(value).map(Value::Number)
}

fn coerce_int(value: &Value) -> Option<i128> {
    json_integer(value).or_else(|| Some(decimal(value)?.trunc() as i128))
}

fn decimal(value: &Value) -> Option<f64> {
    if let Some(value) = value.as_f64() {
        return Some(value);
    }
    let value = value.as_str()?;
    if value.len() > 128 {
        return None;
    }
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let len = number_len(unsigned.as_bytes())?;
    if len == 0 || len != unsigned.len() {
        return None;
    }
    let value: f64 = value.parse().ok()?;
    value.is_finite().then_some(value)
}

fn numeric_order(left: &Value, right: &Value) -> Option<Ordering> {
    match (json_integer(left), json_integer(right)) {
        (Some(left), Some(right)) => Some(left.cmp(&right)),
        (Some(left), None) => Some(integer_decimal_order(left, decimal(right)?)),
        (None, Some(right)) => Some(integer_decimal_order(right, decimal(left)?).reverse()),
        (None, None) => decimal(left)?.partial_cmp(&decimal(right)?),
    }
}

fn integer_decimal_order(integer: i128, decimal: f64) -> Ordering {
    // The JSON integer is at most 64 bits. Compare in integer space so adjacent
    // integers stay distinct even if they round to the same binary64 value.
    let truncated = decimal as i128;
    integer.cmp(&truncated).then_with(|| {
        (truncated as f64)
            .partial_cmp(&decimal)
            .expect("finite decimal")
    })
}

fn equal(left: &Value, right: &Value, payload: &Payload<'_>) -> Option<bool> {
    payload.charge(8)?;
    Some(match (left, right) {
        (Value::Number(_), Value::Number(_)) => numeric_order(left, right)?.is_eq(),
        (Value::String(left), Value::String(right)) => {
            if left.len() == right.len() {
                payload.charge(left.len())?;
            }
            left == right
        }
        (Value::Array(left), Value::Array(right)) => {
            if left.len() != right.len() {
                return Some(false);
            }
            for (left, right) in left.iter().zip(right) {
                if !equal(left, right, payload)? {
                    return Some(false);
                }
            }
            true
        }
        (Value::Object(left), Value::Object(right)) => {
            if left.len() != right.len() {
                return Some(false);
            }
            for (left_key, left_value) in left {
                payload.charge(left_key.len())?;
                let Some(right_value) = right.get(left_key) else {
                    return Some(false);
                };
                if !equal(left_value, right_value, payload)? {
                    return Some(false);
                }
            }
            true
        }
        _ => left == right,
    })
}

pub(super) fn text<'a>(value: &'a Value, limit: usize, input: &Input<'_>) -> Option<Cow<'a, str>> {
    match value {
        Value::Null => None,
        Value::String(value) if value.len() <= limit => {
            input.payload.charge(value.len())?;
            Some(Cow::Borrowed(value))
        }
        Value::String(_) => None,
        _ => Some(Cow::Owned(
            String::from_utf8(encode_inner(value, limit, Some(input.payload))?).ok()?,
        )),
    }
}

fn string<'a>(value: &'a Value, input: &Input<'_>) -> Option<Cow<'a, str>> {
    match value {
        Value::Null => None,
        Value::String(value) => Some(Cow::Borrowed(value)),
        _ => {
            let Some(bytes) = input.payload.serialize(value) else {
                input.payload.budget.set(None);
                return None;
            };
            Some(Cow::Owned(String::from_utf8(bytes).ok()?))
        }
    }
}

fn ensure_size(len: usize, input: &Input<'_>) -> Option<()> {
    if len > MAX_PAYLOAD {
        input.payload.budget.set(None);
        return None;
    }
    input.payload.charge(len)
}

pub(super) fn encode(value: &impl Serialize, limit: usize) -> Option<Vec<u8>> {
    encode_inner(value, limit, None)
}

fn encode_inner(
    value: &impl Serialize,
    limit: usize,
    payload: Option<&Payload<'_>>,
) -> Option<Vec<u8>> {
    struct Output<'a, 'raw> {
        buffer: Vec<u8>,
        limit: usize,
        payload: Option<&'a Payload<'raw>>,
    }
    impl Write for Output<'_, '_> {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() > self.limit - self.buffer.len() {
                return Err(io::Error::other("rule output exceeds size limit"));
            }
            if self
                .payload
                .is_some_and(|payload| payload.charge(bytes.len()).is_none())
            {
                return Err(io::Error::other("rule evaluation exceeds processing limit"));
            }
            self.buffer.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut output = Output {
        buffer: Vec::new(),
        limit,
        payload,
    };
    serde_json::to_writer(&mut output, value).ok()?;
    Some(output.buffer)
}

#[derive(PartialEq)]
enum Token<'a> {
    End,
    Word(&'a str),
    String(String, char),
    Number(&'a str),
    Open,
    Close,
    Comma,
    Dot,
    Star,
    Plus,
    Minus,
    Slash,
    Percent,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    Semicolon,
    OpenArray,
    CloseArray,
    OpenObject,
    CloseObject,
    Colon,
}

struct Parser<'a> {
    remaining: &'a str,
    token: Token<'a>,
    tokens: usize,
    version: Version,
}

impl<'a> Parser<'a> {
    fn new(source: &'a str, version: Version) -> Result<Self, &'static str> {
        let (token, remaining) = next_token(source)?;
        Ok(Self {
            token,
            remaining,
            tokens: 1,
            version,
        })
    }

    fn advance(&mut self) -> Result<Token<'a>, &'static str> {
        if self.tokens == MAX_TOKENS {
            return Err("SQL expression is too complex");
        }
        self.tokens += 1;
        let (token, rest) = next_token(self.remaining)?;
        self.remaining = rest;
        Ok(std::mem::replace(&mut self.token, token))
    }

    fn take(&mut self, token: &Token<'_>) -> Result<bool, &'static str> {
        if &self.token == token {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn require(&mut self, token: &Token<'_>) -> Result<(), &'static str> {
        self.take(token)?
            .then_some(())
            .ok_or("unexpected SQL expression syntax")
    }

    fn take_keyword(&mut self, keyword: &str) -> Result<bool, &'static str> {
        if self.keyword(keyword) {
            self.advance()?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn keyword(&self, keyword: &str) -> bool {
        matches!(self.token, Token::Word(word) if word.eq_ignore_ascii_case(keyword))
    }

    fn require_keyword(&mut self, keyword: &str) -> Result<(), &'static str> {
        self.take_keyword(keyword)?
            .then_some(())
            .ok_or("expected a SQL keyword")
    }

    fn name(&mut self) -> Result<&'a str, &'static str> {
        // After a dot or explicit AS, a word names a JSON key (or a CAST type).
        // Keywords remain reserved when parsing standalone expressions.
        if let Token::Word(word) = self.advance()? {
            return Ok(word);
        }
        Err("expected a SQL name")
    }

    fn projection(&mut self) -> Result<Projection, &'static str> {
        if self.take_keyword("VALUE")? {
            return self.expression(0, 0).map(|expr| match expr {
                Expr::WholePayload => Projection::All,
                _ => Projection::Value(expr),
            });
        }
        let mut all = false;
        let mut fields: Vec<(Vec<String>, Expr)> = Vec::new();
        loop {
            let expr = self.expression(0, 0)?;
            if self.take_keyword("AS")? {
                let mut alias = vec![self.name()?.to_owned()];
                while self.take(&Token::Dot)? {
                    if alias.len() == MAX_DEPTH {
                        return Err("projection alias exceeds the nesting limit");
                    }
                    alias.push(self.name()?.to_owned());
                }
                if fields
                    .iter()
                    .any(|(other, _)| alias.starts_with(other) || other.starts_with(&alias))
                {
                    return Err("conflicting projection aliases");
                }
                fields.push((alias, expr));
            } else {
                match expr {
                    Expr::WholePayload if !all => all = true,
                    Expr::WholePayload => return Err("duplicate wildcard projection"),
                    Expr::Property(name) => {
                        if fields.iter().any(|(other, _)| other[0] == name) {
                            return Err("conflicting projection aliases");
                        }
                        fields.push((vec![name.clone()], Expr::Property(name)));
                    }
                    expr @ Expr::Object(_)
                        if !all && fields.is_empty() && self.token != Token::Comma =>
                    {
                        return Ok(Projection::Value(expr));
                    }
                    _ => return Err("a computed projection or nested property needs an AS alias"),
                }
            }
            if !self.take(&Token::Comma)? {
                break;
            }
        }
        if all && fields.is_empty() {
            Ok(Projection::All)
        } else {
            Ok(Projection::Object { all, fields })
        }
    }

    fn expression(&mut self, min_precedence: u8, depth: usize) -> Result<Expr, &'static str> {
        if depth == MAX_DEPTH {
            return Err("SQL expression exceeds the nesting limit");
        }
        let mut expr = match self.advance()? {
            Token::Open => {
                let inner = self.expression(0, depth + 1)?;
                self.require(&Token::Close)?;
                inner
            }
            Token::Star => Expr::WholePayload,
            Token::OpenArray => {
                self.require_v2()?;
                Expr::Array(self.list(Token::CloseArray, depth + 1)?)
            }
            Token::OpenObject => {
                self.require_v2()?;
                self.object(depth + 1)?
            }
            Token::String(text, _) => Expr::Literal(Value::String(text)),
            Token::Number(text) => Expr::Literal(Value::Number(
                text.parse().map_err(|_| "invalid SQL number literal")?,
            )),
            Token::Minus => Expr::Negate(Box::new(self.expression(7, depth + 1)?)),
            Token::Word(word) if word.eq_ignore_ascii_case("NOT") => {
                Expr::Not(Box::new(self.expression(3, depth + 1)?))
            }
            Token::Word(word) if word.eq_ignore_ascii_case("NULL") => Expr::Literal(Value::Null),
            Token::Word(word) if word.eq_ignore_ascii_case("UNDEFINED") => Expr::Undefined,
            Token::Word(word) if word.eq_ignore_ascii_case("CASE") => self.case(depth + 1)?,
            Token::Word(word) if word.eq_ignore_ascii_case("TRUE") => {
                Expr::Literal(Value::Bool(true))
            }
            Token::Word(word) if word.eq_ignore_ascii_case("FALSE") => {
                Expr::Literal(Value::Bool(false))
            }
            Token::Word(word) if self.take(&Token::Open)? => self.function(word, depth + 1)?,
            Token::Word(word) if !reserved(word) => Expr::Property(word.to_owned()),
            _ => return Err("expected a supported SQL expression"),
        };
        loop {
            if self.take(&Token::Dot)? {
                expr = Expr::Member(Box::new(expr), self.name()?.to_owned());
            } else if self.take(&Token::OpenArray)? {
                let key = self.expression(0, depth + 1)?;
                self.require(&Token::CloseArray)?;
                expr = Expr::ArrayIndex(Box::new(expr), Box::new(key));
            } else {
                break;
            }
        }
        loop {
            if min_precedence <= 4 && self.take_keyword("IS")? {
                let negate = self.take_keyword("NOT")?;
                let predicate = if self.take_keyword("NULL")? {
                    Predicate::Null
                } else if self.take_keyword("UNDEFINED")? {
                    Predicate::Undefined
                } else {
                    return Err("IS supports NULL or UNDEFINED");
                };
                expr = Expr::Predicate(predicate, Box::new(expr));
                if negate {
                    expr = Expr::Not(Box::new(expr));
                }
                continue;
            }
            let negate = min_precedence <= 4 && self.take_keyword("NOT")?;
            if negate && !self.keyword("IN") {
                return Err("unsupported SQL operator after NOT");
            }
            let Some(op) = self.operator() else { break };
            let precedence = op.precedence();
            if precedence < min_precedence {
                break;
            }
            self.advance()?;
            let right = self.expression(precedence + 1, depth + 1)?;
            expr = Expr::Binary(op, Box::new(expr), Box::new(right));
            if negate {
                expr = Expr::Not(Box::new(expr));
            }
        }
        Ok(expr)
    }

    fn require_v2(&self) -> Result<(), &'static str> {
        if matches!(self.version, Version::V2) {
            Ok(())
        } else {
            Err("expression requires AWS IoT SQL version 2016-03-23")
        }
    }

    fn list(&mut self, close: Token<'_>, depth: usize) -> Result<Vec<Expr>, &'static str> {
        let mut values = Vec::new();
        if !self.take(&close)? {
            loop {
                values.push(self.expression(0, depth)?);
                if !self.take(&Token::Comma)? {
                    break;
                }
            }
            self.require(&close)?;
        }
        Ok(values)
    }

    fn object(&mut self, depth: usize) -> Result<Expr, &'static str> {
        let mut fields = Vec::new();
        if !self.take(&Token::CloseObject)? {
            loop {
                let Token::String(key, _) = self.advance()? else {
                    return Err("object literal keys must be quoted");
                };
                self.require(&Token::Colon)?;
                if fields.iter().any(|(existing, _)| existing == &key) {
                    return Err("duplicate object literal key");
                }
                fields.push((key, self.expression(0, depth)?));
                if !self.take(&Token::Comma)? {
                    break;
                }
            }
            self.require(&Token::CloseObject)?;
        }
        Ok(Expr::Object(fields))
    }

    fn case(&mut self, depth: usize) -> Result<Expr, &'static str> {
        let selector = if self.keyword("WHEN") {
            None
        } else {
            Some(Box::new(self.expression(0, depth)?))
        };
        self.require_keyword("WHEN")?;
        let mut branches = Vec::new();
        loop {
            let condition = self.expression(0, depth)?;
            self.require_keyword("THEN")?;
            branches.push((condition, self.expression(0, depth)?));
            if !self.take_keyword("WHEN")? {
                break;
            }
        }
        let default = if self.take_keyword("ELSE")? {
            Some(Box::new(self.expression(0, depth)?))
        } else {
            None
        };
        self.require_keyword("END")?;
        Ok(Expr::Case {
            selector,
            branches,
            default,
        })
    }

    fn function(&mut self, name: &str, depth: usize) -> Result<Expr, &'static str> {
        if name.eq_ignore_ascii_case("topic") {
            let index = if self.token == Token::Close {
                None
            } else {
                Some(Box::new(self.expression(0, depth)?))
            };
            self.require(&Token::Close)?;
            Ok(Expr::Topic(index))
        } else if name.eq_ignore_ascii_case("clientid") {
            self.require(&Token::Close)?;
            Ok(Expr::ClientId)
        } else if name.eq_ignore_ascii_case("timestamp") {
            self.require(&Token::Close)?;
            Ok(Expr::Timestamp)
        } else if name.eq_ignore_ascii_case("get") {
            let object = Box::new(self.expression(0, depth)?);
            self.require(&Token::Comma)?;
            let key = Box::new(self.expression(0, depth)?);
            self.require(&Token::Close)?;
            Ok(Expr::Get(object, key))
        } else if name.eq_ignore_ascii_case("cast") {
            let expression = self.expression(0, depth)?;
            self.require_keyword("AS")?;
            let cast = Cast::parse(self.name()?, self.version)?;
            self.require(&Token::Close)?;
            Ok(Expr::Cast(cast, Box::new(expression)))
        } else if let Some(op) = regexp::Operation::parse(name) {
            let args = self.list(Token::Close, depth)?;
            Ok(Expr::Regexp(Box::new(regexp::Call::new(op, args)?)))
        } else {
            let function =
                Builtin::parse(name, self.version).ok_or("unsupported SQL function or version")?;
            let args = self.list(Token::Close, depth)?;
            function.validate(&args)?;
            Ok(Expr::Call(function, args))
        }
    }

    fn operator(&self) -> Option<Op> {
        Some(match self.token {
            Token::Word(word) if word.eq_ignore_ascii_case("OR") => Op::Or,
            Token::Word(word) if word.eq_ignore_ascii_case("AND") => Op::And,
            Token::Word(word) if word.eq_ignore_ascii_case("IN") => Op::In,
            Token::Eq => Op::Eq,
            Token::Ne => Op::Ne,
            Token::Gt => Op::Gt,
            Token::Ge => Op::Ge,
            Token::Lt => Op::Lt,
            Token::Le => Op::Le,
            Token::Plus => Op::Add,
            Token::Minus => Op::Sub,
            Token::Star => Op::Mul,
            Token::Slash => Op::Div,
            Token::Percent => Op::Mod,
            _ => return None,
        })
    }
}

fn reserved(word: &str) -> bool {
    [
        "SELECT",
        "VALUE",
        "FROM",
        "WHERE",
        "AS",
        "AND",
        "OR",
        "NOT",
        "IN",
        "NULL",
        "TRUE",
        "FALSE",
        "SET",
        "CASE",
        "WHEN",
        "THEN",
        "ELSE",
        "END",
        "EXISTS",
        "IS",
        "UNDEFINED",
    ]
    .iter()
    .any(|keyword| word.eq_ignore_ascii_case(keyword))
}

fn number_len(bytes: &[u8]) -> Option<usize> {
    let mut len = bytes.iter().take_while(|b| b.is_ascii_digit()).count();
    if len == 0 {
        return Some(0);
    }
    if bytes.get(len) == Some(&b'.') && bytes.get(len + 1).is_some_and(u8::is_ascii_digit) {
        len += 1;
        len += bytes[len..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
    }
    if matches!(bytes.get(len), Some(b'e' | b'E')) {
        len += 1;
        if matches!(bytes.get(len), Some(b'-' | b'+')) {
            len += 1;
        }
        let digits = bytes[len..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return None;
        }
        len += digits;
    }
    Some(len)
}

fn next_token(source: &str) -> Result<(Token<'_>, &str), &'static str> {
    let source = source.trim_start();
    let bytes = source.as_bytes();
    let Some(&first) = bytes.first() else {
        return Ok((Token::End, source));
    };
    let (token, len) = match first {
        b'\'' => {
            let quote = '\'';
            let mut start = 1;
            let mut value = String::new();
            loop {
                let end = source[start..]
                    .find(quote)
                    .ok_or("unterminated SQL string")?
                    + start;
                value.push_str(&source[start..end]);
                if bytes.get(end + 1) != Some(&first) {
                    break (Token::String(value, quote), end + 1);
                }
                value.push(quote);
                start = end + 2;
            }
        }
        b'"' => {
            let mut index = 1;
            loop {
                match *bytes.get(index).ok_or("unterminated SQL string")? {
                    b'"' => break,
                    b'\\' => index += 2,
                    _ => index += 1,
                }
            }
            let text = serde_json::from_str(&source[..=index])
                .map_err(|_| "invalid double-quoted SQL string")?;
            (Token::String(text, '"'), index + 1)
        }
        b'0'..=b'9' => {
            let len = number_len(bytes).ok_or("invalid SQL number literal")?;
            (Token::Number(&source[..len]), len)
        }
        b'a'..=b'z' | b'A'..=b'Z' | b'_' => {
            let len = bytes
                .iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_')
                .count();
            (Token::Word(&source[..len]), len)
        }
        b'(' => (Token::Open, 1),
        b')' => (Token::Close, 1),
        b'[' => (Token::OpenArray, 1),
        b']' => (Token::CloseArray, 1),
        b'{' => (Token::OpenObject, 1),
        b':' => (Token::Colon, 1),
        b',' => (Token::Comma, 1),
        b'.' => (Token::Dot, 1),
        b'*' => (Token::Star, 1),
        b'+' => (Token::Plus, 1),
        b'-' => (Token::Minus, 1),
        b'/' => (Token::Slash, 1),
        b'%' => (Token::Percent, 1),
        b'=' => (Token::Eq, 1),
        b'!' if bytes.get(1) == Some(&b'=') => (Token::Ne, 2),
        b'<' if bytes.get(1) == Some(&b'>') => (Token::Ne, 2),
        b'<' if bytes.get(1) == Some(&b'=') => (Token::Le, 2),
        b'>' if bytes.get(1) == Some(&b'=') => (Token::Ge, 2),
        b'<' => (Token::Lt, 1),
        b'>' => (Token::Gt, 1),
        b';' => (Token::Semicolon, 1),
        b'}' => (Token::CloseObject, 1),
        _ => return Err("unexpected or unsupported SQL token"),
    };
    Ok((token, &source[len..]))
}
