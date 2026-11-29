use std::borrow::Cow;

use regex::{Captures, Regex, RegexBuilder};
use serde_json::Value;

use super::{Expr, Input, builtins::append, string};

const MAX_PATTERN: usize = 256;
const MAX_PROGRAM: usize = 32 * 1024;
const MAX_REPLACEMENT: usize = 1024;

#[derive(Clone, Copy)]
pub(super) enum Operation {
    Matches,
    Substr,
    Replace,
}

impl Operation {
    pub(super) fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("regexp_matches") {
            Some(Self::Matches)
        } else if name.eq_ignore_ascii_case("regexp_substr") {
            Some(Self::Substr)
        } else if name.eq_ignore_ascii_case("regexp_replace") {
            Some(Self::Replace)
        } else {
            None
        }
    }
}

#[derive(Clone)]
enum Pattern {
    // An invalid expression evaluates to Undefined, including after snapshot restore.
    Compiled(Option<Regex>),
    Dynamic(Expr),
}

#[derive(Clone)]
pub(in crate::rules) struct Call {
    op: Operation,
    text: Expr,
    pattern: Pattern,
    replacement: Option<Expr>,
}

fn compile(source: &str) -> Option<Regex> {
    if source.len() > MAX_PATTERN {
        return None;
    }
    RegexBuilder::new(source)
        .size_limit(MAX_PROGRAM)
        .dfa_size_limit(MAX_PROGRAM)
        .nest_limit(24)
        .build()
        .ok()
}

impl Call {
    pub(super) fn new(op: Operation, mut args: Vec<Expr>) -> Result<Self, &'static str> {
        let replace = matches!(op, Operation::Replace);
        if args.len() != 2 + usize::from(replace) {
            return Err("wrong number of regexp arguments");
        }
        let replacement = replace.then(|| args.pop().unwrap());
        let pattern = match args.pop().unwrap() {
            Expr::Literal(Value::String(pattern)) => Pattern::Compiled(compile(&pattern)),
            expr => Pattern::Dynamic(expr),
        };
        Ok(Self {
            op,
            text: args.pop().unwrap(),
            pattern,
            replacement,
        })
    }

    pub(super) fn eval<'a>(&'a self, input: &'a Input<'_>) -> Option<Cow<'a, Value>> {
        let dynamic;
        let regex = match &self.pattern {
            Pattern::Compiled(r) => r.as_ref()?,
            Pattern::Dynamic(expr) => {
                let pattern = expr.eval(input)?;
                let source = string(&pattern, input)?;
                input.payload.charge(MAX_PROGRAM)?;
                dynamic = compile(&source)?;
                &dynamic
            }
        };
        let value = self.text.eval(input)?;
        let text = string(&value, input)?;
        // Iterating captures can rescan a suffix. Charge each search, not only each match.
        let scan = |n: usize| {
            input
                .payload
                .charge((n + 1).saturating_mul(regex.as_str().len().max(1)))
        };
        scan(text.len())?;
        let result = match self.op {
            Operation::Matches => Value::Bool(regex.is_match(&text)),
            Operation::Substr => {
                let found = regex.find(&text)?.as_str();
                input.payload.charge(found.len())?;
                Value::String(found.to_owned())
            }
            Operation::Replace => {
                let replacement = self.replacement.as_ref()?.eval(input)?;
                let replacement = string(&replacement, input)?;
                if replacement.len() > MAX_REPLACEMENT {
                    return None;
                }
                input.payload.charge(replacement.len())?;
                let parts = replacement_parts(&replacement, regex.captures_len())?;
                let mut matches = regex.captures_iter(&text);
                let Some(mut caps) = matches.next() else {
                    return if value.is_string() {
                        Some(value)
                    } else {
                        Some(Cow::Owned(Value::String(text.into_owned())))
                    };
                };
                let mut out = String::new();
                let mut end = 0;
                loop {
                    let found = caps.get(0)?;
                    append(&mut out, &text[end..found.start()], input)?;
                    input.payload.charge(parts.len())?;
                    for part in &parts {
                        append(&mut out, part.text(&caps), input)?;
                    }
                    end = found.end();
                    scan(text.len() - end)?;
                    let Some(next) = matches.next() else { break };
                    caps = next;
                }
                append(&mut out, &text[end..], input)?;
                Value::String(out)
            }
        };
        Some(Cow::Owned(result))
    }
}

enum Part<'a> {
    Literal(&'a str),
    Group(usize),
}

impl<'a> Part<'a> {
    fn text<'b>(&'b self, caps: &Captures<'b>) -> &'b str {
        match self {
            Self::Literal(s) => s,
            Self::Group(i) => caps.get(*i).map_or("", |m| m.as_str()),
        }
    }
}

fn replacement_parts(mut text: &str, groups: usize) -> Option<Vec<Part<'_>>> {
    let mut parts = Vec::new();
    while let Some(at) = text.find(['$', '\\']) {
        if at != 0 {
            parts.push(Part::Literal(&text[..at]));
        }
        let escape = text.as_bytes()[at] == b'\\';
        text = &text[at + 1..];
        if escape {
            let n = text.chars().next()?.len_utf8();
            parts.push(Part::Literal(&text[..n]));
            text = &text[n..];
        } else {
            let mut digits = text.bytes().take_while(u8::is_ascii_digit);
            let mut index = usize::from(digits.next()? - b'0');
            if index >= groups {
                return None;
            }
            text = &text[1..];
            for digit in digits {
                let next = index * 10 + usize::from(digit - b'0');
                if next >= groups {
                    break;
                }
                index = next;
                text = &text[1..];
            }
            parts.push(Part::Group(index));
        }
    }
    if !text.is_empty() {
        parts.push(Part::Literal(text));
    }
    Some(parts)
}
