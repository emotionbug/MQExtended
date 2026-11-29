use std::borrow::Cow;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ring::digest;
use serde_json::Value;
use sha2::Digest as _;

use super::{
    Expr, Input, MAX_PAYLOAD, Op, Version, boolean, coerce_int, decimal, ensure_size, finite,
    from_integer, json_integer, string,
};

#[derive(Clone, Copy)]
pub(in crate::rules) enum Cast {
    String,
    Int,
    Decimal,
    Bool,
}

impl Cast {
    pub(super) fn parse(name: &str, version: Version) -> Result<Self, &'static str> {
        let kind = match name.to_ascii_lowercase().as_str() {
            "string" | "nvarchar" | "text" | "ntext" | "varchar" => Self::String,
            "int" | "integer" => Self::Int,
            "double" => Self::Decimal,
            "decimal" if matches!(version, Version::V2) => Self::Decimal,
            "bool" | "boolean" if matches!(version, Version::V2) => Self::Bool,
            _ => return Err("unsupported CAST type or SQL version"),
        };
        Ok(kind)
    }

    pub(super) fn eval<'a>(
        self,
        value: Cow<'a, Value>,
        input: &Input<'_>,
    ) -> Option<Cow<'a, Value>> {
        Some(match self {
            Self::String => {
                if value.is_string() {
                    return Some(value);
                }
                Cow::Owned(Value::String(string(&value, input)?.into_owned()))
            }
            Self::Int => Cow::Owned(from_integer(
                json_integer(&value)
                    .or_else(|| value.as_bool().map(i128::from))
                    .or_else(|| Some(decimal(&value)?.floor() as i128))?,
            )?),
            Self::Decimal => Cow::Owned(finite(
                value
                    .as_bool()
                    .map(|value| f64::from(u8::from(value)))
                    .or_else(|| decimal(&value))?,
            )?),
            Self::Bool => Cow::Owned(Value::Bool(if value.is_number() {
                value.as_f64()? != 0.0
            } else {
                boolean(&value)?
            })),
        })
    }
}

#[derive(Clone, Copy)]
pub(in crate::rules) enum Builtin {
    Abs,
    AccountId,
    BinaryMath(fn(f64, f64) -> f64),
    BitAnd,
    BitOr,
    BitXor,
    Ceil,
    Chr,
    Concat,
    Decode,
    Encode,
    EndsWith,
    Floor,
    GetOrDefault,
    Hash(fn(&[u8]) -> String),
    IndexOf,
    IsNull,
    IsUndefined,
    Length,
    Lower,
    Lpad,
    Ltrim,
    Mod,
    Nanvl,
    NumBytes,
    Replace,
    Round,
    Rpad,
    Rtrim,
    Sign,
    SqlVersion,
    StartsWith,
    Substring,
    Trim,
    UnaryMath(fn(f64) -> f64),
    Upper,
}

impl Builtin {
    pub(super) fn parse(name: &str, version: Version) -> Option<Self> {
        let function = match name.to_ascii_lowercase().as_str() {
            "abs" => Self::Abs,
            "accountid" => Self::AccountId,
            "acos" => Self::UnaryMath(libm::acos),
            "asin" => Self::UnaryMath(libm::asin),
            "atan" => Self::UnaryMath(libm::atan),
            "atan2" => Self::BinaryMath(libm::atan2),
            "bitand" => Self::BitAnd,
            "bitor" => Self::BitOr,
            "bitxor" => Self::BitXor,
            "ceil" => Self::Ceil,
            "chr" => Self::Chr,
            "concat" => Self::Concat,
            "cos" => Self::UnaryMath(libm::cos),
            "cosh" => Self::UnaryMath(libm::cosh),
            "decode" => Self::Decode,
            "encode" => Self::Encode,
            "endswith" => Self::EndsWith,
            "exp" => Self::UnaryMath(libm::exp),
            "floor" => Self::Floor,
            "get_or_default" => Self::GetOrDefault,
            "md5" => Self::Hash(|s| hex::encode(md5::Md5::digest(s))),
            "sha1" => {
                Self::Hash(|s| hex::encode(digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, s)))
            }
            "sha224" => Self::Hash(|s| hex::encode(sha2::Sha224::digest(s))),
            "sha256" => Self::Hash(|s| hex::encode(digest::digest(&digest::SHA256, s))),
            "sha384" => Self::Hash(|s| hex::encode(digest::digest(&digest::SHA384, s))),
            "sha512" => Self::Hash(|s| hex::encode(digest::digest(&digest::SHA512, s))),
            "indexof" => Self::IndexOf,
            "isnull" => Self::IsNull,
            "isundefined" => Self::IsUndefined,
            "length" => Self::Length,
            "ln" => Self::UnaryMath(libm::log),
            "log" => Self::UnaryMath(libm::log10),
            "lower" => Self::Lower,
            "lpad" => Self::Lpad,
            "ltrim" => Self::Ltrim,
            "mod" | "remainder" => Self::Mod,
            "nanvl" => Self::Nanvl,
            "numbytes" => Self::NumBytes,
            "power" => Self::BinaryMath(libm::pow),
            "replace" => Self::Replace,
            "round" => Self::Round,
            "rpad" => Self::Rpad,
            "rtrim" => Self::Rtrim,
            "sign" => Self::Sign,
            "sin" => Self::UnaryMath(libm::sin),
            "sinh" => Self::UnaryMath(libm::sinh),
            "sqrt" => Self::UnaryMath(f64::sqrt),
            "sql_version" => Self::SqlVersion,
            "startswith" => Self::StartsWith,
            "substring" => Self::Substring,
            "tan" => Self::UnaryMath(libm::tan),
            "tanh" => Self::UnaryMath(libm::tanh),
            "trim" => Self::Trim,
            "upper" => Self::Upper,
            _ => return None,
        };
        if matches!(version, Version::V1)
            && matches!(
                function,
                Self::Decode
                    | Self::Encode
                    | Self::GetOrDefault
                    | Self::IndexOf
                    | Self::IsNull
                    | Self::IsUndefined
                    | Self::Length
                    | Self::NumBytes
            )
        {
            return None;
        }
        Some(function)
    }

    pub(super) fn validate(self, args: &[Expr]) -> Result<(), &'static str> {
        let (min, max) = match self {
            Self::AccountId | Self::SqlVersion => (0, 0),
            Self::GetOrDefault => (1, 2),
            Self::Concat => (0, usize::MAX),
            Self::Substring => (2, 3),
            Self::Replace => (3, 3),
            Self::BinaryMath(_)
            | Self::BitAnd
            | Self::BitOr
            | Self::BitXor
            | Self::Decode
            | Self::Encode
            | Self::EndsWith
            | Self::IndexOf
            | Self::Lpad
            | Self::Mod
            | Self::Nanvl
            | Self::Rpad
            | Self::StartsWith => (2, 2),
            _ => (1, 1),
        };
        if !(min..=max).contains(&args.len()) {
            return Err("wrong number of SQL function arguments");
        }
        if matches!(self, Self::Encode | Self::Decode)
            && !matches!(&args[1], Expr::Literal(Value::String(scheme)) if scheme == "base64")
        {
            return Err("only the literal 'base64' scheme is supported");
        }
        Ok(())
    }

    pub(super) fn eval<'a>(self, args: &'a [Expr], input: &'a Input<'_>) -> Option<Cow<'a, Value>> {
        let arg = |index: usize| args.get(index)?.eval(input);
        let value = match self {
            Self::AccountId => Value::String(input.account.to_owned()),
            Self::UnaryMath(f) => finite(f(decimal(arg(0)?.as_ref())?))?,
            Self::BinaryMath(f) => {
                finite(f(decimal(arg(0)?.as_ref())?, decimal(arg(1)?.as_ref())?))?
            }
            Self::IsNull => Value::Bool(arg(0).as_deref().is_some_and(Value::is_null)),
            Self::IsUndefined => Value::Bool(arg(0).is_none()),
            Self::GetOrDefault | Self::Nanvl => {
                return arg(0).filter(|value| !value.is_null()).or_else(|| arg(1));
            }
            Self::SqlVersion => Value::String(
                match input.version {
                    Version::V1 => "2015-10-08",
                    Version::V2 => "2016-03-23",
                }
                .to_owned(),
            ),
            Self::Concat => return concat(args, input),
            Self::Encode => {
                let value;
                let natural;
                let bytes = if matches!(args[0], Expr::WholePayload) {
                    input.payload.raw()
                } else {
                    value = arg(0)?;
                    natural = string(&value, input)?;
                    natural.as_bytes()
                };
                let encoded_size = bytes.len().div_ceil(3).checked_mul(4)?;
                ensure_size(encoded_size, input)?;
                Value::String(STANDARD.encode(bytes))
            }
            Self::Decode => {
                let value = arg(0)?;
                let value = value.as_str()?;
                input.payload.charge(value.len())?;
                match STANDARD
                    .decode(value)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok())
                {
                    Some(decoded) => {
                        input.payload.charge(decoded.len())?;
                        serde_json::from_str(&decoded).unwrap_or(Value::String(decoded))
                    }
                    None => Value::Null,
                }
            }
            Self::Abs | Self::Ceil | Self::Floor | Self::Round | Self::Sign => {
                let arg = arg(0)?;
                if let Some(n) = json_integer(&arg) {
                    from_integer(match self {
                        Self::Abs => n.abs(),
                        Self::Sign => n.signum(),
                        _ => n,
                    })?
                } else {
                    let n = decimal(&arg)?;
                    match self {
                        Self::Abs => finite(n.abs())?,
                        Self::Ceil => from_integer(n.ceil() as i128)?,
                        Self::Floor => from_integer(n.floor() as i128)?,
                        Self::Round => from_integer(n.round() as i128)?,
                        Self::Sign => Value::from(if n == 0.0 {
                            0
                        } else if n < 0.0 {
                            -1
                        } else {
                            1
                        }),
                        _ => unreachable!(),
                    }
                }
            }
            Self::BitAnd | Self::BitOr | Self::BitXor => {
                let left = floor_int(arg(0)?.as_ref())?;
                let right = floor_int(arg(1)?.as_ref())?;
                from_integer(match self {
                    Self::BitAnd => left & right,
                    Self::BitOr => left | right,
                    Self::BitXor => left ^ right,
                    _ => unreachable!(),
                })?
            }
            Self::Mod => Op::Mod.eval(arg(0)?.as_ref(), arg(1)?.as_ref(), input)?,
            Self::Chr => {
                let n = u8::try_from(floor_int(arg(0)?.as_ref())?).ok()?;
                n.is_ascii().then_some(())?;
                Value::String(char::from(n).to_string())
            }
            Self::Lower
            | Self::Upper
            | Self::Trim
            | Self::Ltrim
            | Self::Rtrim
            | Self::Length
            | Self::NumBytes
            | Self::Hash(_) => {
                let value = arg(0)?;
                let value = string(&value, input)?;
                input.payload.charge(value.len())?;
                match self {
                    Self::Lower => Value::String(change_case(&value, input, false)?),
                    Self::Upper => Value::String(change_case(&value, input, true)?),
                    Self::Trim | Self::Ltrim | Self::Rtrim => {
                        let trimmed = match self {
                            Self::Trim => value.trim(),
                            Self::Ltrim => value.trim_start_matches([' ', '\t']),
                            Self::Rtrim => value.trim_end_matches([' ', '\t']),
                            _ => unreachable!(),
                        };
                        input.payload.charge(trimmed.len())?;
                        Value::String(trimmed.to_owned())
                    }
                    Self::Length => Value::from(value.chars().count()),
                    Self::NumBytes => Value::from(value.len()),
                    Self::Hash(encode_digest) => Value::String(encode_digest(value.as_bytes())),
                    _ => unreachable!(),
                }
            }
            Self::StartsWith | Self::EndsWith | Self::IndexOf => {
                let (left, right) = (arg(0)?, arg(1)?);
                let (left, right) = (string(&left, input)?, string(&right, input)?);
                input
                    .payload
                    .charge(left.len().saturating_add(right.len()))?;
                match self {
                    Self::StartsWith => Value::Bool(left.starts_with(right.as_ref())),
                    Self::EndsWith => Value::Bool(left.ends_with(right.as_ref())),
                    Self::IndexOf => {
                        let index = if let Some(i) = left.find(right.as_ref()) {
                            input.payload.charge(i)?;
                            left[..i].chars().count() as i64
                        } else {
                            -1
                        };
                        Value::from(index)
                    }
                    _ => unreachable!(),
                }
            }
            Self::Lpad | Self::Rpad | Self::Substring => {
                let value = arg(0)?;
                let value = string(&value, input)?;
                let position = arg(1)?;
                if matches!(self, Self::Substring) {
                    input.payload.charge(value.len())?;
                    let start = character_offset(&value, coerce_int(&position)?);
                    let end = if args.len() == 3 {
                        input.payload.charge(value.len())?;
                        character_offset(&value, coerce_int(arg(2)?.as_ref())?)
                    } else {
                        value.len()
                    };
                    let slice = &value[start..end.max(start)];
                    input.payload.charge(slice.len())?;
                    Value::String(slice.to_owned())
                } else {
                    let padding = floor_int(&position)?.clamp(0, 1000) as usize;
                    ensure_size(value.len() + padding, input)?;
                    let mut output = String::with_capacity(value.len() + padding);
                    if matches!(self, Self::Rpad) {
                        output.push_str(&value);
                    }
                    output.extend(std::iter::repeat_n(' ', padding));
                    if matches!(self, Self::Lpad) {
                        output.push_str(&value);
                    }
                    Value::String(output)
                }
            }
            Self::Replace => {
                let (text, from, to) = (arg(0)?, arg(1)?, arg(2)?);
                let (text, from, to) = (
                    string(&text, input)?,
                    string(&from, input)?,
                    string(&to, input)?,
                );
                input.payload.charge(text.len() + from.len())?;
                let mut output = String::new();
                let mut start = 0;
                for (index, found) in text.match_indices(from.as_ref()) {
                    append(&mut output, &text[start..index], input)?;
                    append(&mut output, &to, input)?;
                    start = index + found.len();
                }
                append(&mut output, &text[start..], input)?;
                Value::String(output)
            }
        };
        Some(Cow::Owned(value))
    }
}

fn floor_int(value: &Value) -> Option<i128> {
    json_integer(value).or_else(|| Some(decimal(value)?.floor() as i128))
}

fn character_offset(value: &str, index: i128) -> usize {
    if index <= 0 {
        return 0;
    }
    usize::try_from(index)
        .ok()
        .and_then(|index| value.char_indices().nth(index))
        .map_or(value.len(), |(offset, _)| offset)
}

fn change_case(value: &str, input: &Input<'_>, upper: bool) -> Option<String> {
    if value.is_ascii() {
        ensure_size(value.len(), input)?;
        return Some(if upper {
            value.to_ascii_uppercase()
        } else {
            value.to_ascii_lowercase()
        });
    }
    // Reserve the mapped length before making the String. Use Rust's string
    // casing to preserve contextual lowercasing (e.g. final Greek sigma).
    input.payload.charge(value.len())?;
    let len = if upper {
        value
            .chars()
            .flat_map(char::to_uppercase)
            .map(char::len_utf8)
            .sum()
    } else {
        value
            .chars()
            .flat_map(char::to_lowercase)
            .map(char::len_utf8)
            .sum()
    };
    ensure_size(len, input)?;
    Some(if upper {
        value.to_uppercase()
    } else {
        value.to_lowercase()
    })
}

pub(super) fn append(output: &mut String, suffix: &str, input: &Input<'_>) -> Option<()> {
    if output.len() + suffix.len() > MAX_PAYLOAD {
        return ensure_size(output.len() + suffix.len(), input);
    }
    input.payload.charge(suffix.len())?;
    output.push_str(suffix);
    Some(())
}

fn concat<'a>(args: &'a [Expr], input: &'a Input<'_>) -> Option<Cow<'a, Value>> {
    if let [arg] = args {
        return arg.eval(input);
    }
    let values = args
        .iter()
        .map(|expr| expr.eval(input))
        .collect::<Option<Vec<_>>>()?;
    if values.iter().any(|value| value.is_array()) {
        let mut output = Vec::new();
        for value in values {
            match input.payload.own(value)? {
                Value::Array(items) => output.extend(items),
                value => output.push(value),
            }
        }
        Some(Cow::Owned(Value::Array(output)))
    } else if values.iter().any(|value| value.is_string()) {
        let mut output = String::new();
        for value in values {
            append(&mut output, &string(&value, input)?, input)?;
        }
        Some(Cow::Owned(Value::String(output)))
    } else {
        None
    }
}
