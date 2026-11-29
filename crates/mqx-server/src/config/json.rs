use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Number};

use super::{ParseError, ParseResult, empty, invalid};

pub(super) use serde_json::Value as Json;
pub(super) type Object = Map<String, Json>;

// serde_json::Value's normal visitor silently keeps the last occurrence of a
// repeated object member. Reject duplicates before projecting any scopes.
pub(super) struct Unique(pub Json);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct UniqueVisitor;

        impl<'de> Visitor<'de> for UniqueVisitor {
            type Value = Unique;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON value")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Unique, E> {
                Ok(Unique(Json::Bool(value)))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Unique, E> {
                Ok(Unique(Json::Number(value.into())))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Unique, E> {
                Ok(Unique(Json::Number(value.into())))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Unique, E> {
                Number::from_f64(value)
                    .map(|number| Unique(Json::Number(number)))
                    .ok_or_else(|| E::custom("non-finite number"))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Unique, E> {
                Ok(Unique(Json::String(value.into())))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Unique, E> {
                Ok(Unique(Json::String(value)))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Json::Null))
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Unique(Json::Array(values)))
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Unique, A::Error> {
                use de::Error;

                let mut fields = Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(A::Error::custom(format!("duplicate JSON member {key:?}")));
                    }
                    let Unique(value) = map.next_value()?;
                    fields.insert(key, value);
                }
                Ok(Unique(Json::Object(fields)))
            }
        }

        deserializer.deserialize_any(UniqueVisitor)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Value<'a> {
    pub name: &'a str,
    pub json: &'a Json,
}

impl<'a> Value<'a> {
    pub(super) fn new(name: &'a str, json: &'a Json) -> Self {
        Self { name, json }
    }

    pub(super) fn object(self) -> ParseResult<&'a Object> {
        self.json
            .as_object()
            .ok_or_else(|| self.expected("a JSON object"))
    }

    pub(super) fn array(self) -> ParseResult<&'a [Json]> {
        self.json
            .as_array()
            .map(Vec::as_slice)
            .ok_or_else(|| self.expected("a JSON array"))
    }

    pub(super) fn boolean(self) -> ParseResult<bool> {
        self.json
            .as_bool()
            .ok_or_else(|| self.expected("a JSON boolean"))
    }

    pub(super) fn integer(self) -> ParseResult<i32> {
        self.json
            .as_i64()
            .and_then(|value| i32::try_from(value).ok())
            .ok_or_else(|| self.expected("a JSON integer in the signed 32-bit range"))
    }

    pub(super) fn unsigned(self) -> ParseResult<u64> {
        self.json
            .as_u64()
            .ok_or_else(|| self.expected("a nonnegative JSON integer"))
    }

    pub(super) fn positive(self) -> ParseResult<u64> {
        let n = self.unsigned()?;
        if n == 0 {
            return Err(invalid(self.name, n));
        }
        Ok(n)
    }

    pub(super) fn range(self, min: i32, max: i32, message: &str) -> ParseResult<i32> {
        let value = self.integer()?;
        if (min..=max).contains(&value) {
            Ok(value)
        } else {
            Err(message.into())
        }
    }

    pub(super) fn uint16(self) -> ParseResult<u16> {
        let value = self.integer()?;
        u16::try_from(value).map_err(|_| invalid(self.name, value))
    }

    pub(super) fn nonnegative(self) -> ParseResult<usize> {
        Ok(self.integer()?.max(0) as usize)
    }

    pub(super) fn raw_text(self) -> ParseResult<&'a str> {
        self.json
            .as_str()
            .ok_or_else(|| self.expected("a JSON string"))
    }

    pub(super) fn text(self) -> ParseResult<&'a str> {
        let value = self.raw_text()?;
        if value.is_empty() {
            return Err(empty(self.name));
        }
        if value.len() > usize::from(u16::MAX)
            || mqx_codec::validate_utf8(value.as_bytes()).is_err()
        {
            return Err(format!("Invalid UTF-8 string for '{}'.", self.name).into());
        }
        Ok(value)
    }

    pub(super) fn string(self) -> ParseResult<String> {
        self.text().map(str::to_owned)
    }

    pub(super) fn unique_string(self, defined: bool) -> ParseResult<String> {
        if defined {
            return Err(format!("Duplicate '{}' value in configuration.", self.name).into());
        }
        self.string()
    }

    pub(super) fn path(self) -> ParseResult<std::path::PathBuf> {
        self.text().map(std::path::PathBuf::from)
    }

    pub(super) fn prefix(self, defined: bool) -> ParseResult<String> {
        let prefix = self.unique_string(defined)?;
        if prefix.len() > 50 {
            return Err(format!("'{}' length must be <= 50.", self.name).into());
        }
        Ok(prefix)
    }

    fn expected(self, expected: &str) -> ParseError {
        format!("'{}' requires {expected}.", self.name).into()
    }
}

pub(super) fn member<'a>(object: &'a Object, name: &'a str) -> Option<Value<'a>> {
    object.get(name).map(|json| Value::new(name, json))
}

pub(super) fn required<'a>(object: &'a Object, name: &'a str) -> ParseResult<Value<'a>> {
    member(object, name).ok_or_else(|| format!("Missing required '{name}' member.").into())
}

pub(super) fn exclusive(object: &Object, first: &str, second: &str) -> ParseResult<()> {
    if object.contains_key(first) && object.contains_key(second) {
        return Err(
            format!("'{first}' and '{second}' cannot both be set in the same object.").into(),
        );
    }
    Ok(())
}
