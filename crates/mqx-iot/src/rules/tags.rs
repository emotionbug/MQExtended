use super::*;
use crate::policy;

pub(super) fn header(value: &str) -> Result<BTreeMap<String, String>, Response> {
    let mut tags = Vec::new();
    if !value.is_empty() {
        for pair in value.split('&') {
            let (key, value) = pair
                .split_once('=')
                .ok_or_else(|| invalid("Expected key=value rule tags"))?;
            if tags.len() == 50 {
                return Err(invalid("A topic rule can have at most 50 tags"));
            }
            tags.push(policy::Tag {
                key: component(key)?,
                value: component(value)?,
            });
        }
    }
    policy::validate_tags(tags)
}

fn component(s: &str) -> Result<String, Response> {
    let invalid_encoding = || invalid("Invalid URL-encoded tag");
    let mut bytes = s.bytes();
    let mut result = Vec::with_capacity(s.len());
    while let Some(b) = bytes.next() {
        result.push(match b {
            b'+' => b' ',
            b'%' => {
                let mut digit = || {
                    bytes
                        .next()
                        .and_then(|v| char::from(v).to_digit(16))
                        .ok_or_else(invalid_encoding)
                };
                (digit()? * 16 + digit()?) as u8
            }
            _ => b,
        });
    }
    String::from_utf8(result).map_err(|_| invalid_encoding())
}

impl Store {
    pub(crate) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        // lib.rs verified the complete local account, region and resource kind.
        let Some(name) = arn
            .split_once(":rule/")
            .map(|(_, n)| n)
            .filter(|n| valid_name(n))
        else {
            return invalid("Invalid rule ARN");
        };
        match self.rules.get_mut(name) {
            Some(rule) => policy::apply_tags(r, arn, &mut rule.tags),
            None => not_found(),
        }
    }
}
