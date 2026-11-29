use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound::{Excluded, Unbounded};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Request, Response};

pub(super) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("PUT", [p, _, s]) if p == "things" && s == "principals" => Some("AttachThingPrincipal"),
        ("DELETE", [p, _, s]) if p == "things" && s == "principals" => Some("DetachThingPrincipal"),
        ("GET", [p, _, s]) if p == "things" && s == "principals" => Some("ListThingPrincipals"),
        ("GET", [p, _, s]) if p == "things" && s == "principals-v2" => {
            Some("ListThingPrincipalsV2")
        }
        ("GET", [p, s]) if p == "principals" && s == "things" => Some("ListPrincipalThings"),
        ("GET", [p, s]) if p == "principals" && s == "things-v2" => Some("ListPrincipalThingsV2"),
        _ => None,
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub(super) struct Attachments {
    by_cert: BTreeMap<String, BTreeSet<String>>,
    by_thing: BTreeMap<String, BTreeSet<String>>,
    exclusive: BTreeSet<String>,
}

fn invalid(msg: &str) -> Response {
    Response::error(400, "InvalidRequestException", msg)
}
fn missing() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Thing or certificate not found",
    )
}

impl Attachments {
    pub(super) fn thing<'a>(&'a self, principal: &str, client_id: &str) -> Option<&'a str> {
        let things = self.by_cert.get(principal)?;
        if self.exclusive.contains(principal) {
            things.first().map(String::as_str)
        } else {
            things.get(client_id).map(String::as_str)
        }
    }

    pub(super) fn exclusive_thing(&self, principal: &str) -> Option<&str> {
        if !self.exclusive.contains(principal) {
            return None;
        }
        self.by_cert.get(principal)?.first().map(String::as_str)
    }

    pub(super) fn things(&self, principal: &str) -> impl Iterator<Item = &str> {
        self.by_cert
            .get(principal)
            .into_iter()
            .flatten()
            .map(String::as_str)
    }

    pub(super) fn attached(&self, principal: &str) -> bool {
        self.by_cert.contains_key(principal)
    }

    pub(super) fn insert_provisioned(&mut self, thing: &str, principal: &str, exclusive: bool) {
        self.by_cert
            .entry(principal.into())
            .or_default()
            .insert(thing.into());
        self.by_thing
            .entry(thing.into())
            .or_default()
            .insert(principal.into());
        if exclusive {
            self.exclusive.insert(principal.into());
        }
    }

    fn detach(&mut self, thing: &str, principal: &str) {
        for (map, key, item) in [
            (&mut self.by_cert, principal, thing),
            (&mut self.by_thing, thing, principal),
        ] {
            if let Some(items) = map.get_mut(key) {
                items.remove(item);
                if items.is_empty() {
                    map.remove(key);
                }
            }
        }
        if !self.by_cert.contains_key(principal) {
            self.exclusive.remove(principal);
        }
    }

    pub(super) fn remove_thing(&mut self, thing: &str) {
        if let Some(certs) = self.by_thing.remove(thing) {
            for cert in certs {
                self.detach(thing, &cert);
            }
        }
    }

    pub(super) fn apply(
        &mut self,
        r: &Request,
        registry: &crate::registry::Store,
        certs: &crate::certificates::Store,
    ) -> Response {
        let subject = r.query.get("x-amzn-principal").map(String::as_str);
        let thing = (r.path.first().is_some_and(|p| p == "things"))
            .then(|| r.path.get(1))
            .flatten()
            .map(String::as_str);
        if thing.is_some_and(|t| !registry.has_thing(t))
            || subject.is_some_and(|p| !certs.contains_arn(p))
        {
            return missing();
        }
        let required_type = match r.query.get("thingPrincipalType").map(String::as_str) {
            None => None,
            Some("NON_EXCLUSIVE_THING") => Some(false),
            Some("EXCLUSIVE_THING") => Some(true),
            _ => return invalid("Unknown thingPrincipalType"),
        };
        match r.action.as_str() {
            "AttachThingPrincipal" | "DetachThingPrincipal" => {
                let (Some(t), Some(p)) = (thing, subject) else {
                    return invalid("Missing thing or principal");
                };
                if r.action == "DetachThingPrincipal" {
                    self.detach(t, p);
                } else {
                    if certs.pending_arn(p) {
                        return invalid("Pending certificates cannot be attached to a thing");
                    }
                    let exclusive = required_type.unwrap_or(false);
                    if let Some(attached) = self.by_cert.get(p)
                        && ((exclusive && (attached.len() != 1 || !attached.contains(t)))
                            || (!exclusive && self.exclusive.contains(p)))
                    {
                        return invalid("Principal already has a conflicting attachment");
                    }
                    self.insert_provisioned(t, p, exclusive);
                }
                Response::empty(200)
            }
            _ => {
                let forward = thing.is_some();
                let Some(key) = thing.or(subject) else {
                    return invalid("Missing principal");
                };
                let v2 = r.action.ends_with("V2");
                let limit = match r.query.get("maxResults").map(|s| s.parse::<usize>()) {
                    None => 100,
                    Some(Ok(n @ 1..=250)) => n,
                    _ => return invalid("Invalid maxResults"),
                };
                let scope = format!("{}:{key}:{required_type:?}", r.action);
                let cursor = match r.query.get("nextToken") {
                    Some(token) => match URL_SAFE_NO_PAD
                        .decode(token)
                        .ok()
                        .and_then(|b| serde_json::from_slice::<(String, String)>(&b).ok())
                    {
                        Some((s, last)) if s == scope => last,
                        _ => return invalid("Invalid nextToken"),
                    },
                    None => String::new(),
                };
                let source = if forward {
                    &self.by_thing
                } else {
                    &self.by_cert
                };
                let mut matches = source
                    .get(key)
                    .into_iter()
                    .flat_map(|set| set.range::<str, _>((Excluded(cursor.as_str()), Unbounded)))
                    .map(|entry| {
                        (
                            entry,
                            self.exclusive
                                .contains(if forward { entry.as_str() } else { key }),
                        )
                    })
                    .filter(|(_, exclusive)| !v2 || required_type.is_none_or(|f| f == *exclusive));
                let field = match (forward, v2) {
                    (true, true) => "thingPrincipalObjects",
                    (true, false) => "principals",
                    (false, true) => "principalThingObjects",
                    (false, false) => "things",
                };
                let mut records = Vec::new();
                let mut last = "";
                for (entry, exclusive) in matches.by_ref().take(limit) {
                    last = entry;
                    records.push(if v2 { json!({(if forward {"principal"} else {"thingName"}):entry,"thingPrincipalType": if exclusive {"EXCLUSIVE_THING"} else {"NON_EXCLUSIVE_THING"}}) } else {Value::String(entry.clone())});
                }
                let mut out = json!({(field):records});
                if matches.next().is_some() {
                    out["nextToken"] = Value::String(
                        URL_SAFE_NO_PAD
                            .encode(serde_json::to_vec(&(scope, last)).expect("string tuple")),
                    );
                }
                Response::json(200, out)
            }
        }
    }
}
