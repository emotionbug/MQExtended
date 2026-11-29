//! Local metadata for the account-wide fleet CSR signing override.

use std::collections::BTreeMap;

use openssl::sha::sha256;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Request, Response, authorizers, policy};

const ROOT: &str = "certificate-providers";
const CSR: &str = "CreateCertificateFromCsr";

pub(crate) fn action(method: &str, path: &[String]) -> Option<&'static str> {
    match (method, path) {
        ("POST", [root, _]) if root == ROOT => Some("CreateCertificateProvider"),
        ("GET", [root, _]) if root == ROOT => Some("DescribeCertificateProvider"),
        ("PUT", [root, _]) if root == ROOT => Some("UpdateCertificateProvider"),
        ("DELETE", [root, _]) if root == ROOT => Some("DeleteCertificateProvider"),
        ("GET", [root]) if root == ROOT => Some("ListCertificateProviders"),
        _ => None,
    }
}

pub fn valid_name(name: &str) -> bool {
    (1..=128).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_=,@-".contains(&b))
}

pub fn local_function(arn: &str, region: &str, account: &str) -> bool {
    arn.starts_with("arn:aws:lambda:")
        && authorizers::function_region(arn) == Some(region)
        && arn.split(':').nth(4) == Some(account)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Definition {
    pub name: String,
    pub function_arn: String,
    // Never reuse a revision, including across deletion and recreation with the same ARN.
    revision: u64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub(crate) struct Store {
    active: Option<Box<Entry>>,
    revision: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    definition: Definition,
    created: u64,
    modified: u64,
    tags: BTreeMap<String, String>,
    // No raw client token is retained in snapshots.
    creation: Option<Creation>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Creation {
    token: [u8; 32],
    request: [u8; 32],
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Create {
    lambda_function_arn: String,
    account_default_for_operations: [Operation; 1],
    client_token: Option<String>,
    #[serde(default)]
    tags: Vec<policy::Tag>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Update {
    lambda_function_arn: Option<String>,
    account_default_for_operations: Option<[Operation; 1]>,
}

#[derive(Clone, Copy, Deserialize)]
enum Operation {
    CreateCertificateFromCsr,
}

impl Store {
    pub(crate) fn selected(&self) -> Option<&Definition> {
        self.active.as_ref().map(|entry| &entry.definition)
    }

    pub(crate) fn apply(&mut self, r: &Request) -> Response {
        self.operation(r).unwrap_or_else(|response| response)
    }

    fn operation(&mut self, r: &Request) -> Result<Response, Response> {
        if r.mqtt {
            return Err(invalid("Certificate provider management requires HTTPS"));
        }
        if r.action == "ListCertificateProviders" {
            return self.list(r);
        }
        if !r.query.is_empty() {
            return Err(invalid("Unexpected certificate provider query parameter"));
        }
        let name = match r.path.as_slice() {
            [root, name] if root == ROOT && valid_name(name) => name.as_str(),
            _ => return Err(invalid("Invalid certificate provider name")),
        };
        if !matches!(
            r.action.as_str(),
            "CreateCertificateProvider" | "UpdateCertificateProvider"
        ) && !r.body.is_empty()
        {
            return Err(invalid("Unexpected certificate provider body"));
        }
        match r.action.as_str() {
            "CreateCertificateProvider" => {
                let Create {
                    lambda_function_arn,
                    account_default_for_operations: [Operation::CreateCertificateFromCsr],
                    client_token,
                    tags,
                } = body(r)?;
                check_function(r, &lambda_function_arn)?;
                let tags = policy::validate_tags(tags)?;
                let creation = client_token
                    .map(|token| {
                        if !(36..=64).contains(&token.chars().count())
                            || token.chars().any(char::is_whitespace)
                        {
                            return Err(invalid("Invalid certificate provider clientToken"));
                        }
                        let request = serde_json::to_vec(&(name, &lambda_function_arn, &tags))
                            .expect("the canonical creation parameters are serializable");
                        Ok(Creation {
                            token: sha256(token.as_bytes()),
                            request: sha256(&request),
                        })
                    })
                    .transpose()?;
                if let Some(entry) = &self.active {
                    if let Some((old, new)) = entry.creation.as_ref().zip(creation.as_ref())
                        && old.token == new.token
                    {
                        return if old.request == new.request {
                            Ok(Response::json(200, summary(r, name)))
                        } else {
                            Err(invalid(
                                "clientToken already used with different parameters",
                            ))
                        };
                    }
                    if entry.definition.name == name {
                        let mut conflict = Response::error(
                            409,
                            "ResourceAlreadyExistsException",
                            "Certificate provider already exists",
                        );
                        conflict.body = serde_json::to_vec(&json!({
                            "message": "Certificate provider already exists",
                            "resourceId": name,
                            "resourceArn": arn(r, name),
                        }))
                        .expect("the duplicate response is serializable");
                        return Err(conflict);
                    }
                    return Err(Response::error(
                        410,
                        "LimitExceededException",
                        "Only one certificate provider is allowed",
                    ));
                }
                let revision = self.next_revision()?;
                self.active = Some(Box::new(Entry {
                    definition: Definition {
                        name: name.into(),
                        function_arn: lambda_function_arn,
                        revision,
                    },
                    created: r.now,
                    modified: r.now,
                    tags,
                    creation,
                }));
                Ok(Response::json(200, summary(r, name)))
            }
            "UpdateCertificateProvider" => {
                let Update {
                    lambda_function_arn,
                    account_default_for_operations,
                } = if r.body.is_empty() {
                    Update::default()
                } else {
                    body(r)?
                };
                if let Some(function) = &lambda_function_arn {
                    check_function(r, function)?;
                }
                self.entry(name)?;
                if lambda_function_arn.is_some() || account_default_for_operations.is_some() {
                    let revision = self.next_revision()?;
                    let entry = self.active.as_mut().expect("checked provider name");
                    if let Some(function) = lambda_function_arn {
                        entry.definition.function_arn = function;
                    }
                    entry.definition.revision = revision;
                    entry.modified = entry.modified.max(r.now);
                }
                Ok(Response::json(200, summary(r, name)))
            }
            "DescribeCertificateProvider" => {
                let entry = self.entry(name)?;
                Ok(Response::json(
                    200,
                    json!({
                        "certificateProviderName": name,
                        "certificateProviderArn": arn(r, name),
                        "lambdaFunctionArn": entry.definition.function_arn,
                        "accountDefaultForOperations": [CSR],
                        "creationDate": entry.created,
                        "lastModifiedDate": entry.modified,
                    }),
                ))
            }
            "DeleteCertificateProvider" => {
                self.entry(name)?;
                self.active = None;
                Ok(Response::empty(200))
            }
            _ => Err(invalid("Unknown certificate provider operation")),
        }
    }

    fn entry(&self, name: &str) -> Result<&Entry, Response> {
        self.active
            .as_deref()
            .filter(|entry| entry.definition.name == name)
            .ok_or_else(not_found)
    }

    fn next_revision(&mut self) -> Result<u64, Response> {
        self.revision = self.revision.checked_add(1).ok_or_else(|| {
            Response::error(
                500,
                "InternalFailureException",
                "Certificate provider revision exhausted",
            )
        })?;
        Ok(self.revision)
    }

    fn list(&self, r: &Request) -> Result<Response, Response> {
        if r.path.as_slice() != [ROOT] || !r.body.is_empty() {
            return Err(invalid("Invalid certificate provider list request"));
        }
        for (key, value) in &r.query {
            match (key.as_str(), value.as_str()) {
                ("isAscendingOrder", "true" | "false") => (),
                // A singleton response always fits on one page. No cursor is issued.
                ("nextToken", _) => return Err(invalid("Unknown certificate provider nextToken")),
                _ => return Err(invalid("Invalid certificate provider list query parameter")),
            }
        }
        let providers: Vec<_> = self
            .selected()
            .map(|def| summary(r, &def.name))
            .into_iter()
            .collect();
        Ok(Response::json(
            200,
            json!({"certificateProviders": providers}),
        ))
    }

    pub(crate) fn tags(&mut self, r: &Request, target: &str) -> Response {
        let Some(entry) = &mut self.active else {
            return not_found();
        };
        if target != arn(r, &entry.definition.name) {
            return not_found();
        }
        policy::apply_tags(r, target, &mut entry.tags)
    }
}

fn check_function(r: &Request, function: &str) -> Result<(), Response> {
    if !local_function(function, &r.region, &r.account) {
        return Err(invalid(
            "Expected an exact Lambda function ARN in this region and account",
        ));
    }
    Ok(())
}

fn body<T: serde::de::DeserializeOwned>(r: &Request) -> Result<T, Response> {
    if r.body.len() > 65_536 || r.body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid("Invalid certificate provider JSON"));
    }
    serde_json::from_slice(&r.body).map_err(|_| invalid("Invalid certificate provider JSON"))
}

fn arn(r: &Request, name: &str) -> String {
    format!(
        "arn:aws:iot:{}:{}:certificateprovider/{name}",
        r.region, r.account
    )
}

fn summary(r: &Request, name: &str) -> Value {
    json!({"certificateProviderArn": arn(r, name), "certificateProviderName": name})
}

fn invalid(message: &str) -> Response {
    Response::error(400, "InvalidRequestException", message)
}

fn not_found() -> Response {
    Response::error(
        404,
        "ResourceNotFoundException",
        "Certificate provider not found",
    )
}

#[cfg(test)]
mod tests;
