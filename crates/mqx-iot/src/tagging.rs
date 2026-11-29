use std::borrow::Cow;

use serde::Deserialize;
use serde_json::value::RawValue;

use crate::{Request, Response};

/// AWS authorizes initial tags separately from creating the resource. This check
/// is used on the signed request at ingress and again on the committed request.
pub fn tagging_resource(r: &Request) -> Result<Option<Cow<'static, str>>, Response> {
    let kind = match r.action.as_str() {
        "CreateTopicRule" => "rule",
        "CreateThingGroup" => "thinggroup",
        "CreateThingType" => "thingtype",
        "CreateBillingGroup" => "billinggroup",
        "CreatePolicy" => "policy",
        "CreateRoleAlias" => "rolealias",
        "CreateAuthorizer" => "authorizer",
        "CreateCertificateProvider" => "certificateprovider",
        "CreateJob" => "job",
        "CreateDomainConfiguration" => "domainconfiguration",
        "CreateProvisioningTemplate" | "RegisterCACertificate" => "",
        _ => return Ok(None),
    };
    let tagged = if kind == "rule" {
        r.query.get("x-amz-tagging").is_some_and(|s| !s.is_empty())
    } else if r.body.is_empty() {
        false
    } else {
        #[derive(Deserialize)]
        struct Input<'a> {
            #[serde(borrow)]
            tags: Option<&'a RawValue>,
        }
        let invalid = || {
            Response::error(
                400,
                "InvalidRequestException",
                "Expected a resource object with an optional tags array",
            )
        };
        let input: Input<'_> = serde_json::from_slice(&r.body).map_err(|_| invalid())?;
        match input.tags {
            None => false,
            Some(tags) => {
                let elements = tags
                    .get()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .ok_or_else(invalid)?;
                !elements.trim().is_empty()
            }
        }
    };
    if !tagged {
        return Ok(None);
    }
    // Registration and template creation do not have a resource identifier in
    // the URI. Do not authorize a resource ARN supplied in an untrusted body.
    Ok(Some(match (kind, r.path.get(1)) {
        ("", _) | (_, None) => Cow::Borrowed("*"),
        ("domainconfiguration", Some(name)) => {
            Cow::Owned(crate::domains::resource(&r.region, &r.account, name))
        }
        (kind, Some(name)) => Cow::Owned(format!(
            "arn:aws:iot:{}:{}:{kind}/{name}",
            r.region, r.account
        )),
    }))
}
