use crate::domains;

use super::*;

const NEXT_ROLE: &str = "arn:aws:iam::123456789012:role/factory-next";
const THING: &str = "factory-sensor";
const CERT_ID: &str = "AWS::IoT::Certificate::Id";
const COMMON_NAME: &str = "AWS::IoT::Certificate::CommonName";
const SUBJECT: [(Nid, &str, &str); 6] = [
    (Nid::COUNTRYNAME, "Country", "US"),
    (Nid::ORGANIZATIONNAME, "Organization", "FixtureOrg"),
    (Nid::ORGANIZATIONALUNITNAME, "OrganizationalUnit", "Lab"),
    (Nid::DNQUALIFIER, "DistinguishedNameQualifier", "Q1"),
    (Nid::STATEORPROVINCENAME, "StateName", "VA"),
    (Nid::SERIALNUMBER, "SerialNumber", "subject-serial"),
];

fn roles_only() -> Service {
    let scope = json!({
        "thing_name_prefix": "factory-", "policies": ["factory-policy"],
        "thing_types": ["factory-sensor-type"],
        "thing_groups": ["factory-group", "factory-parent"],
    });
    let settings =
        serde_json::from_value(json!({"roles": {(ROLE):scope, (NEXT_ROLE):scope}})).unwrap();
    Service::new(None, settings, ACCOUNT).unwrap()
}

fn certificate(
    subject: &X509Name,
    issuer: Option<(&X509, &PKey<Private>)>,
) -> (X509, PKey<Private>) {
    let key = key();
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    cert.set_serial_number(&BigNum::from_u32(42).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_subject_name(subject).unwrap();
    cert.set_pubkey(&key).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(NOW as i64 - 60).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::from_unix(NOW as i64 + 3600).unwrap())
        .unwrap();
    let signing_key = match issuer {
        Some((issuer, signing_key)) => {
            cert.set_issuer_name(issuer.subject_name()).unwrap();
            signing_key
        }
        None => {
            cert.set_issuer_name(subject).unwrap();
            cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
                .unwrap();
            &key
        }
    };
    cert.sign(signing_key, MessageDigest::sha256()).unwrap();
    (cert.build(), key)
}

fn leaf(ca: &X509, ca_key: &PKey<Private>, cn: &str, serial: bool, duplicate_cn: bool) -> Vec<u8> {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    if duplicate_cn {
        subject.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    }
    for (nid, _, value) in SUBJECT {
        if nid != Nid::SERIALNUMBER || serial {
            subject.append_entry_by_nid(nid, value).unwrap();
        }
    }
    certificate(&subject.build(), Some((ca, ca_key)))
        .0
        .to_der()
        .unwrap()
}

fn template_body(groups: &[&str]) -> Value {
    let mut body = json!({
        "Parameters":{ (COMMON_NAME): {"Type":"String"}, (CERT_ID): {"Type":"String"} },
        "Resources":{
            "thing":{"Type":"AWS::IoT::Thing","Properties":{
                "ThingName":{"Ref":COMMON_NAME},
                "ThingTypeName":"factory-sensor-type",
                "ThingGroups":groups,
                "AttributePayload":{"fingerprint":{"Ref":CERT_ID}},
            }},
            "certificate":{"Type":"AWS::IoT::Certificate","Properties":{
                "CertificateId":{"Ref":CERT_ID},
                "Status":"ACTIVE", "ThingPrincipalType":"EXCLUSIVE_THING",
            }},
            "policy":{"Type":"AWS::IoT::Policy","Properties":{"PolicyName":"factory-policy"}},
        },
    });
    for (_, suffix, _) in SUBJECT {
        let parameter = format!("AWS::IoT::Certificate::{suffix}");
        body["Parameters"][&parameter] = json!({"Type":"String"});
        body["Resources"]["thing"]["Properties"]["AttributePayload"][suffix] =
            json!({"Ref":parameter});
    }
    body
}

fn registry_with_sensor_type() -> crate::Store {
    // Untyped things admit three attributes; this template records all subject fields.
    let mut store = crate::Store::default();
    let create = request(
        "CreateThingType",
        &["thing-types", "factory-sensor-type"],
        json!({}),
    );
    value(store.apply(&create, &mut Vec::new()));
    store
}

fn named_template(body: &Value, enabled: bool) -> Request {
    request(
        "CreateProvisioningTemplate",
        &["provisioning-templates"],
        json!({"templateName":"jitp", "enabled":enabled, "type":"JITP",
            "provisioningRoleArn":ROLE, "templateBody":body.to_string()}),
    )
}

fn register_ca(ca: &X509, config: Value) -> Request {
    let mut r = request(
        "RegisterCACertificate",
        &["cacertificate"],
        json!({"caCertificate":String::from_utf8(ca.to_pem().unwrap()).unwrap(),
            "certificateMode":"SNI_ONLY", "registrationConfig": config}),
    );
    r.query.insert("setAsActive".into(), "true".into());
    r.query
        .insert("allowAutoRegistration".into(), "true".into());
    r
}

fn authorized_ca(store: &mut crate::Store, service: &Service, request: Request) -> Response {
    let role = jitp_passing_role(Some(store), &request).unwrap().unwrap();
    let command = service.prepare_jitp_ca(request, role).unwrap();
    store.fleet_admin(command, &mut Vec::new())
}

fn policy(store: &mut crate::Store, policy_name: &str) {
    let policy = request(
        "CreatePolicy",
        &["policies", policy_name],
        json!({"policyDocument":json!({
            "Version":"2012-10-17", "Statement": [{"Effect":"Allow", "Action":"iot:Connect",
                "Resource":arn(REGION, ACCOUNT, "client", THING)}],
        }).to_string()}),
    );
    value(store.apply(&policy, &mut Vec::new()));
}

fn snapshot(store: &crate::Store) -> Vec<u8> {
    rmp_serde::to_vec_named(store).unwrap()
}

fn unchanged(store: &mut crate::Store, attempt: Attempt, domain: Option<&domains::Binding>) {
    let before = snapshot(store);
    let mut events = Vec::new();
    assert!(!store.apply_jitr(attempt, domain, NOW, (REGION, ACCOUNT), &mut events));
    assert!(events.is_empty());
    assert_eq!(snapshot(store), before);
}

#[test]
fn named_jitp_enforces_type_role_and_current_enabled_version() {
    let service = roles_only();
    let mut store = registry_with_sensor_type();
    let (ca, ca_key) = certificate(&name("JITP issuer"), None);
    let ca_id = certificate_id(&ca.to_der().unwrap());
    let body = template_body(&[]);
    let config = json!({"templateName":"jitp"});
    let register = register_ca(&ca, config.clone());
    let mut malformed = register.clone();
    malformed.body = register_ca(&ca, json!({"templateName":"jitp", "roleArn":ROLE})).body;
    assert_eq!(
        jitp_passing_role(Some(&store), &malformed)
            .unwrap_err()
            .status,
        400
    );
    assert_eq!(
        jitp_passing_role(Some(&store), &register)
            .unwrap_err()
            .status,
        400
    );
    value(admin(&mut store, &service, create(template(), true)));
    assert_eq!(
        jitp_passing_role(
            Some(&store),
            &register_ca(&ca, json!({"templateName":"factory"}))
        )
        .unwrap_err()
        .status,
        400
    );
    value(admin(&mut store, &service, named_template(&body, false)));
    assert_eq!(
        jitp_passing_role(Some(&store), &register)
            .unwrap_err()
            .status,
        400
    );
    let describe = request(
        "DescribeProvisioningTemplate",
        &["provisioning-templates", "jitp"],
        Value::Null,
    );
    assert_eq!(value(admin(&mut store, &service, describe))["type"], "JITP");
    let update = |body| {
        request(
            "UpdateProvisioningTemplate",
            &["provisioning-templates", "jitp"],
            body,
        )
    };
    assert_eq!(
        admin(&mut store, &service, update(json!({"enabled":true}))),
        Response::empty(200)
    );
    let role = jitp_passing_role(Some(&store), &register).unwrap().unwrap();
    assert_eq!(role, ROLE);
    let pending = service.prepare_jitp_ca(register.clone(), role).unwrap();
    assert_eq!(
        admin(
            &mut store,
            &service,
            update(json!({"provisioningRoleArn": NEXT_ROLE}))
        ),
        Response::empty(200)
    );
    assert_eq!(store.fleet_admin(pending, &mut Vec::new()).status, 409);
    assert_eq!(
        value(authorized_ca(&mut store, &service, register))["certificateId"],
        ca_id
    );
    let show_ca = request(
        "DescribeCACertificate",
        &["cacertificate", &ca_id],
        Value::Null,
    );
    assert_eq!(
        value(store.apply(&show_ca, &mut Vec::new()))["registrationConfig"],
        config
    );
    let mut list = request("ListCACertificates", &["cacertificates"], Value::Null);
    list.query.insert("templateName".into(), "jitp".into());
    assert_eq!(
        value(store.apply(&list, &mut Vec::new()))["certificates"][0]["certificateId"],
        ca_id
    );
    assert!(
        store
            .permitted_templates(
                "arbitrary",
                Some(&BTreeSet::from(["jitp".into()])),
                &service.roles
            )
            .next()
            .is_none()
    );

    let der = leaf(&ca, &ca_key, THING, true, false);
    let id = certificate_id(&der);
    let attempt = Attempt::new(&ca_id, &der, Some(&service));
    policy(&mut store, "factory-policy");
    assert_eq!(
        admin(&mut store, &service, update(json!({"enabled":false}))),
        Response::empty(200)
    );
    unchanged(&mut store, attempt.clone(), None);
    let mut changed = body;
    changed["Resources"]["thing"]["Properties"]["AttributePayload"]["generation"] = json!("second");
    let version = request(
        "CreateProvisioningTemplateVersion",
        &["provisioning-templates", "jitp", "versions"],
        json!({"templateBody":changed.to_string()}),
    );
    assert_eq!(value(admin(&mut store, &service, version))["versionId"], 2);
    assert_eq!(
        admin(
            &mut store,
            &service,
            update(json!({"enabled":true, "defaultVersionId":2}))
        ),
        Response::empty(200)
    );
    let mut store: crate::Store = rmp_serde::from_slice(&snapshot(&store)).unwrap();
    unchanged(&mut store, Attempt::new(&ca_id, &der, None), None);
    let mut events = Vec::new();
    assert!(store.apply_jitr(attempt.clone(), None, NOW, (REGION, ACCOUNT), &mut events));
    assert!(events.is_empty());
    let target = arn(REGION, ACCOUNT, "cert", &id);
    assert!(store.device_active(&target, NOW));
    assert_eq!(store.exclusive_thing(&target), Some(THING));
    assert!(store.allows_device(
        &target,
        THING,
        "iot:Connect",
        &arn(REGION, ACCOUNT, "client", THING),
        NOW,
        REGION,
        ACCOUNT
    ));
    let show = request("DescribeThing", &["things", THING], Value::Null);
    let data = value(store.apply(&show, &mut Vec::new()));
    let attributes = &data["attributes"];
    assert_eq!(attributes["generation"], "second");
    assert_eq!(attributes["fingerprint"], id);
    for (_, field, expected) in SUBJECT {
        assert_eq!(attributes[field], expected);
    }
    unchanged(&mut store, attempt, None);
    let unrelated = leaf(&ca, &ca_key, THING, true, false);
    unchanged(
        &mut store,
        Attempt::new(&ca_id, &unrelated, Some(&service)),
        None,
    );
}

#[test]
fn reenrolling_the_same_certificate_creates_a_new_thing_identity() {
    let service = roles_only();
    let mut store = registry_with_sensor_type();
    let (ca, ca_key) = certificate(&name("JITP issuer"), None);
    let ca_id = certificate_id(&ca.to_der().unwrap());
    let config = json!({"roleArn": ROLE, "templateBody": template_body(&[]).to_string()});
    value(authorized_ca(
        &mut store,
        &service,
        register_ca(&ca, config),
    ));
    policy(&mut store, "factory-policy");
    let der = leaf(&ca, &ca_key, THING, true, false);
    let id = certificate_id(&der);
    let path = &["certificates", id.as_str()];
    let mut events = Vec::new();

    let attempt = Attempt::new(&ca_id, &der, Some(&service));
    let persisted = rmp_serde::to_vec(&attempt).unwrap();
    let legacy = rmp_serde::to_vec(&(&ca_id, &der, Some(service.roles()))).unwrap();
    let legacy: Attempt = rmp_serde::from_slice(&legacy).unwrap();
    assert!(legacy.nonce.is_none());
    let mut replica: crate::Store = rmp_serde::from_slice(&snapshot(&store)).unwrap();
    assert!(store.apply_jitr(attempt, None, NOW, (REGION, ACCOUNT), &mut events));
    assert!(replica.apply_jitr(
        rmp_serde::from_slice(&persisted).unwrap(),
        None,
        NOW,
        (REGION, ACCOUNT),
        &mut events,
    ));
    let first = store.registry.thing_id(THING).unwrap().to_owned();
    assert_eq!(replica.registry.thing_id(THING), Some(first.as_str()));

    let delete_thing = request("DeleteThing", &["things", THING], Value::Null);
    assert_eq!(
        store.apply(&delete_thing, &mut events),
        Response::empty(200)
    );
    let mut deactivate = request("UpdateCertificate", path, Value::Null);
    deactivate
        .query
        .insert("newStatus".into(), "INACTIVE".into());
    assert_eq!(store.apply(&deactivate, &mut events), Response::empty(200));
    let mut delete_cert = request("DeleteCertificate", path, Value::Null);
    delete_cert
        .query
        .insert("forceDelete".into(), "true".into());
    assert_eq!(store.apply(&delete_cert, &mut events), Response::empty(200));

    let retry = Attempt::new(&ca_id, &der, Some(&service));
    assert!(store.apply_jitr(retry, None, NOW, (REGION, ACCOUNT), &mut events));
    assert_ne!(store.registry.thing_id(THING), Some(first.as_str()));
}

#[test]
fn inline_jitp_accepts_exact_existing_resource_names_with_punctuation() {
    let role = "arn:aws:iam::123456789012:role/factory.enrollment";
    let thing = "factory:sensor";
    let group = "factory:group";
    let thing_type = "factory:type";
    let policy_name = "factory+policy";
    let settings = serde_json::from_value(json!({
        "roles": {(role): {
            "thing_name_prefix": "factory:", "thing_types": [thing_type],
            "thing_groups": [group], "policies": [policy_name],
        }},
    }))
    .unwrap();
    let service = Service::new(None, settings, ACCOUNT).unwrap();
    let mut store = crate::Store::default();
    let mut events = Vec::new();
    for (action, collection, name) in [
        ("CreateThingType", "thing-types", thing_type),
        ("CreateThingGroup", "thing-groups", group),
    ] {
        value(store.apply(
            &request(action, &[collection, name], json!({})),
            &mut events,
        ));
    }
    policy(&mut store, policy_name);
    let mut body = template_body(&[group]);
    body["Resources"]["thing"]["Properties"]["ThingTypeName"] = json!(thing_type);
    body["Resources"]["policy"]["Properties"]["PolicyName"] = json!(policy_name);
    let config = json!({"roleArn": role, "templateBody": body.to_string()});
    let (ca, ca_key) = certificate(&name("JITP issuer"), None);
    let ca_id = certificate_id(&ca.to_der().unwrap());
    value(authorized_ca(
        &mut store,
        &service,
        register_ca(&ca, config),
    ));
    let der = leaf(&ca, &ca_key, thing, true, false);
    let attempt = Attempt::new(&ca_id, &der, Some(&service));
    assert!(store.apply_jitr(attempt, None, NOW, (REGION, ACCOUNT), &mut events));
    let described = request("DescribeThing", &["things", thing], Value::Null);
    assert_eq!(
        value(store.apply(&described, &mut events))["thingTypeName"],
        thing_type
    );
    assert_eq!(store.registry.thing_groups(thing), [group]);
    let id = certificate_id(&der);
    let target = arn(REGION, ACCOUNT, "cert", &id);
    let attached = request(
        "ListAttachedPolicies",
        &["attached-policies", &target],
        Value::Null,
    );
    assert_eq!(
        value(store.apply(&attached, &mut events))["policies"][0]["policyName"],
        policy_name
    );
}

#[test]
fn inline_jitp_rejects_partial_privilege_and_preserves_manual_registration() {
    let service = roles_only();
    let mut store = registry_with_sensor_type();
    let (ca, ca_key) = certificate(&name("JITP issuer"), None);
    let ca_id = certificate_id(&ca.to_der().unwrap());
    let path = &["cacertificate", ca_id.as_str()];
    let template =
        |groups| json!({"roleArn":ROLE, "templateBody":template_body(groups).to_string()});
    let group_change = |config| {
        request(
            "UpdateCACertificate",
            path,
            json!({"registrationConfig":config}),
        )
    };
    let mut unknown_role = template(&["factory-group"][..]);
    unknown_role["roleArn"] = json!("arn:aws:iam::123456789012:role/unconfigured");
    let invalid = register_ca(&ca, unknown_role);
    let role = jitp_passing_role(None, &invalid).unwrap().unwrap();
    assert_eq!(
        service.prepare_jitp_ca(invalid, role).unwrap_err().status,
        403
    );
    let config = template(&["factory-parent", "factory-group"]);
    value(authorized_ca(
        &mut store,
        &service,
        register_ca(&ca, config.clone()),
    ));
    let describe = request("DescribeCACertificate", path, Value::Null);
    assert_eq!(
        value(store.apply(&describe, &mut Vec::new()))["registrationConfig"],
        config
    );
    let der = leaf(&ca, &ca_key, THING, true, false);
    let attempt = Attempt::new(&ca_id, &der, Some(&service));
    unchanged(&mut store, attempt.clone(), None);
    value(store.apply(
        &request(
            "CreateThingGroup",
            &["thing-groups", "factory-parent"],
            json!({}),
        ),
        &mut Vec::new(),
    ));
    value(store.apply(
        &request(
            "CreateThingGroup",
            &["thing-groups", "factory-group"],
            json!({"parentGroupName":"factory-parent"}),
        ),
        &mut Vec::new(),
    ));
    unchanged(&mut store, attempt.clone(), None); // No existing policy.
    policy(&mut store, "factory-policy");
    unchanged(&mut store, attempt.clone(), None); // Registry rejects both direct groups in one hierarchy.
    assert!(!store.registry.has_thing(THING));
    assert_eq!(
        authorized_ca(
            &mut store,
            &service,
            group_change(template(&["factory-group"]))
        ),
        Response::empty(200)
    );
    let ancestor = arn(REGION, ACCOUNT, "thinggroup", "factory-parent");
    policy(&mut store, "outside-role");
    let attach = request(
        "AttachPolicy",
        &["target-policies", "outside-role"],
        json!({"target":ancestor}),
    );
    assert_eq!(store.apply(&attach, &mut Vec::new()), Response::empty(200));
    unchanged(&mut store, attempt.clone(), None);
    let mut detach = attach;
    detach.action = "DetachPolicy".into();
    assert_eq!(store.apply(&detach, &mut Vec::new()), Response::empty(200));
    assert!(!store.registry.has_thing(THING));
    for input in [
        leaf(&ca, &ca_key, THING, false, false),
        leaf(&ca, &ca_key, THING, true, true),
        leaf(&ca, &ca_key, "beyond-prefix", true, false),
    ] {
        unchanged(
            &mut store,
            Attempt::new(&ca_id, &input, Some(&service)),
            None,
        );
    }
    let other_ca = certificate(&name("JITP issuer"), None);
    let wrong_issuer = leaf(&other_ca.0, &other_ca.1, THING, true, false);
    unchanged(
        &mut store,
        Attempt::new(&ca_id, &wrong_issuer, Some(&service)),
        None,
    );
    let mut status = request("UpdateCACertificate", path, Value::Null);
    status.query.insert("newStatus".into(), "INACTIVE".into());
    assert_eq!(store.apply(&status, &mut Vec::new()), Response::empty(200));
    unchanged(&mut store, attempt.clone(), None);
    status.query.insert("newStatus".into(), "ACTIVE".into());
    assert_eq!(store.apply(&status, &mut Vec::new()), Response::empty(200));
    let domain_config = request(
        "CreateDomainConfiguration",
        &["domainConfigurations", "jitp"],
        json!({
            "domainName":"devices.example.test",
            "serverCertificateArns":[format!("arn:aws:acm:{REGION}:{ACCOUNT}:certificate/fixture")],
            "serviceType":"DATA", "tlsConfig":{"securityPolicy":domains::TLS_POLICY},
            "authenticationType":"AWS_X509", "applicationProtocol":"SECURE_MQTT",
        }),
    );
    value(store.apply(&domain_config, &mut Vec::new()));
    let domain = store.domain_binding("jitp").unwrap().clone();
    let mut wrong = domain.clone();
    wrong.domain_name = "other.example.test".into();
    unchanged(&mut store, attempt.clone(), Some(&wrong));
    let domain_status = |state| {
        request(
            "UpdateDomainConfiguration",
            &["domainConfigurations", "jitp"],
            json!({"domainConfigurationStatus":state}),
        )
    };
    value(store.apply(&domain_status("DISABLED"), &mut Vec::new()));
    unchanged(&mut store, attempt.clone(), Some(&domain));
    value(store.apply(&domain_status("ENABLED"), &mut Vec::new()));
    let mut events = Vec::new();
    assert!(store.apply_jitr(attempt, Some(&domain), NOW, (REGION, ACCOUNT), &mut events));
    assert!(events.is_empty());
    assert!(store.device_active(&arn(REGION, ACCOUNT, "cert", &certificate_id(&der)), NOW));
    let remove = request(
        "UpdateCACertificate",
        path,
        json!({"removeAutoRegistration":true}),
    );
    assert_eq!(store.apply(&remove, &mut events), Response::empty(200));
    let described = value(store.apply(&describe, &mut events));
    assert!(described.get("registrationConfig").is_none());
    assert_eq!(
        described["certificateDescription"]["autoRegistrationStatus"],
        "DISABLE"
    );
    status.query.clear();
    status
        .query
        .insert("newAutoRegistrationStatus".into(), "ENABLE".into());
    assert_eq!(store.apply(&status, &mut events), Response::empty(200));
    let manual = leaf(&ca, &ca_key, "manual", false, false);
    assert!(store.apply_jitr(
        Attempt::new(&ca_id, &manual, None),
        Some(&domain),
        NOW,
        (REGION, ACCOUNT),
        &mut events
    ));
    assert_eq!(events.len(), 1);
    assert!(crate::certificates::jitr::event_topic(&events[0].topic));
    let id = certificate_id(&manual);
    let record = value(store.apply(
        &request("DescribeCertificate", &["certificates", &id], Value::Null),
        &mut events,
    ));
    assert_eq!(
        record["certificateDescription"]["status"],
        "PENDING_ACTIVATION"
    );
    assert_eq!(record["certificateDescription"]["caCertificateId"], ca_id);
    assert!(!store.registry.has_thing("manual"));
}
