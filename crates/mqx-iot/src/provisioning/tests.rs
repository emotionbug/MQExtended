use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{X509, X509Name, X509NameBuilder, X509Req, extension::BasicConstraints},
};

use super::*;

mod jitp;

const NOW: u64 = 1_800_000_000;
const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";
const ROLE: &str = "arn:aws:iam::123456789012:role/factory";
const ISSUE: &str = "$aws/certificates/create/json";
const CSR: &str = "$aws/certificates/create-from-csr/json";
const REGISTER: &str = "$aws/provisioning-templates/factory/provision/json";

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(common_name: &str) -> X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, common_name)
        .unwrap();
    name.build()
}

fn service() -> Service {
    let key = key();
    let name = name("MQX Fleet Test Root");
    let mut ca = X509::builder().unwrap();
    ca.set_version(2).unwrap();
    ca.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    ca.set_subject_name(&name).unwrap();
    ca.set_issuer_name(&name).unwrap();
    ca.set_pubkey(&key).unwrap();
    ca.set_not_before(&Asn1Time::from_unix(NOW as i64 - 300).unwrap())
        .unwrap();
    ca.set_not_after(&Asn1Time::from_unix(NOW as i64 + 7200).unwrap())
        .unwrap();
    ca.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
        .unwrap();
    ca.sign(&key, MessageDigest::sha256()).unwrap();
    let ca = Arc::new(
        CertificateAuthority::from_pem(
            &ca.build().to_pem().unwrap(),
            &key.private_key_to_pem_pkcs8().unwrap(),
        )
        .unwrap(),
    );
    let settings = serde_json::from_value(json!({
        "roles": { (ROLE): { "thing_name_prefix": "factory-", "policies": ["factory-policy"], "thing_groups": ["factory-group"] } },
        "register_thing_role": ROLE,
    })).unwrap();
    Service::new(Some(ca), settings, ACCOUNT).unwrap()
}

fn request(action: &str, path: &[&str], body: Value) -> Request {
    Request {
        action: action.into(),
        path: path.iter().map(|s| (*s).to_owned()).collect(),
        query: BTreeMap::new(),
        body: if body.is_null() {
            Vec::new()
        } else {
            serde_json::to_vec(&body).unwrap()
        },
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: NOW,
        nonce: [1; 16],
        mqtt: false,
    }
}

fn template() -> Value {
    json!({
        "Parameters":{"Serial":{"Type":"String"}},
        "Resources":{
            "thing":{"Type":"AWS::IoT::Thing","Properties":{
                "ThingName":{"Fn::Join":["",["factory-",{"Ref":"Serial"}]]},
                "ThingGroups":["factory-group"],
                "AttributePayload":{"serial":{"Ref":"Serial"}},
            }},
            "certificate":{"Type":"AWS::IoT::Certificate","Properties":{
                "CertificateId":{"Ref":"AWS::IoT::Certificate::Id"},
                "Status":"ACTIVE", "ThingPrincipalType":"EXCLUSIVE_THING",
            }},
            "policy":{"Type":"AWS::IoT::Policy","Properties":{"PolicyName":"factory-policy"}},
        },
        "DeviceConfiguration":{"Serial":{"Ref":"Serial"}},
    })
}

fn csr() -> String {
    let key = key();
    let mut csr = X509Req::builder().unwrap();
    csr.set_subject_name(&name("MQX Fleet Test Device"))
        .unwrap();
    csr.set_pubkey(&key).unwrap();
    csr.sign(&key, MessageDigest::sha256()).unwrap();
    String::from_utf8(csr.build().to_pem().unwrap()).unwrap()
}

fn create(body: Value, enabled: bool) -> Request {
    request(
        "CreateProvisioningTemplate",
        &["provisioning-templates"],
        json!({
            "templateName":"factory", "enabled":enabled, "provisioningRoleArn":ROLE, "templateBody":body.to_string(),
        }),
    )
}

fn admin(store: &mut crate::Store, service: &Service, r: Request) -> Response {
    let (cmd, key) = service.prepare_admin(r).unwrap();
    let response = store.fleet_admin(cmd, &mut Vec::new());
    match key {
        Some(key) => key.complete(response),
        None => response,
    }
}

fn value(response: Response) -> Value {
    assert_eq!(
        response.status,
        200,
        "{}",
        String::from_utf8_lossy(&response.body)
    );
    serde_json::from_slice(&response.body).unwrap()
}

fn bootstrap(store: &mut crate::Store, service: &Service) -> Owner {
    let response = value(admin(
        store,
        service,
        request(
            "CreateProvisioningClaim",
            &["provisioning-templates", "factory", "provisioning-claim"],
            Value::Null,
        ),
    ));
    let id = response["certificateId"].as_str().unwrap();
    assert_eq!(response["expiration"], NOW + CLAIM_TTL);
    assert!(
        response["keyPair"]["PrivateKey"]
            .as_str()
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert!(store.certificates.certificate_arn(id).is_none());
    let target = store
        .fleet_claim_target(id, false, NOW, REGION, ACCOUNT)
        .unwrap();
    assert!(
        store
            .fleet_claim_target(id, false, NOW + CLAIM_TTL, REGION, ACCOUNT)
            .is_none()
    );
    Owner {
        target,
        client: "mqx-bootstrap-one".into(),
        connection: [1; 16],
        epoch: 1,
    }
}

fn device(
    store: &mut crate::Store,
    service: &Service,
    owner: &Owner,
    topic: &str,
    input: Value,
    now: u64,
) -> Response {
    let bytes = if input.is_null() {
        Vec::new()
    } else {
        serde_json::to_vec(&input).unwrap()
    };
    let (cmd, secret) =
        match service.prepare_mqtt(&Topic::request(topic).unwrap(), &bytes, &owner.target, now) {
            Ok(p) => p,
            Err(error) => return error,
        };
    // Commands and snapshots carry no materialized MQTT response.
    let encoded = serde_json::to_vec(&cmd).unwrap();
    assert!(!String::from_utf8_lossy(&encoded).contains("certificateOwnershipToken"));
    assert!(!String::from_utf8_lossy(&encoded).contains("PRIVATE KEY"));
    let response = store.fleet_device(cmd, owner.clone(), now, REGION, ACCOUNT, &mut Vec::new());
    match secret {
        Some(secret) => secret.complete(response),
        None => response,
    }
}

#[test]
fn owner_token_is_one_use_and_bound_to_connection_with_atomic_attachment() {
    let service = service();
    let mut store = crate::Store::default();
    value(admin(&mut store, &service, create(template(), true)));
    let owner = bootstrap(&mut store, &service);
    let issued = value(device(
        &mut store,
        &service,
        &owner,
        ISSUE,
        Value::Null,
        NOW,
    ));
    let id = issued["certificateId"].as_str().unwrap();
    let target = arn(REGION, ACCOUNT, "cert", id);
    let token = issued["certificateOwnershipToken"].as_str().unwrap();
    assert_eq!(token.len(), 43);
    assert!(
        issued["privateKey"]
            .as_str()
            .unwrap()
            .contains("PRIVATE KEY")
    );
    assert!(store.certificates.pending_arn(&target));
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    assert!(!snapshot.windows(token.len()).any(|w| w == token.as_bytes()));
    assert!(!snapshot.windows(11).any(|w| w == b"PRIVATE KEY"));
    let mut store: crate::Store = rmp_serde::from_slice(&snapshot).unwrap();
    let body = json!({"certificateOwnershipToken":token,"parameters":{"Serial":"A"}});
    let mut other = owner.clone();
    other.connection = [2; 16];
    assert_eq!(
        device(&mut store, &service, &other, REGISTER, body.clone(), NOW).status,
        403
    );
    assert_eq!(
        device(&mut store, &service, &owner, REGISTER, body.clone(), NOW).status,
        404
    );
    assert!(!store.registry.has_thing("factory-A"));
    assert!(store.certificates.pending_arn(&target));
    let group = request(
        "CreateThingGroup",
        &["thing-groups", "factory-group"],
        Value::Null,
    );
    assert_eq!(store.apply(&group, &mut Vec::new()).status, 200);
    let policy = request(
        "CreatePolicy",
        &["policies", "factory-policy"],
        json!({"policyDocument":json!({
        "Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"iot:Connect","Resource":arn(REGION,ACCOUNT,"client","factory-A")}]
    }).to_string()}),
    );
    assert_eq!(store.apply(&policy, &mut Vec::new()).status, 200);
    let reply = value(device(
        &mut store,
        &service,
        &owner,
        REGISTER,
        body.clone(),
        NOW,
    ));
    assert_eq!(reply["thingName"], "factory-A");
    assert_eq!(reply["deviceConfiguration"]["Serial"], "A");
    assert!(store.device_active(&target, NOW));
    assert_eq!(
        store.attached_thing(&target, "factory-A"),
        Some("factory-A")
    );
    assert!(store.allows_device(
        &target,
        "factory-A",
        "iot:Connect",
        &arn(REGION, ACCOUNT, "client", "factory-A"),
        NOW,
        REGION,
        ACCOUNT
    ));
    assert_eq!(
        device(&mut store, &service, &owner, REGISTER, body, NOW).status,
        403
    );
}

#[test]
fn csr_has_no_private_key_and_expiry_removes_pending_certificates() {
    let service = service();
    let mut store = crate::Store::default();
    value(admin(&mut store, &service, create(template(), true)));
    let owner = bootstrap(&mut store, &service);
    let response = value(device(
        &mut store,
        &service,
        &owner,
        CSR,
        json!({"certificateSigningRequest":csr()}),
        NOW,
    ));
    assert!(response.get("privateKey").is_none());
    let id = response["certificateId"].as_str().unwrap();
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let restored: crate::Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(rmp_serde::to_vec(&restored).unwrap(), snapshot);
    assert_eq!(
        store.provisioning.claims_by_template,
        restored.provisioning.claims_by_template
    );
    assert_eq!(
        store.provisioning.pending_by_certificate,
        restored.provisioning.pending_by_certificate
    );
    for mut store in [store, restored] {
        assert_eq!(store.fleet_next_expiry(), Some(NOW + CLAIM_TTL));
        assert!(store.fleet_expire(NOW + CLAIM_TTL));
        assert_eq!(store.fleet_next_expiry(), Some(NOW + OWNERSHIP_TTL));
        assert!(store.certificates.certificate_arn(id).is_some());
        assert!(store.fleet_expire(NOW + OWNERSHIP_TTL));
        assert!(store.certificates.certificate_arn(id).is_none());
        assert_eq!(store.fleet_next_expiry(), None);
        assert!(store.provisioning.claims_by_template.is_empty());
        assert!(store.provisioning.pending_by_certificate.is_empty());
    }
}

#[test]
fn deleting_a_pending_certificate_releases_its_ownership_token_and_expiry() {
    let service = service();
    let mut store = crate::Store::default();
    value(admin(&mut store, &service, create(template(), true)));
    let owner = bootstrap(&mut store, &service);
    let issued = value(device(
        &mut store,
        &service,
        &owner,
        ISSUE,
        Value::Null,
        NOW,
    ));
    let id = issued["certificateId"].as_str().unwrap();
    let mut store: crate::Store =
        rmp_serde::from_slice(&rmp_serde::to_vec(&store).unwrap()).unwrap();
    let delete = request("DeleteCertificate", &["certificates", id], Value::Null);
    assert_eq!(store.apply(&delete, &mut Vec::new()), Response::empty(200));
    assert!(store.certificates.certificate_arn(id).is_none());
    assert!(store.provisioning.pending_by_certificate.is_empty());
    let body = json!({
        "certificateOwnershipToken": issued["certificateOwnershipToken"],
        "parameters": {"Serial": "A"},
    });
    assert_eq!(
        device(&mut store, &service, &owner, REGISTER, body, NOW).status,
        403
    );
    let mut restored: crate::Store =
        rmp_serde::from_slice(&rmp_serde::to_vec(&store).unwrap()).unwrap();
    assert!(restored.fleet_expire(NOW + CLAIM_TTL));
    assert_eq!(restored.fleet_next_expiry(), None);
}

#[test]
fn template_roles_default_versions_and_restricted_fields() {
    let service = service();
    let mut store = crate::Store::default();
    let mut body = template();
    body["Resources"]["policy"]["Properties"]["PolicyName"] = json!("unapproved");
    assert_eq!(admin(&mut store, &service, create(body, true)).status, 403);
    let mut body = template();
    body["Resources"]["thing"]["Properties"]["ThingGroups"] = json!([{"Ref":"Serial"}]);
    assert_eq!(admin(&mut store, &service, create(body, true)).status, 400);
    assert_eq!(
        value(admin(&mut store, &service, create(template(), false)))["defaultVersionId"],
        1
    );
    let mut second = template();
    second["DeviceConfiguration"]["Revision"] = json!("v2");
    let mut version = request(
        "CreateProvisioningTemplateVersion",
        &["provisioning-templates", "factory", "versions"],
        json!({"templateBody":second.to_string()}),
    );
    version.query.insert("setAsDefault".into(), "true".into());
    assert_eq!(value(admin(&mut store, &service, version))["versionId"], 2);
    let configuration = |state: &crate::Store| {
        state.provisioning.templates["factory"]
            .current()
            .resolve(
                &BTreeMap::from([("Serial".into(), "A".into())]),
                Some(&"a".repeat(64)),
                &service.roles.roles[ROLE],
            )
            .unwrap()
            .configuration
    };
    let expected = BTreeMap::from([
        ("Serial".into(), "A".into()),
        ("Revision".into(), "v2".into()),
    ]);
    assert_eq!(configuration(&store), expected);
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(rmp_serde::to_vec(&store).unwrap(), snapshot);
    assert_eq!(configuration(&store), expected);
    let mut list = request(
        "ListProvisioningTemplateVersions",
        &["provisioning-templates", "factory", "versions"],
        Value::Null,
    );
    list.query.insert("maxResults".into(), "1".into());
    let first = value(admin(&mut store, &service, list.clone()));
    assert_eq!(first["versions"][0]["versionId"], 1);
    list.query.insert(
        "nextToken".into(),
        first["nextToken"].as_str().unwrap().into(),
    );
    assert_eq!(
        value(admin(&mut store, &service, list))["versions"][0]["isDefaultVersion"],
        true
    );
    let claim = request(
        "CreateProvisioningClaim",
        &["provisioning-templates", "factory", "provisioning-claim"],
        Value::Null,
    );
    assert_eq!(admin(&mut store, &service, claim).status, 403);
}

#[test]
fn cbor_wire_matches_schema_and_rejects_duplicates() {
    let body = b"\xa1\x6aparameters\xbf\x66Serial\x61A\xff";
    let decoded: Value = Format::Cbor.decode(body).unwrap();
    assert_eq!(decoded["parameters"]["Serial"], "A");
    assert!(
        Format::Cbor
            .decode::<Value>(b"\xa2\x61x\x61a\x61x\x61b")
            .is_err()
    );
    assert!(Format::Cbor.decode::<Value>(b"\xa0\xa0").is_err());
    assert_eq!(
        Format::Cbor.reply(Response::json(200, json!({"thingName":"a"}))),
        (true, b"\xa1\x69thingName\x61a".to_vec())
    );
}

#[test]
fn enabling_a_provider_rejects_an_in_flight_local_csr() {
    let service = service();
    let mut store = crate::Store::default();
    value(admin(&mut store, &service, create(template(), true)));
    let owner = bootstrap(&mut store, &service);
    let input = serde_json::to_vec(&json!({"certificateSigningRequest":csr()})).unwrap();
    let (device, secret) = service
        .prepare_mqtt(&Topic::request(CSR).unwrap(), &input, &owner.target, NOW)
        .unwrap();
    let provider = request(
        "CreateCertificateProvider",
        &["certificate-providers", "signer"],
        json!({
            "lambdaFunctionArn": format!("arn:aws:lambda:{REGION}:{ACCOUNT}:function:signer"),
            "accountDefaultForOperations": ["CreateCertificateFromCsr"],
        }),
    );
    value(store.apply(&provider, &mut Vec::new()));
    let reply = store.fleet_device(device, owner, NOW, REGION, ACCOUNT, &mut Vec::new());
    assert_eq!(secret.unwrap().complete(reply).status, 409);
    assert!(store.provisioning.pending.is_empty());
}

#[test]
fn ordinary_list_things_does_not_use_provisioning() {
    assert!(!handles(&request("ListThings", &["things"], Value::Null)));
    assert!(handles(&request("RegisterThing", &["things"], Value::Null)));
}
