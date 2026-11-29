use super::*;

fn pem(cert: &X509) -> String {
    String::from_utf8(cert.to_pem().unwrap()).unwrap()
}

fn ca_id(cert: &X509) -> String {
    hex::encode(sha256(&cert.to_der().unwrap()))
}

fn registration_code(store: &mut Store) -> String {
    let mut r = request("GET", &["registrationcode"], None);
    assert!(prepare(&mut r, None).unwrap().is_none());
    let response = do_apply(store, &r);
    assert_eq!(response.headers["cache-control"], "no-store");
    success_json(response)["registrationCode"]
        .as_str()
        .unwrap()
        .to_owned()
}

fn registration_proof(
    code: &str,
    issuer: &X509,
    signing_key: &PKey<Private>,
    profile: (i64, i64),
) -> X509 {
    // Match the AWS CLI walkthrough: a v1 verification certificate with no EKU.
    let verification_key = key(Nid::X9_62_PRIME256V1);
    let mut cert = X509::builder().unwrap();
    cert.set_subject_name(&name(code)).unwrap();
    cert.set_issuer_name(issuer.subject_name()).unwrap();
    cert.set_serial_number(&BigNum::from_u32(55).unwrap().to_asn1_integer().unwrap())
        .unwrap();
    cert.set_pubkey(&verification_key).unwrap();
    cert.set_not_before(&Asn1Time::from_unix(profile.0).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::from_unix(profile.1).unwrap())
        .unwrap();
    cert.sign(signing_key, MessageDigest::sha256()).unwrap();
    cert.build()
}

fn ca_registration(ca: &X509, verification: Option<&X509>, active: bool) -> Request {
    let mut body = json!({"caCertificate": pem(ca)});
    if let Some(cert) = verification {
        body["verificationCertificate"] = json!(pem(cert));
    } else {
        body["certificateMode"] = json!("SNI_ONLY");
    }
    let mut r = request("POST", &["cacertificate"], Some(body));
    if active {
        r.query.insert("setAsActive".into(), "true".into());
    }
    r
}

fn leaf_registration(leaf: &X509, issuer: Option<&X509>) -> Request {
    let mut body = json!({"certificatePem": pem(leaf), "status": "ACTIVE"});
    if let Some(issuer) = issuer {
        body["caCertificatePem"] = json!(pem(issuer));
    }
    request("POST", &["certificate", "register"], Some(body))
}

fn ca_status(id: &str, status: &str) -> Request {
    let mut r = request("PUT", &["cacertificate", id], None);
    r.query.insert("newStatus".into(), status.into());
    r
}

#[test]
fn default_proof_pins_the_ca_signature_and_current_local_code() {
    let (_, issuer, issuer_key) = make_authority();
    let mut store = Store::default();
    let first = registration_code(&mut store);
    assert_eq!(first.len(), 64);
    assert_eq!(registration_code(&mut store), first);

    let expected = registration_proof(&first, &issuer, &issuer_key, (START, END));
    let expired = registration_proof(&first, &issuer, &issuer_key, (START, NOW as i64));
    let impostor_key = key(Nid::X9_62_PRIME256V1);
    let forged = registration_proof(&first, &issuer, &impostor_key, (START, END));
    for invalid in [&expired, &forged] {
        let mut r = ca_registration(&issuer, Some(invalid), true);
        error(
            prepare(&mut r, None).err().unwrap(),
            400,
            "RegistrationCodeValidationException",
        );
        error(
            do_apply(&mut store, &r),
            400,
            "RegistrationCodeValidationException",
        );
    }
    let mut wrong_namespace = ca_registration(&issuer, Some(&expected), false);
    wrong_namespace.region = "us-west-2".into();
    error(
        do_apply(&mut store, &wrong_namespace),
        400,
        "RegistrationCodeValidationException",
    );

    let delete = request("DELETE", &["registrationcode"], None);
    assert_eq!(do_apply(&mut store, &delete), Response::empty(200));
    error(
        do_apply(&mut store, &delete),
        404,
        "ResourceNotFoundException",
    );
    let second = registration_code(&mut store);
    assert_ne!(first, second);
    error(
        do_apply(&mut store, &ca_registration(&issuer, Some(&expected), true)),
        400,
        "RegistrationCodeValidationException",
    );

    let proof = registration_proof(&second, &issuer, &issuer_key, (START, END));
    let mut register = ca_registration(&issuer, Some(&proof), true);
    assert!(prepare(&mut register, None).unwrap().is_none());
    let registered = success_json(do_apply(&mut store, &register));
    assert_eq!(registered["certificateId"], ca_id(&issuer));
    assert_eq!(
        registered["certificateArn"],
        format!("arn:aws:iot:{REGION}:{ACCOUNT}:cacert/{}", ca_id(&issuer))
    );
    assert!(!store.contains_arn(registered["certificateArn"].as_str().unwrap()));
    assert_eq!(
        store.active_certificate_id(&issuer.to_der().unwrap(), NOW),
        None
    );
    error(
        do_apply(&mut store, &register),
        409,
        "ResourceAlreadyExistsException",
    );

    let mut restored: Store = serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
    assert_eq!(registration_code(&mut restored), second);
    let description = success_json(do_apply(
        &mut restored,
        &request("GET", &["cacertificate", &ca_id(&issuer)], None),
    ));
    assert_eq!(
        description["certificateDescription"]["certificatePem"],
        pem(&issuer)
    );
    assert_eq!(
        description["certificateDescription"]["certificateMode"],
        "DEFAULT"
    );
    assert_eq!(description["certificateDescription"]["status"], "ACTIVE");

    let device = key(Nid::SECP384R1);
    let leaf = certificate(&device, Some((&issuer, &issuer_key)), false, 60, START, END);
    let registered = success_json(do_apply(&mut restored, &leaf_registration(&leaf, None)));
    let id = registered["certificateId"].as_str().unwrap();
    assert!(!restored.requires_sni(id));
    assert!(restored.active(id, NOW));
    assert!(registered.get("certificatePem").is_none());
}

#[test]
fn sni_mode_requires_no_proof_and_never_skips_leaf_signature_or_ca_state() {
    let (_, issuer, issuer_key) = make_authority();
    let (_, impostor, impostor_key) = make_authority();
    let mut store = Store::default();
    let code = registration_code(&mut store);
    let proof = registration_proof(&code, &issuer, &issuer_key, (START, END));
    let mut prohibited = ca_registration(&issuer, Some(&proof), false);
    let mut body: Value = serde_json::from_slice(&prohibited.body).unwrap();
    body["certificateMode"] = json!("SNI_ONLY");
    prohibited.body = serde_json::to_vec(&body).unwrap();
    error(
        prepare(&mut prohibited, None).err().unwrap(),
        400,
        "InvalidRequestException",
    );

    let r = ca_registration(&issuer, None, false);
    let ca_response = success_json(do_apply(&mut store, &r));
    let root_id = ca_response["certificateId"].as_str().unwrap();
    let device = key(Nid::SECP384R1);
    let leaf = certificate(&device, Some((&issuer, &issuer_key)), false, 20, START, END);
    let mut r = leaf_registration(&leaf, None);
    assert!(prepare(&mut r, None).unwrap().is_none());
    error(do_apply(&mut store, &r), 406, "CertificateStateException");
    assert_eq!(
        do_apply(&mut store, &ca_status(root_id, "ACTIVE")),
        Response::empty(200)
    );
    error(
        do_apply(&mut store, &leaf_registration(&leaf, Some(&impostor))),
        400,
        "CertificateValidationException",
    );
    success_json(do_apply(
        &mut store,
        &ca_registration(&impostor, None, true),
    ));
    let forged = certificate(
        &device,
        Some((&issuer, &impostor_key)),
        false,
        21,
        START,
        END,
    );
    error(
        do_apply(&mut store, &leaf_registration(&forged, Some(&issuer))),
        400,
        "CertificateValidationException",
    );

    let registered = success_json(do_apply(&mut store, &r));
    let id = registered["certificateId"].as_str().unwrap();
    assert_eq!(
        store.active_certificate_id(&leaf.to_der().unwrap(), NOW),
        Some(id)
    );
    assert!(store.requires_sni(id));
    let describe = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates", id], None),
    ));
    assert_eq!(
        describe["certificateDescription"]["caCertificateId"],
        root_id
    );
    assert_eq!(
        describe["certificateDescription"]["certificateMode"],
        "SNI_ONLY"
    );
    let children = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates-by-ca", root_id], None),
    ));
    assert_eq!(children["certificates"][0]["certificateId"], id);

    let delete_ca = request("DELETE", &["cacertificate", root_id], None);
    error(
        do_apply(&mut store, &delete_ca),
        406,
        "CertificateStateException",
    );
    assert_eq!(
        do_apply(&mut store, &ca_status(root_id, "INACTIVE")),
        Response::empty(200)
    );
    // Deactivation closes new enrollment; the independently trusted leaf is still registered.
    assert!(store.active(id, NOW));
    error(
        do_apply(&mut store, &delete_ca),
        406,
        "CertificateStateException",
    );
    let mut revoke = request("PUT", &["certificates", id], None);
    revoke.query.insert("newStatus".into(), "REVOKED".into());
    assert_eq!(do_apply(&mut store, &revoke), Response::empty(200));
    assert_eq!(
        do_apply(&mut store, &request("DELETE", &["certificates", id], None)),
        Response::empty(200)
    );
    assert_eq!(do_apply(&mut store, &delete_ca), Response::empty(200));
    error(
        do_apply(&mut store, &delete_ca),
        404,
        "ResourceNotFoundException",
    );

    assert!(store.by_issuer.is_empty());
}

#[test]
fn distinct_certificates_can_share_a_ca_subject_and_key_only_with_explicit_disambiguation() {
    let ca_key = key(Nid::X9_62_PRIME256V1);
    let first = certificate(&ca_key, None, true, 1, START, END);
    let second = certificate(&ca_key, None, true, 2, START, END);
    let leaf_key = key(Nid::X9_62_PRIME256V1);
    let leaf = certificate(&leaf_key, Some((&first, &ca_key)), false, 3, START, END);
    let mut store = Store::default();
    success_json(do_apply(&mut store, &ca_registration(&first, None, true)));
    success_json(do_apply(&mut store, &ca_registration(&second, None, true)));
    error(
        do_apply(&mut store, &leaf_registration(&leaf, None)),
        409,
        "CertificateConflictException",
    );
    success_json(do_apply(
        &mut store,
        &leaf_registration(&leaf, Some(&first)),
    ));

    let mut page = request("GET", &["certificates-by-ca", &ca_id(&first)], None);
    page.query.insert("pageSize".into(), "1".into());
    let mut later = leaf_registration(
        &certificate(&leaf_key, Some((&first, &ca_key)), false, 4, START, END),
        Some(&first),
    );
    later.now += 1;
    let later = success_json(do_apply(&mut store, &later));
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let mut restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(rmp_serde::to_vec(&restored).unwrap(), snapshot);
    assert_eq!(restored.by_issuer, store.by_issuer);
    let first_page = success_json(do_apply(&mut store, &page));
    assert_eq!(success_json(do_apply(&mut restored, &page)), first_page);
    assert_eq!(
        first_page["certificates"][0]["certificateId"],
        later["certificateId"]
    );
    page.query.insert(
        "marker".into(),
        first_page["nextMarker"].as_str().unwrap().into(),
    );
    let second_page = success_json(do_apply(&mut store, &page));
    assert_eq!(success_json(do_apply(&mut restored, &page)), second_page);
    assert_eq!(
        second_page["certificates"][0]["certificateId"],
        ca_id(&leaf)
    );
    assert!(second_page.get("nextMarker").is_none());

    let first_leaf = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates-by-ca", &ca_id(&first)], None),
    ));
    let second_leaf = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates-by-ca", &ca_id(&second)], None),
    ));
    assert_eq!(first_leaf["certificates"].as_array().unwrap().len(), 2);
    assert_eq!(second_leaf["certificates"], json!([]));
}

#[test]
fn ca_pagination_is_scoped_and_raw_requests_cannot_configure_jitp() {
    let (_, issuer, _) = make_authority();
    let (_, second, _) = make_authority();
    let mut store = Store::default();
    let mut register = ca_registration(&issuer, None, false);
    register
        .query
        .insert("allowAutoRegistration".into(), "true".into());
    assert!(prepare(&mut register, None).unwrap().is_none());
    let id = ca_id(&issuer);
    success_json(do_apply(&mut store, &register));
    let mut template = request(
        "PUT",
        &["cacertificate", &id],
        Some(json!({"registrationConfig": {"templateName": "Sensors"}})),
    );
    template
        .query
        .insert("newAutoRegistrationStatus".into(), "DISABLE".into());
    error(
        do_apply(&mut store, &template),
        400,
        "InvalidRequestException",
    );
    let desc = success_json(do_apply(
        &mut store,
        &request("GET", &["cacertificate", &id], None),
    ));
    assert_eq!(
        desc["certificateDescription"]["autoRegistrationStatus"],
        "ENABLE"
    );
    assert!(desc.get("registrationConfig").is_none());

    let mut later = ca_registration(&second, None, false);
    later.now += 1;
    success_json(do_apply(&mut store, &later));
    let mut listing = request("GET", &["cacertificates"], None);
    listing.query.insert("pageSize".into(), "1".into());
    let first = success_json(do_apply(&mut store, &listing));
    assert_eq!(first["certificates"][0]["certificateId"], ca_id(&second));
    let marker = first["nextMarker"].as_str().unwrap();
    listing.query.insert("marker".into(), marker.into());
    assert_eq!(
        success_json(do_apply(&mut store, &listing))["certificates"][0]["certificateId"],
        id
    );
    listing
        .query
        .insert("templateName".into(), "Sensors".into());
    error(
        do_apply(&mut store, &listing),
        400,
        "InvalidRequestException",
    );
    listing.query.remove("marker");
    assert_eq!(
        success_json(do_apply(&mut store, &listing))["certificates"],
        json!([])
    );
}

#[test]
fn ca_and_client_tags_live_on_the_exact_resource_and_are_removed_with_it() {
    let (_, issuer, issuer_key) = make_authority();
    let mut store = Store::default();
    let mut r = ca_registration(&issuer, None, true);
    let mut body: Value = serde_json::from_slice(&r.body).unwrap();
    body["tags"] = json!([{"Key": "stage", "Value": "test"}]);
    r.body = serde_json::to_vec(&body).unwrap();
    assert!(prepare(&mut r, None).unwrap().is_none());
    let ca_response = success_json(do_apply(&mut store, &r));
    let ca_arn = ca_response["certificateArn"].as_str().unwrap();

    let client_key = key(Nid::SECP384R1);
    let leaf = certificate(
        &client_key,
        Some((&issuer, &issuer_key)),
        false,
        5,
        START,
        END,
    );
    let client_response = success_json(do_apply(&mut store, &leaf_registration(&leaf, None)));
    let client_arn = client_response["certificateArn"].as_str().unwrap();
    let mut list = request("GET", &["cacertificates"], None);
    list.action = "ListTagsForResource".into();
    list.query.insert("resourceArn".into(), ca_arn.into());
    assert_eq!(
        success_json(store.tags(&list, ca_arn))["tags"],
        json!([{"Key": "stage", "Value": "test"}])
    );
    let mut tag = list.clone();
    tag.action = "TagResource".into();
    tag.query.clear();
    tag.body = serde_json::to_vec(
        &json!({"resourceArn": client_arn, "tags": [{"Key": "unit", "Value": "sensor"}]}),
    )
    .unwrap();
    assert_eq!(store.tags(&tag, client_arn), Response::empty(200));
    list.query.insert("resourceArn".into(), client_arn.into());
    assert_eq!(
        success_json(store.tags(&list, client_arn))["tags"],
        json!([{"Key": "unit", "Value": "sensor"}])
    );
    let mut untag = tag;
    untag.action = "UntagResource".into();
    untag.body =
        serde_json::to_vec(&json!({"resourceArn": client_arn, "tagKeys": ["unit"]})).unwrap();
    assert_eq!(store.tags(&untag, client_arn), Response::empty(200));
    assert_eq!(
        success_json(store.tags(&list, client_arn))["tags"],
        json!([])
    );

    let id = client_response["certificateId"].as_str().unwrap();
    let mut update = request("PUT", &["certificates", id], None);
    update.query.insert("newStatus".into(), "INACTIVE".into());
    assert_eq!(do_apply(&mut store, &update), Response::empty(200));
    assert_eq!(
        do_apply(&mut store, &request("DELETE", &["certificates", id], None)),
        Response::empty(200)
    );
    error(
        store.tags(&list, client_arn),
        404,
        "ResourceNotFoundException",
    );
}

#[test]
fn an_intermediate_must_be_registered_as_the_direct_issuer() {
    let (_, root, root_key) = make_authority();
    let issuer_key = key(Nid::SECP384R1);
    let issuer = certificate_named(
        &name("IoT test intermediate"),
        &issuer_key,
        Some((&root, &root_key)),
        true,
        11,
        START,
        END,
    );
    let client_key = key(Nid::X9_62_PRIME256V1);
    let client = certificate(
        &client_key,
        Some((&issuer, &issuer_key)),
        false,
        12,
        START,
        END,
    );
    let mut store = Store::default();
    success_json(do_apply(&mut store, &ca_registration(&root, None, true)));
    error(
        do_apply(&mut store, &leaf_registration(&client, Some(&root))),
        400,
        "CertificateValidationException",
    );
    error(
        do_apply(&mut store, &ca_registration(&client, None, true)),
        400,
        "CertificateValidationException",
    );
    let mut expired = ca_registration(&issuer, None, true);
    expired.now = END as u64;
    error(
        prepare(&mut expired, None).err().unwrap(),
        400,
        "CertificateValidationException",
    );
    success_json(do_apply(&mut store, &ca_registration(&issuer, None, true)));
    let registered = success_json(do_apply(
        &mut store,
        &leaf_registration(&client, Some(&issuer)),
    ));
    assert!(store.requires_sni(registered["certificateId"].as_str().unwrap()));
}

#[test]
fn jitr_commit_rechecks_scope_and_opt_in_and_caps_pending_state() {
    use crate::certificates::jitr::{Admission, Attempt};

    let mut store = Store::default();
    let (_, ca, signing_key) = make_authority();
    let leaf_key = key(Nid::X9_62_PRIME256V1);
    let issuer_id = ca_id(&ca);
    let mut register = ca_registration(&ca, None, true);
    register
        .query
        .insert("allowAutoRegistration".into(), "true".into());
    success_json(do_apply(&mut store, &register));
    let attempt = |serial| {
        let leaf = certificate(
            &leaf_key,
            Some((&ca, &signing_key)),
            false,
            serial,
            START,
            END,
        );
        Attempt::new(&issuer_id, &leaf.to_der().unwrap(), None)
    };
    let apply = |store: &mut Store, attempt: &Attempt, now, region| {
        let verified = store.verify_jitr(
            attempt.ca_id.clone(),
            &attempt.leaf_der,
            now,
            region,
            ACCOUNT,
        )?;
        store.register_jitr(verified, now, region, ACCOUNT)
    };
    let first = attempt(1);
    assert!(
        store.jitr_admission(&issuer_id, &first.leaf_der, NOW, REGION, ACCOUNT)
            == Admission::Candidate
    );
    assert!(apply(&mut store, &first, NOW, "us-west-2").is_none());
    assert_eq!(
        do_apply(&mut store, &ca_status(&issuer_id, "INACTIVE")),
        Response::empty(200)
    );
    assert!(apply(&mut store, &first, NOW, REGION).is_none());
    assert_eq!(
        do_apply(&mut store, &ca_status(&issuer_id, "ACTIVE")),
        Response::empty(200)
    );
    let event = apply(&mut store, &first, NOW, REGION).unwrap();
    assert!(crate::certificates::jitr::event_topic(&event.topic));
    assert!(apply(&mut store, &first, NOW + 1, REGION).is_none());
    for serial in 2..=64 {
        assert!(apply(&mut store, &attempt(serial), NOW, REGION).is_some());
    }
    let overflow = attempt(65);
    assert!(apply(&mut store, &overflow, NOW, REGION).is_none());
    let first_id = hex::encode(sha256(&first.leaf_der));
    let mut revoke = request("PUT", &["certificates", &first_id], None);
    revoke.query.insert("newStatus".into(), "REVOKED".into());
    assert_eq!(do_apply(&mut store, &revoke), Response::empty(200));
    let delete = request("DELETE", &["certificates", &first_id], None);
    assert_eq!(do_apply(&mut store, &delete), Response::empty(200));
    assert!(apply(&mut store, &first, NOW, REGION).is_none());
    assert!(apply(&mut store, &overflow, NOW, REGION).is_some());
}
