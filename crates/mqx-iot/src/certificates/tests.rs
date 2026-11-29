use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    pkey::{PKey, Private},
    x509::{
        X509, X509Name, X509NameBuilder, X509Req,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier},
    },
};

use super::*;

mod ca;

const NOW: u64 = 1_800_000_000;
const START: i64 = NOW as i64 - 600;
const END: i64 = NOW as i64 + 7200;
const REGION: &str = "us-east-1";
const ACCOUNT: &str = "123456789012";

fn key(curve: Nid) -> PKey<Private> {
    let group = EcGroup::from_curve_name(curve).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(value: &str) -> X509Name {
    let mut subject = X509NameBuilder::new().unwrap();
    subject.append_entry_by_nid(Nid::COMMONNAME, value).unwrap();
    subject.build()
}

fn certificate(
    public_key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    ca: bool,
    serial: u32,
    start: i64,
    end: i64,
) -> X509 {
    let subject = name(if ca { "IoT test CA" } else { "IoT test client" });
    certificate_named(&subject, public_key, issuer, ca, serial, start, end)
}

fn certificate_named(
    subject: &X509Name,
    public_key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    ca: bool,
    serial: u32,
    start: i64,
    end: i64,
) -> X509 {
    let mut cert = X509::builder().unwrap();
    cert.set_version(2).unwrap();
    let serial = BigNum::from_u32(serial).unwrap().to_asn1_integer().unwrap();
    cert.set_serial_number(&serial).unwrap();
    cert.set_subject_name(subject).unwrap();
    cert.set_issuer_name(issuer.map_or(subject.as_ref(), |(cert, _)| cert.subject_name()))
        .unwrap();
    cert.set_not_before(&Asn1Time::from_unix(start).unwrap())
        .unwrap();
    cert.set_not_after(&Asn1Time::from_unix(end).unwrap())
        .unwrap();
    cert.set_pubkey(public_key).unwrap();
    let mut constraints = BasicConstraints::new();
    let mut usage = KeyUsage::new();
    if ca {
        constraints.ca();
        usage.key_cert_sign().crl_sign();
    } else {
        usage.digital_signature();
        cert.append_extension(ExtendedKeyUsage::new().client_auth().build().unwrap())
            .unwrap();
    }
    cert.append_extension(constraints.critical().build().unwrap())
        .unwrap();
    cert.append_extension(usage.critical().build().unwrap())
        .unwrap();
    let ski = SubjectKeyIdentifier::new()
        .build(&cert.x509v3_context(issuer.map(|(cert, _)| cert.as_ref()), None))
        .unwrap();
    cert.append_extension(ski).unwrap();
    cert.sign(
        issuer.map_or(public_key, |(_, key)| key),
        MessageDigest::sha256(),
    )
    .unwrap();
    cert.build()
}

fn make_authority() -> (CertificateAuthority, X509, PKey<Private>) {
    let key = key(Nid::X9_62_PRIME256V1);
    let cert = certificate(&key, None, true, 1, START, END);
    let ca = CertificateAuthority::from_pem(
        &cert.to_pem().unwrap(),
        &key.private_key_to_pem_pkcs8().unwrap(),
    )
    .unwrap();
    (ca, cert, key)
}

fn csr_pem(public_key: &PKey<Private>, signing_key: &PKey<Private>, request_ca: bool) -> String {
    let mut csr = X509Req::builder().unwrap();
    csr.set_subject_name(&name("sensor-k3")).unwrap();
    csr.set_pubkey(public_key).unwrap();
    if request_ca {
        let mut extensions = openssl::stack::Stack::new().unwrap();
        extensions
            .push(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        csr.add_extensions(&extensions).unwrap();
    }
    csr.sign(signing_key, MessageDigest::sha256()).unwrap();
    String::from_utf8(csr.build().to_pem().unwrap()).unwrap()
}

fn request(method: &str, path: &[&str], body: Option<Value>) -> Request {
    let path: Vec<_> = path.iter().map(|&segment| segment.to_owned()).collect();
    let action = action(method, &path).unwrap().to_owned();
    Request {
        action,
        path,
        query: BTreeMap::new(),
        body: body
            .map(|body| serde_json::to_vec(&body).unwrap())
            .unwrap_or_default(),
        region: REGION.into(),
        account: ACCOUNT.into(),
        now: NOW,
        nonce: [0; 16],
        mqtt: false,
    }
}

fn csr_request(pem: &str) -> Request {
    request(
        "POST",
        &["certificates"],
        Some(json!({"certificateSigningRequest": pem})),
    )
}

fn registration(pem: &str, status: Option<&str>) -> Request {
    let mut body = json!({"certificatePem": pem});
    if let Some(status) = status {
        body["status"] = json!(status);
    }
    request("POST", &["certificate", "register-no-ca"], Some(body))
}

fn success_json(reply: Response) -> Value {
    assert_eq!(reply.status, 200, "{:?}", reply.headers);
    serde_json::from_slice(&reply.body).unwrap()
}

fn do_apply(store: &mut Store, r: &Request) -> Response {
    store.apply(r, &mut Vec::new())
}

fn error(response: Response, status: u16, kind: &str) {
    assert_eq!(response.status, status);
    assert_eq!(
        response.headers.get("x-amzn-errortype").map(String::as_str),
        Some(kind)
    );
}

#[test]
fn revoked_der_stays_unusable_after_ordered_expiry_and_clock_rewind() {
    let key = key(Nid::X9_62_PRIME256V1);
    let first = certificate(&key, None, false, 1, START, END);
    let second = certificate(&key, None, false, 2, START, END + 120);
    let live = certificate(&key, None, false, 3, START, END + 240);
    let register =
        |cert: &X509| registration(&String::from_utf8(cert.to_pem().unwrap()).unwrap(), None);
    let mut store = Store::default();
    let mut revoked_ids = Vec::new();
    for cert in [&first, &second] {
        let reply = success_json(do_apply(&mut store, &register(cert)));
        let id = reply["certificateId"].as_str().unwrap();
        let mut revoke = request("PUT", &["certificates", id], None);
        revoke.query.insert("newStatus".into(), "REVOKED".into());
        assert_eq!(do_apply(&mut store, &revoke), Response::empty(200));
        let delete = request("DELETE", &["certificates", id], None);
        assert_eq!(do_apply(&mut store, &delete), Response::empty(200));
        error(
            do_apply(&mut store, &register(cert)),
            406,
            "CertificateStateException",
        );
        revoked_ids.push(id.to_owned());
    }
    let live = success_json(do_apply(&mut store, &register(&live)));
    let live_id = live["certificateId"].as_str().unwrap();
    assert_eq!(
        store.remaining_identity_capacity(),
        MAX_CERTIFICATE_IDENTITIES - 1
    );
    let snapshot = rmp_serde::to_vec(&store).unwrap();
    let restored: Store = rmp_serde::from_slice(&snapshot).unwrap();
    assert_eq!(restored.revoked, store.revoked);
    assert_eq!(restored.revoked_by_expiry, store.revoked_by_expiry);
    assert_eq!(rmp_serde::to_vec(&restored).unwrap(), snapshot);

    for mut state in [store, restored] {
        let mut activate = request("PUT", &["certificates", live_id], None);
        activate.query.insert("newStatus".into(), "ACTIVE".into());
        activate.now = END as u64;
        assert_eq!(do_apply(&mut state, &activate), Response::empty(200));
        assert!(!state.revoked.contains_key(&revoked_ids[0]));
        assert_eq!(state.revoked.get(&revoked_ids[1]), Some(&(END + 120)));
        let snapshot = rmp_serde::to_vec(&state).unwrap();
        let mut state: Store = rmp_serde::from_slice(&snapshot).unwrap();
        let mut expired = register(&first);
        expired.now = END as u64;
        error(
            do_apply(&mut state, &expired),
            400,
            "CertificateValidationException",
        );
        error(
            do_apply(&mut state, &register(&first)),
            400,
            "CertificateValidationException",
        );
        assert_eq!(
            state.active_certificate_id(&first.to_der().unwrap(), NOW),
            None
        );
        assert!(state.active(live_id, END as u64));
    }
}

#[test]
fn revocation_pruning_is_bounded_per_write() {
    let mut store = Store::default();
    let total = MAX_REVOCATION_PRUNE_PER_WRITE + 2;
    for index in 0..total {
        let id = format!("{index:064x}");
        store.revoked.insert(id.clone(), END);
        store.revoked_by_expiry.insert((END, id));
    }
    store.prune_revocations(END as u64 - 1);
    assert_eq!(store.revoked.len(), total);
    store.prune_revocations(END as u64);
    assert_eq!(store.revoked.len(), 2);
    assert_eq!(store.revoked_by_expiry.len(), 2);
    store.prune_revocations(END as u64);
    assert!(store.revoked.is_empty() && store.revoked_by_expiry.is_empty());
}

#[test]
fn certificate_pem_quota_rejects_without_index_mutation_and_releases_on_delete() {
    let key = key(Nid::X9_62_PRIME256V1);
    let pem = String::from_utf8(
        certificate(&key, None, false, 1, START, END)
            .to_pem()
            .unwrap(),
    )
    .unwrap();
    let second = String::from_utf8(
        certificate(&key, None, false, 2, START, END)
            .to_pem()
            .unwrap(),
    )
    .unwrap();
    let mut store = Store {
        pem_bytes: MAX_CERTIFICATE_PEM_BYTES - pem.len(),
        ..Store::default()
    };
    let reply = success_json(do_apply(&mut store, &registration(&pem, None)));
    assert_eq!(store.pem_bytes, MAX_CERTIFICATE_PEM_BYTES);
    error(
        do_apply(&mut store, &registration(&second, None)),
        410,
        "LimitExceededException",
    );
    assert_eq!(store.pem_bytes, MAX_CERTIFICATE_PEM_BYTES);
    assert_eq!(store.certificates.len(), 1);
    assert_eq!(store.created.len(), 1);
    let remove = request(
        "DELETE",
        &["certificates", reply["certificateId"].as_str().unwrap()],
        None,
    );
    assert_eq!(do_apply(&mut store, &remove), Response::empty(200));
    assert_eq!(store.pem_bytes, MAX_CERTIFICATE_PEM_BYTES - pem.len());
    assert!(store.created.is_empty());
    assert_eq!(do_apply(&mut store, &registration(&pem, None)).status, 200);
}

#[test]
fn enrolls_a_real_client_certificate_and_does_not_copy_csr_extensions() {
    let (ca, issuer, _) = make_authority();
    let device_key = key(Nid::SECP384R1);
    let csr = csr_pem(&device_key, &device_key, true);
    let mut r = csr_request(&csr);
    r.query.insert("setAsActive".into(), "true".into());
    assert!(prepare(&mut r, Some(&ca)).unwrap().is_none());
    let prepared = std::str::from_utf8(&r.body).unwrap();
    assert!(!prepared.contains("CERTIFICATE REQUEST"));
    assert!(!prepared.contains("PRIVATE KEY"));

    let mut store = Store::default();
    let reply = do_apply(&mut store, &r);
    let mut replica = Store::default();
    assert_eq!(do_apply(&mut replica, &r), reply);
    let reply = success_json(reply);
    let id = reply["certificateId"].as_str().unwrap();
    assert_eq!(
        reply["certificateArn"],
        format!("arn:aws:iot:{REGION}:{ACCOUNT}:cert/{id}")
    );
    let pem = reply["certificatePem"].as_str().unwrap();
    let cert = X509::from_pem(pem.as_bytes()).unwrap();
    let der = cert.to_der().unwrap();
    assert_eq!(id, hex::encode(sha256(&der)));
    assert!(cert.verify(&issuer.public_key().unwrap()).unwrap());
    assert!(cert.public_key().unwrap().public_eq(&device_key));
    assert_eq!(store.active_certificate_id(&der, NOW), Some(id));
    assert_eq!(store.active_certificate_id(&der, END as u64), None);
    assert!(store.contains_arn(reply["certificateArn"].as_str().unwrap()));

    let description = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates", id], None),
    ));
    let description = &description["certificateDescription"];
    assert_eq!(
        description["caCertificateId"],
        hex::encode(sha256(&issuer.to_der().unwrap()))
    );
    assert_eq!(description["certificatePem"], pem);
    assert_eq!(description["status"], "ACTIVE");
    assert_eq!(description["certificateMode"], "DEFAULT");
    assert_eq!(description["validity"]["notAfter"], END);

    let (_, parsed) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(!parsed.basic_constraints().unwrap().unwrap().value.ca);
    let usage = parsed.extended_key_usage().unwrap().unwrap();
    assert!(usage.value.client_auth && !usage.value.server_auth);

    let mut repeated = csr_request(&csr);
    prepare(&mut repeated, Some(&ca)).unwrap();
    let repeated = success_json(do_apply(&mut store, &repeated));
    assert_ne!(repeated["certificateId"], id);
}

#[test]
fn rejects_unconfigured_expired_mismatched_or_non_ca_signers_and_invalid_csrs() {
    let (ca, cert, ca_key) = make_authority();
    let device_key = key(Nid::X9_62_PRIME256V1);
    let good_csr = csr_pem(&device_key, &device_key, false);
    error(
        prepare(&mut csr_request(&good_csr), None).err().unwrap(),
        503,
        "ServiceUnavailableException",
    );
    assert!(
        CertificateAuthority::from_pem(
            &cert.to_pem().unwrap(),
            &device_key.private_key_to_pem_pkcs8().unwrap()
        )
        .is_err()
    );
    let leaf = certificate(&device_key, Some((&cert, &ca_key)), false, 2, START, END);
    assert!(
        CertificateAuthority::from_pem(
            &leaf.to_pem().unwrap(),
            &device_key.private_key_to_pem_pkcs8().unwrap()
        )
        .is_err()
    );
    let mut expired = csr_request(&good_csr);
    expired.now = END as u64;
    error(
        prepare(&mut expired, Some(&ca)).err().unwrap(),
        503,
        "ServiceUnavailableException",
    );

    let bad_sig = csr_pem(&device_key, &ca_key, false);
    error(
        prepare(&mut csr_request(&bad_sig), Some(&ca))
            .err()
            .unwrap(),
        400,
        "InvalidRequestException",
    );
    let unsupported = key(Nid::SECP256K1);
    let unsupported = csr_pem(&unsupported, &unsupported, false);
    error(
        prepare(&mut csr_request(&unsupported), Some(&ca))
            .err()
            .unwrap(),
        400,
        "InvalidRequestException",
    );
    let mut extra = good_csr;
    extra.push_str(std::str::from_utf8(&device_key.private_key_to_pem_pkcs8().unwrap()).unwrap());
    error(
        prepare(&mut csr_request(&extra), Some(&ca)).err().unwrap(),
        400,
        "InvalidRequestException",
    );
}

#[test]
fn generated_key_only_appears_in_the_bound_transient_response() {
    let (ca, issuer, _) = make_authority();
    let mut create = request("POST", &["keys-and-certificate"], None);
    let transient = prepare(&mut create, Some(&ca)).unwrap().unwrap();
    assert!(
        !std::str::from_utf8(&create.body)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    let mut store = Store::default();
    let committed = do_apply(&mut store, &create);
    assert!(success_json(committed.clone()).get("keyPair").is_none());
    assert!(
        !serde_json::to_string(&store)
            .unwrap()
            .contains("PRIVATE KEY")
    );
    let response = transient.complete(committed);
    assert_eq!(response.headers["cache-control"], "no-store");
    let response = success_json(response);
    let keys = &response["keyPair"];
    let private =
        PKey::private_key_from_pem(keys["PrivateKey"].as_str().unwrap().as_bytes()).unwrap();
    let public = PKey::public_key_from_pem(keys["PublicKey"].as_str().unwrap().as_bytes()).unwrap();
    let leaf = X509::from_pem(response["certificatePem"].as_str().unwrap().as_bytes()).unwrap();
    assert_eq!(private.bits(), 2048);
    assert!(private.public_eq(&public));
    assert!(private.public_eq(&leaf.public_key().unwrap()));
    assert!(leaf.verify(&issuer.public_key().unwrap()).unwrap());
    assert!(!store.active(response["certificateId"].as_str().unwrap(), NOW));

    let mut create = request("POST", &["keys-and-certificate"], None);
    let transient = prepare(&mut create, Some(&ca)).unwrap().unwrap();
    let failure = unavailable("commit not proven");
    assert_eq!(transient.complete(failure.clone()), failure);
}

#[test]
fn register_without_ca_and_lifecycle_enforce_status_dates_and_revocation() {
    let (_, issuer, issuer_key) = make_authority();
    let key = key(Nid::SECP521R1);
    let leaf = certificate(&key, Some((&issuer, &issuer_key)), false, 2, START, END);
    let pem = String::from_utf8(leaf.to_pem().unwrap()).unwrap();
    let der = leaf.to_der().unwrap();
    let mut r = registration(&pem, Some("ACTIVE"));
    assert!(prepare(&mut r, None).unwrap().is_none());
    let mut store = Store::default();
    let created = success_json(do_apply(&mut store, &r));
    assert!(created.get("certificatePem").is_none());
    let id = created["certificateId"].as_str().unwrap();
    assert_eq!(store.active_certificate_id(&der, NOW), Some(id));
    assert_eq!(store.active_certificate_id(&der, START as u64 - 1), None);
    assert_eq!(store.active_certificate_id(&der, END as u64), None);
    let duplicate = do_apply(&mut store, &r);
    error(duplicate.clone(), 409, "ResourceAlreadyExistsException");
    let dup: Value = serde_json::from_slice(&duplicate.body).unwrap();
    assert_eq!(dup["resourceId"], id);
    let description = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates", id], None),
    ));
    assert_eq!(
        description["certificateDescription"]["certificateMode"],
        "SNI_ONLY"
    );
    assert!(
        description["certificateDescription"]
            .get("caCertificateId")
            .is_none()
    );

    let mut delete = request("DELETE", &["certificates", id], None);
    delete.query.insert("forceDelete".into(), "true".into());
    error(
        do_apply(&mut store, &delete),
        406,
        "CertificateStateException",
    );
    let mut update = request("PUT", &["certificates", id], None);
    update.query.insert("newStatus".into(), "REVOKED".into());
    update.now += 10;
    assert_eq!(do_apply(&mut store, &update), Response::empty(200));
    update.now += 10;
    assert_eq!(do_apply(&mut store, &update), Response::empty(200));
    let description = success_json(do_apply(
        &mut store,
        &request("GET", &["certificates", id], None),
    ));
    assert_eq!(
        description["certificateDescription"]["lastModifiedDate"],
        NOW + 10
    );
    assert_eq!(description["certificateDescription"]["customerVersion"], 2);
    assert_eq!(store.active_certificate_id(&der, NOW + 20), None);
    update.query.insert("newStatus".into(), "ACTIVE".into());
    error(
        do_apply(&mut store, &update),
        406,
        "CertificateStateException",
    );
    assert_eq!(do_apply(&mut store, &delete), Response::empty(200));
    let mut restored: Store = serde_json::from_slice(&serde_json::to_vec(&store).unwrap()).unwrap();
    error(
        do_apply(&mut restored, &r),
        406,
        "CertificateStateException",
    );
    error(
        do_apply(&mut restored, &delete),
        404,
        "ResourceNotFoundException",
    );
}

#[test]
fn rejects_expired_invalid_and_smuggled_registration_inputs() {
    let (ca, issuer, issuer_key) = make_authority();
    let device = key(Nid::X9_62_PRIME256V1);
    let expired = certificate(
        &device,
        Some((&issuer, &issuer_key)),
        false,
        2,
        START,
        NOW as i64,
    );
    let expired = String::from_utf8(expired.to_pem().unwrap()).unwrap();
    error(
        prepare(&mut registration(&expired, None), None)
            .err()
            .unwrap(),
        400,
        "CertificateValidationException",
    );
    let ca_pem = String::from_utf8(issuer.to_pem().unwrap()).unwrap();
    error(
        prepare(&mut registration(&ca_pem, None), Some(&ca))
            .err()
            .unwrap(),
        400,
        "CertificateValidationException",
    );
    let leaf = certificate(&device, Some((&issuer, &issuer_key)), false, 3, START, END);
    let pem = String::from_utf8(leaf.to_pem().unwrap()).unwrap();
    let mut extra = pem.clone();
    extra.push_str(std::str::from_utf8(&device.private_key_to_pem_pkcs8().unwrap()).unwrap());
    error(
        prepare(&mut registration(&extra, None), None)
            .err()
            .unwrap(),
        400,
        "CertificateValidationException",
    );
    let extra = pem.replacen(
        "-----BEGIN CERTIFICATE-----",
        "-----BEGIN CERTIFICATE----- secret",
        1,
    );
    error(
        prepare(&mut registration(&extra, None), None)
            .err()
            .unwrap(),
        400,
        "CertificateValidationException",
    );
    error(
        prepare(&mut registration(&pem, Some("PENDING_ACTIVATION")), None)
            .err()
            .unwrap(),
        406,
        "CertificateStateException",
    );
}

#[test]
fn certificate_pages_follow_creation_order_and_resume_after_deletion() {
    let (_, issuer, issuer_key) = make_authority();
    let client = key(Nid::X9_62_PRIME256V1);
    let mut store = Store::default();
    let mut ids = Vec::new();
    for i in 0..3 {
        let leaf = certificate(
            &client,
            Some((&issuer, &issuer_key)),
            false,
            i + 2,
            START,
            END,
        );
        let pem = String::from_utf8(leaf.to_pem().unwrap()).unwrap();
        let mut r = registration(&pem, None);
        r.now += u64::from(i);
        let response = success_json(do_apply(&mut store, &r));
        ids.push(response["certificateId"].as_str().unwrap().to_owned());
    }
    let mut listing = request("GET", &["certificates"], None);
    let desc = success_json(do_apply(&mut store, &listing));
    assert_eq!(desc["certificates"][0]["certificateId"], ids[2]);
    assert!(desc.get("nextMarker").is_none());
    listing.query.insert("pageSize".into(), "1".into());
    listing
        .query
        .insert("isAscendingOrder".into(), "true".into());
    let first = success_json(do_apply(&mut store, &listing));
    assert_eq!(first["certificates"][0]["certificateId"], ids[0]);
    assert_eq!(
        do_apply(
            &mut store,
            &request("DELETE", &["certificates", &ids[0]], None)
        ),
        Response::empty(200)
    );
    listing.query.insert(
        "marker".into(),
        first["nextMarker"].as_str().unwrap().into(),
    );
    let second = success_json(do_apply(&mut store, &listing));
    assert_eq!(second["certificates"][0]["certificateId"], ids[1]);
    listing
        .query
        .insert("isAscendingOrder".into(), "false".into());
    error(
        do_apply(&mut store, &listing),
        400,
        "InvalidRequestException",
    );
}
