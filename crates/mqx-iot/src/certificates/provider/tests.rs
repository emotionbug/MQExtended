use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::{PKey, Private},
    x509::{
        X509, X509Name, X509NameBuilder, X509Req,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage},
    },
};

use super::*;

const NOW: u64 = 1_700_000_000;
const TIME: i64 = 1_700_000_000;

fn key() -> PKey<Private> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).unwrap();
    PKey::from_ec_key(EcKey::generate(&group).unwrap()).unwrap()
}

fn name(cn: &str) -> X509Name {
    let mut name = X509NameBuilder::new().unwrap();
    name.append_entry_by_nid(Nid::COMMONNAME, cn).unwrap();
    name.build()
}

struct Issuer {
    cert: X509,
    key: PKey<Private>,
}

impl Issuer {
    fn new() -> Self {
        let key = key();
        let name = name("fleet signer");
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(1).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::from_unix(TIME - 7200).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::from_unix(TIME + 7200).unwrap())
            .unwrap();
        cert.append_extension(BasicConstraints::new().critical().ca().build().unwrap())
            .unwrap();
        cert.append_extension(KeyUsage::new().critical().key_cert_sign().build().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        Self {
            cert: cert.build(),
            key,
        }
    }

    fn leaf(&self, key: &PKey<Private>, defect: Defect) -> String {
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_serial_number(&BigNum::from_u32(2).unwrap().to_asn1_integer().unwrap())
            .unwrap();
        cert.set_subject_name(&name(if defect == Defect::Subject {
            "different device"
        } else {
            "device"
        }))
        .unwrap();
        cert.set_issuer_name(self.cert.subject_name()).unwrap();
        cert.set_pubkey(key).unwrap();
        let (from, until) = match defect {
            Defect::TooLong => (TIME - 60, TIME + 4000),
            Defect::BeforeIssuer => (TIME - 7201, TIME + 30),
            Defect::AfterIssuer => (TIME - 10, TIME + 7201),
            Defect::Future => (TIME + 1, TIME + 120),
            Defect::ExpiredDuringInvoke => (TIME - 60, TIME + 1),
            _ => (TIME - 60, TIME + 1800),
        };
        cert.set_not_before(&Asn1Time::from_unix(from).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::from_unix(until).unwrap())
            .unwrap();
        let mut constraints = BasicConstraints::new();
        constraints.critical();
        if defect == Defect::Ca {
            constraints.ca();
        }
        cert.append_extension(constraints.build().unwrap()).unwrap();
        let mut usage = KeyUsage::new();
        usage.critical().digital_signature();
        if defect == Defect::Signer {
            usage.key_cert_sign();
        }
        cert.append_extension(usage.build().unwrap()).unwrap();
        if defect != Defect::NoEku {
            let mut eku = ExtendedKeyUsage::new();
            if defect == Defect::ServerOnly {
                eku.server_auth();
            } else {
                eku.client_auth();
            }
            if defect == Defect::AnyEku {
                eku.other("2.5.29.37.0");
            }
            cert.append_extension(eku.build().unwrap()).unwrap();
        }
        cert.sign(&self.key, MessageDigest::sha256()).unwrap();
        String::from_utf8(cert.build().to_pem().unwrap()).unwrap()
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Defect {
    None,
    Subject,
    Ca,
    Signer,
    NoEku,
    ServerOnly,
    AnyEku,
    TooLong,
    BeforeIssuer,
    AfterIssuer,
    Future,
    ExpiredDuringInvoke,
}

fn csr(key: &PKey<Private>) -> String {
    let mut req = X509Req::builder().unwrap();
    req.set_subject_name(&name("device")).unwrap();
    req.set_pubkey(key).unwrap();
    req.sign(key, MessageDigest::sha256()).unwrap();
    String::from_utf8(req.build().to_pem().unwrap()).unwrap()
}

#[test]
fn permits_only_matching_current_client_certificates_from_the_pinned_issuer() {
    let issuer = Issuer::new();
    let root = String::from_utf8(issuer.cert.to_pem().unwrap()).unwrap();
    let trust = ProviderTrust::from_pem(&root, 3600).unwrap();
    let device = key();
    let validated = ProviderCsr::parse(&csr(&device)).unwrap();
    assert!(ProviderCsr::parse(&format!("{}{}", csr(&device), root)).is_err());

    let valid = issuer.leaf(&device, Defect::None);
    let issue = trust
        .verify(&validated, valid.clone(), NOW, NOW + 2)
        .unwrap();
    assert_eq!(issue.pem(), valid);
    assert_eq!(
        issue.expiry(NOW).unwrap(),
        (issue.id().unwrap(), NOW + 1800)
    );

    for defect in [
        Defect::Subject,
        Defect::Ca,
        Defect::Signer,
        Defect::NoEku,
        Defect::ServerOnly,
        Defect::AnyEku,
        Defect::TooLong,
        Defect::Future,
        Defect::ExpiredDuringInvoke,
    ] {
        let reply = trust
            .verify(&validated, issuer.leaf(&device, defect), NOW, NOW + 2)
            .unwrap_err();
        assert_eq!(reply.status, 503);
    }
    let longer = ProviderTrust::from_pem(&root, 86_400).unwrap();
    for defect in [Defect::BeforeIssuer, Defect::AfterIssuer] {
        let reply = longer
            .verify(&validated, issuer.leaf(&device, defect), NOW, NOW + 2)
            .unwrap_err();
        assert_eq!(reply.status, 503);
    }
    for pem in [
        issuer.leaf(&key(), Defect::None),
        Issuer::new().leaf(&device, Defect::None),
        format!("{valid}{root}"),
        format!(
            "{valid}{}",
            String::from_utf8(device.private_key_to_pem_pkcs8().unwrap()).unwrap()
        ),
        root,
    ] {
        assert_eq!(
            trust
                .verify(&validated, pem, NOW, NOW + 2)
                .unwrap_err()
                .status,
            503
        );
    }
}
