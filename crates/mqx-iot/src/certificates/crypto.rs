use openssl::{
    asn1::Asn1Time,
    bn::{BigNum, MsbOption},
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{HasPublic, Id, PKey, PKeyRef, Private, Public},
    sha::sha256,
    stack::Stack,
    x509::{
        X509, X509NameRef, X509PurposeId, X509Ref, X509Req, X509StoreContext, X509VerifyResult,
        extension::{
            AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage,
            SubjectKeyIdentifier,
        },
        store::X509StoreBuilder,
        verify::{X509VerifyFlags, X509VerifyParam},
    },
};
use x509_parser::{
    certificate::X509Certificate,
    certification_request::X509CertificationRequest,
    extensions::ParsedExtension,
    oid_registry::{OID_NIST_HASH_SHA256, OID_NIST_HASH_SHA384, OID_NIST_HASH_SHA512},
    pem::parse_x509_pem,
    prelude::FromDer,
    signature_algorithm::SignatureAlgorithm,
};

const MAX_CERT_PEM: usize = 65_536;
const MAX_CSR_PEM: usize = 4_096;
const ISSUED_VALIDITY_SECONDS: i64 = 365 * 24 * 60 * 60;
const CLOCK_SKEW_SECONDS: i64 = 300;

/// Local, operator-owned signing authority. Never part of a command or snapshot.
pub struct CertificateAuthority {
    certificate: X509,
    key: PKey<Private>,
    pub(super) id: String,
    validity: Validity,
}

impl CertificateAuthority {
    /// Load a single CA certificate and matching unencrypted PEM signing key.
    /// Use a dedicated IoT CA, not a CA used to trust unrelated services.
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, &'static str> {
        let der = certificate_der(cert).ok_or("expected a single PEM CA certificate")?;
        let info = parse_certificate(&der).ok_or("invalid X.509 CA certificate")?;
        if !info
            .basic_constraints()
            .ok()
            .flatten()
            .is_some_and(|ext| ext.value.ca)
            || !info
                .key_usage()
                .map_err(|_| "invalid CA key usage")?
                .is_none_or(|ext| ext.value.key_cert_sign())
        {
            return Err("certificate is not authorized to sign certificates");
        }
        let validity = validity(&info).ok_or("invalid CA certificate validity interval")?;
        let certificate = X509::from_der(&der).map_err(|_| "invalid X.509 CA certificate")?;
        // Refuse encrypted inputs without ever prompting for a passphrase.
        let key = PKey::private_key_from_pem_callback(key, |_| Err(ErrorStack::get()))
            .map_err(|_| "expected an unencrypted PEM CA signing key")?;
        let public = certificate
            .public_key()
            .map_err(|_| "invalid CA public key")?;
        if !supported_key(&public) || !public.public_eq(&key) {
            return Err("CA signing key does not match a supported CA public key");
        }
        Ok(Self {
            certificate,
            key,
            id: hex::encode(sha256(&der)),
            validity,
        })
    }

    pub(super) fn issue_for<T: HasPublic>(
        &self,
        subject: &X509NameRef,
        public_key: &PKeyRef<T>,
        now: u64,
        ttl: Option<u64>,
    ) -> Result<(String, String), &'static str> {
        if !self.validity.contains(now) {
            return Err("the configured CA certificate is not currently valid");
        }
        let now = i64::try_from(now).map_err(|_| "invalid issuance time")?;
        let cert = self
            .build_leaf(subject, public_key, now, ttl)
            .map_err(|_| "the configured CA could not issue a client certificate")?;
        // Verify against only the explicitly configured issuer, including intermediate
        // authorities used as trust anchors. No host roots or system clock are consulted.
        if !self.verify_leaf(&cert, now).unwrap_or(false) {
            return Err("the issued certificate failed verification against the configured CA");
        }
        let fingerprint = cert
            .digest(MessageDigest::sha256())
            .map_err(|_| "could not fingerprint the issued certificate")?;
        let pem = cert
            .to_pem()
            .map_err(|_| "could not encode the issued certificate")?;
        let pem = String::from_utf8(pem).map_err(|_| "could not encode the issued certificate")?;
        Ok((pem, hex::encode(fingerprint)))
    }

    fn build_leaf<T: HasPublic>(
        &self,
        subject: &X509NameRef,
        public_key: &PKeyRef<T>,
        now: i64,
        ttl: Option<u64>,
    ) -> Result<X509, ErrorStack> {
        let mut cert = X509::builder()?;
        cert.set_version(2)?;
        let mut serial = BigNum::new()?;
        // Positive, unique, 20-octet RFC 5280 serials, without a DER sign-padding octet.
        serial.rand(159, MsbOption::ONE, false)?;
        let serial = serial.to_asn1_integer()?;
        cert.set_serial_number(&serial)?;
        cert.set_subject_name(subject)?;
        cert.set_issuer_name(self.certificate.subject_name())?;
        cert.set_pubkey(public_key)?;
        let not_before =
            Asn1Time::from_unix(self.validity.not_before.max(now - CLOCK_SKEW_SECONDS))?;
        let not_after = Asn1Time::from_unix(
            self.validity.not_after.min(
                now.saturating_add(
                    ttl.and_then(|s| i64::try_from(s).ok())
                        .unwrap_or(ISSUED_VALIDITY_SECONDS),
                ),
            ),
        )?;
        cert.set_not_before(&not_before)?;
        cert.set_not_after(&not_after)?;
        // CSR extension requests are deliberately not copied into a client credential.
        cert.append_extension(BasicConstraints::new().critical().build()?)?;
        cert.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
        cert.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
        let ski = SubjectKeyIdentifier::new()
            .build(&cert.x509v3_context(Some(&self.certificate), None))?;
        cert.append_extension(ski)?;
        if self.certificate.subject_key_id().is_some() {
            let aki = AuthorityKeyIdentifier::new()
                .keyid(true)
                .build(&cert.x509v3_context(Some(&self.certificate), None))?;
            cert.append_extension(aki)?;
        }
        cert.sign(&self.key, MessageDigest::sha256())?;
        Ok(cert.build())
    }

    fn verify_leaf(&self, cert: &X509, now: i64) -> Result<bool, ErrorStack> {
        verify_direct(&self.certificate, cert, now, X509PurposeId::SSL_CLIENT)
    }
}

#[derive(Debug, Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Validity {
    pub(super) not_before: i64,
    pub(super) not_after: i64,
}

impl Validity {
    pub(super) fn contains(self, now: u64) -> bool {
        i64::try_from(now).is_ok_and(|now| self.not_before <= now && now < self.not_after)
    }
}

pub(super) struct RegisteredCa {
    pub(super) id: String,
    pub(super) validity: Validity,
    pub(super) certificate: X509,
}

pub(super) fn read_ca(pem: &str) -> Option<RegisteredCa> {
    let der = certificate_der(pem.as_bytes())?;
    let info = parse_certificate(&der)?;
    if !info
        .basic_constraints()
        .ok()?
        .is_some_and(|ext| ext.value.ca)
        || !info
            .key_usage()
            .ok()?
            .is_none_or(|ext| ext.value.key_cert_sign())
    {
        return None;
    }
    let certificate = X509::from_der(&der).ok()?;
    let public_key = certificate.public_key().ok()?;
    if !supported_key(&public_key) || !supported_signature(&certificate, &info) {
        return None;
    }
    if certificate
        .subject_name()
        .try_cmp(certificate.issuer_name())
        .ok()?
        .is_eq()
        && !certificate.verify(&public_key).ok()?
    {
        return None;
    }
    Some(RegisteredCa {
        id: hex::encode(sha256(&der)),
        validity: validity(&info)?,
        certificate,
    })
}

pub(super) fn read_proof(pem: &str, now: u64) -> Option<(X509, String)> {
    let der = certificate_der(pem.as_bytes())?;
    let info = parse_certificate(&der)?;
    let certificate = X509::from_der(&der).ok()?;
    let public_key = certificate.public_key().ok()?;
    if info
        .basic_constraints()
        .ok()?
        .is_some_and(|ext| ext.value.ca)
        || info
            .key_usage()
            .ok()?
            .is_some_and(|ext| ext.value.key_cert_sign())
        || !validity(&info)?.contains(now)
        || !supported_key(&public_key)
        || !supported_signature(&certificate, &info)
    {
        return None;
    }
    let mut common_names = info.subject().iter_common_name();
    let code = common_names.next()?.as_str().ok()?;
    common_names
        .next()
        .is_none()
        .then(|| (certificate, code.to_owned()))
}

pub(super) fn verify_registered_child(
    issuer: &X509Ref,
    child: &X509Ref,
    now: u64,
    tls_client: bool,
) -> bool {
    let Ok(now) = i64::try_from(now) else {
        return false;
    };
    let purpose = if tls_client {
        X509PurposeId::SSL_CLIENT
    } else {
        X509PurposeId::ANY
    };
    verify_direct(issuer, child, now, purpose).unwrap_or(false)
}

fn verify_direct(
    issuer: &X509Ref,
    child: &X509Ref,
    now: i64,
    purpose: X509PurposeId,
) -> Result<bool, ErrorStack> {
    if issuer.issued(child) != X509VerifyResult::OK {
        return Ok(false);
    }
    let mut params = X509VerifyParam::new()?;
    params.set_time(now);
    params.set_purpose(purpose)?;
    params.set_depth(0);
    params.set_auth_level(2);
    params.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
    let mut store = X509StoreBuilder::new()?;
    store.add_cert(issuer.to_owned())?;
    store.set_param(&params)?;
    let chain = Stack::new()?;
    X509StoreContext::new()?.init(&store.build(), child, &chain, |ctx| {
        // A direct chain has exactly [leaf, pinned issuer]. Never treat the leaf
        // itself as the trust anchor, even if the subject names coincide.
        Ok(ctx.verify_cert()? && ctx.chain().is_some_and(|chain| chain.len() == 2))
    })
}

pub(super) struct Leaf {
    pub(super) id: String,
    pub(super) validity: Validity,
}

pub(super) fn read_leaf(pem: &str) -> Option<Leaf> {
    read_device(pem).map(|(metadata, _)| metadata)
}

pub(super) fn read_device(pem: &str) -> Option<(Leaf, X509)> {
    let der = certificate_der(pem.as_bytes())?;
    let (validity, certificate) = device_profile(&der)?;
    // No-CA registration pins DER without changing the listener trust store.
    Some((
        Leaf {
            id: hex::encode(sha256(&der)),
            validity,
        },
        certificate,
    ))
}

pub(super) fn device_profile(der: &[u8]) -> Option<(Validity, X509)> {
    parse_device_profile(der, false)
}

pub(super) fn read_provider_device(pem: &str) -> Option<(Validity, X509)> {
    let der = certificate_der(pem.as_bytes())?;
    parse_device_profile(&der, true)
}

fn parse_device_profile(der: &[u8], explicit_usage: bool) -> Option<(Validity, X509)> {
    let info = parse_certificate(der)?;
    let key_usage = info.key_usage().ok()?.map(|ext| ext.value);
    let extended_usage = info.extended_key_usage().ok()?.map(|ext| ext.value);
    if info
        .basic_constraints()
        .ok()?
        .is_some_and(|ext| ext.value.ca)
        || !key_usage.map_or(!explicit_usage, |usage| {
            usage.digital_signature()
                && !usage.key_cert_sign()
                && (!explicit_usage || !usage.crl_sign())
        })
        || !extended_usage.map_or(!explicit_usage, |usage| {
            if explicit_usage {
                usage.client_auth && !usage.any
            } else {
                usage.client_auth || usage.any
            }
        })
    {
        return None;
    }
    let cert = X509::from_der(der).ok()?;
    let key = cert.public_key().ok()?;
    if !supported_key(&key) || !supported_signature(&cert, &info) {
        return None;
    }
    Some((validity(&info)?, cert))
}

fn supported_signature(cert: &X509Ref, info: &X509Certificate<'_>) -> bool {
    match cert.signature_algorithm().object().nid() {
        Nid::SHA256WITHRSAENCRYPTION
        | Nid::SHA384WITHRSAENCRYPTION
        | Nid::SHA512WITHRSAENCRYPTION
        | Nid::ECDSA_WITH_SHA256
        | Nid::ECDSA_WITH_SHA384
        | Nid::ECDSA_WITH_SHA512
        | Nid::DSA_WITH_SHA256 => true,
        Nid::RSASSAPSS => match SignatureAlgorithm::try_from(&info.signature_algorithm) {
            Ok(SignatureAlgorithm::RSASSA_PSS(params)) => {
                let hash = params.hash_algorithm_oid();
                (*hash == OID_NIST_HASH_SHA256
                    || *hash == OID_NIST_HASH_SHA384
                    || *hash == OID_NIST_HASH_SHA512)
                    && params.mask_gen_algorithm().is_ok_and(|mask| {
                        mask.mgf == x509_parser::asn1_rs::oid!(1.2.840.113549.1.1.8)
                            && mask.hash == *hash
                    })
                    && params.trailer_field() == 1
            }
            _ => false,
        },
        _ => false,
    }
}

pub(super) fn read_csr(pem: &str) -> Option<(X509Req, PKey<Public>)> {
    if pem.len() > MAX_CSR_PEM {
        return None;
    }
    let input = pem.as_bytes();
    let der = pem_der(
        input,
        b"-----BEGIN CERTIFICATE REQUEST-----",
        b"-----END CERTIFICATE REQUEST-----",
    )
    .or_else(|| {
        pem_der(
            input,
            b"-----BEGIN NEW CERTIFICATE REQUEST-----",
            b"-----END NEW CERTIFICATE REQUEST-----",
        )
    })?;
    let (remaining, csr) = X509CertificationRequest::from_der(&der).ok()?;
    if !remaining.is_empty() || csr.certification_request_info.version.0 != 0 {
        return None;
    }
    let csr = X509Req::from_der(&der).ok()?;
    let public_key = csr.public_key().ok()?;
    if csr.subject_name().entries().next().is_none()
        || !supported_key(&public_key)
        || !csr.verify(&public_key).ok()?
    {
        return None;
    }
    Some((csr, public_key))
}

fn supported_key<T: HasPublic>(key: &PKeyRef<T>) -> bool {
    match key.id() {
        Id::RSA | Id::RSA_PSS => {
            key.bits() >= 2048
                && key.rsa().is_ok_and(|rsa| {
                    let (modulus, exponent) = (rsa.n(), rsa.e());
                    !modulus.is_negative()
                        && modulus.is_odd()
                        && !exponent.is_negative()
                        && exponent.is_odd()
                        && exponent.num_bits() > 1
                        && exponent.ucmp(modulus).is_lt()
                })
        }
        Id::EC => key.ec_key().is_ok_and(|key| {
            matches!(
                key.group().curve_name(),
                Some(Nid::X9_62_PRIME256V1 | Nid::SECP384R1 | Nid::SECP521R1)
            ) && key.check_key().is_ok()
        }),
        _ => false,
    }
}

fn certificate_der(pem: &[u8]) -> Option<Vec<u8>> {
    if pem.len() > MAX_CERT_PEM {
        return None;
    }
    pem_der(
        pem,
        b"-----BEGIN CERTIFICATE-----",
        b"-----END CERTIFICATE-----",
    )
}

fn pem_der(pem: &[u8], begin: &[u8], end: &[u8]) -> Option<Vec<u8>> {
    let pem = pem.trim_ascii();
    let first_line = pem.split(|&b| b == b'\n').next()?;
    let last_line = pem.rsplit(|&b| b == b'\n').next()?;
    if first_line.strip_suffix(b"\r").unwrap_or(first_line) != begin || last_line != end {
        return None;
    }
    let (rest, block) = parse_x509_pem(pem).ok()?;
    // The parser accepts a prefix PEM block; do not accept extra blocks or certificates.
    rest.is_empty().then_some(block.contents)
}

fn parse_certificate(der: &[u8]) -> Option<X509Certificate<'_>> {
    let (remaining, info) = x509_parser::parse_x509_certificate(der).ok()?;
    if !remaining.is_empty()
        || info.signature_algorithm != info.tbs_certificate.signature
        || info.signature_value.data.is_empty()
    {
        return None;
    }
    info.extensions_map().ok()?;
    if info.extensions().iter().any(|ext| {
        matches!(ext.parsed_extension(), ParsedExtension::ParseError { .. })
            || ext.critical
                && matches!(
                    ext.parsed_extension(),
                    ParsedExtension::UnsupportedExtension { .. }
                )
    }) {
        return None;
    }
    Some(info)
}

fn validity(info: &X509Certificate<'_>) -> Option<Validity> {
    let not_before = info.validity().not_before.timestamp();
    let not_after = info.validity().not_after.timestamp();
    (not_before < not_after).then_some(Validity {
        not_before,
        not_after,
    })
}
