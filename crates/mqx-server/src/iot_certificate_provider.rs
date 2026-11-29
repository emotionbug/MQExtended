//! Exact operator binding for the fleet certificate provider's Lambda callback.

use std::{
    collections::BTreeMap,
    fmt,
    path::{Path, PathBuf},
};

use chrono::Utc;
use hyper::Uri;
use mqx_broker::{FleetProviderFuture, IotFleetProvider};
use mqx_iot::{
    Response,
    certificate_provider::{self, Definition},
    certificates::{ProviderCsr, ProviderIssue, ProviderTrust},
};
use serde::{Deserialize, Serialize};

use crate::{
    iot_endpoint::read_operator_file,
    iot_lambda::{CredentialEnv, Transport, invocation_uri},
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    origin: String,
    ca_file: Option<PathBuf>,
    credentials: CredentialEnv,
    bindings: Vec<FileBinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileBinding {
    certificate_provider_name: String,
    function_arn: String,
    issuer_ca_file: PathBuf,
    #[serde(default = "default_validity")]
    max_validity_seconds: u64,
}

const fn default_validity() -> u64 {
    365 * 24 * 60 * 60
}

struct Binding {
    uri: Uri,
    trust: ProviderTrust,
}

pub(crate) struct Service {
    functions: BTreeMap<String, BTreeMap<String, Binding>>,
    transport: Transport,
}

impl fmt::Debug for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificateProvider")
            .finish_non_exhaustive()
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Event<'a> {
    certificate_signing_request: &'a str,
    principal_id: &'a str,
    client_id: &'a str,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Callback {
    certificate_pem: String,
}

impl Service {
    pub(crate) fn load(
        file: FileConfig,
        directory: &Path,
        region: &str,
        account: &str,
    ) -> Result<Self, &'static str> {
        if !(1..=1000).contains(&file.bindings.len()) {
            return Err("Certificate provider Lambda requires 1 to 1000 exact bindings");
        }
        let mut functions = BTreeMap::<String, BTreeMap<String, Binding>>::new();
        for binding in file.bindings {
            if !certificate_provider::valid_name(&binding.certificate_provider_name)
                || !certificate_provider::local_function(&binding.function_arn, region, account)
            {
                return Err(
                    "Certificate provider binding requires a valid name and an exact local Lambda function ARN",
                );
            }
            let ca = read_operator_file(
                &directory.join(binding.issuer_ca_file),
                "Unable to read certificate provider issuer CA",
            )
            .map_err(|_| "Unable to read certificate provider issuer CA")?;
            let ca = std::str::from_utf8(&ca)
                .map_err(|_| "Expected a PEM certificate provider signing CA")?;
            let trust = ProviderTrust::from_pem(ca, binding.max_validity_seconds)?;
            let uri = invocation_uri(&binding.function_arn);
            if functions
                .entry(binding.certificate_provider_name)
                .or_default()
                .insert(binding.function_arn, Binding { uri, trust })
                .is_some()
            {
                return Err("Duplicate certificate provider Lambda binding");
            }
        }
        let transport = Transport::load(
            &file.origin,
            region.to_owned(),
            file.ca_file,
            file.credentials,
            directory,
            |name| std::env::var(name).ok(),
        )?;
        Ok(Self {
            functions,
            transport,
        })
    }

    pub(crate) fn signer_access_key(&self) -> &str {
        self.transport.access_key()
    }

    async fn invoke(
        &self,
        definition: &Definition,
        csr: &str,
        principal_id: &str,
        client_id: &str,
        now: u64,
    ) -> Result<ProviderIssue, Response> {
        let binding = self
            .functions
            .get(&definition.name)
            .and_then(|functions| functions.get(&definition.function_arn))
            .ok_or_else(|| unavailable("Selected certificate provider has no local binding"))?;
        // The broker supplies the authenticated claim fingerprint and MQTT connection ID.
        let validated_csr = ProviderCsr::parse(csr)?;
        let event = serde_json::to_vec(&Event {
            certificate_signing_request: csr,
            principal_id,
            client_id,
        })
        .map_err(|_| unavailable("Unable to encode the certificate provider request"))?;
        // Allow LF/CRLF and JSON escaping overhead for a single PEM up to the SDK's
        // 65,536-byte certificatePem limit. The verifier enforces the decoded limit.
        let reply = self
            .transport
            .invoke(&binding.uri, event, 128 * 1024)
            .await
            .map_err(|_| unavailable("Certificate provider Lambda invocation failed"))?;
        let callback = serde_json::from_slice::<Callback>(&reply)
            .map_err(|_| unavailable("Certificate provider Lambda returned an invalid response"))?;
        let completed_at = u64::try_from(Utc::now().timestamp())
            .map_err(|_| unavailable("Invalid certificate provider clock"))?;
        binding
            .trust
            .verify(&validated_csr, callback.certificate_pem, now, completed_at)
    }
}

impl IotFleetProvider for Service {
    fn issue<'a>(
        &'a self,
        definition: &'a Definition,
        csr: &'a str,
        principal_id: &'a str,
        client_id: &'a str,
        now: u64,
    ) -> FleetProviderFuture<'a> {
        Box::pin(self.invoke(definition, csr, principal_id, client_id, now))
    }
}

fn unavailable(message: &str) -> Response {
    Response::error(503, "ServiceUnavailableException", message)
}
