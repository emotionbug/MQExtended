use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use hyper::Uri;
use mqx_iot::authorizers::{self, Callback, Definition, Event};
use serde::Deserialize;

pub(super) use crate::iot_lambda::InvokeError;
use crate::iot_lambda::{CredentialEnv, Transport, invocation_uri};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FileConfig {
    origin: String,
    region: String,
    ca_file: Option<PathBuf>,
    credentials: CredentialEnv,
    bindings: Vec<Binding>,
    #[serde(default)]
    pub(super) allow_http_publish: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    authorizer_name: String,
    function_arn: String,
}

pub(super) struct Lambda {
    transport: Transport,
    bindings: BTreeMap<String, (String, Uri)>,
}

impl Lambda {
    pub(super) fn load(
        config: FileConfig,
        directory: &Path,
        env: impl FnMut(&str) -> Option<String>,
    ) -> Result<Self, &'static str> {
        let mut bindings = BTreeMap::new();
        if !(1..=1000).contains(&config.bindings.len()) {
            return Err("Lambda authorizer bindings must not be empty or exceed 1000 entries");
        }
        for binding in config.bindings {
            if !authorizers::valid_name(&binding.authorizer_name)
                || authorizers::function_region(&binding.function_arn)
                    != Some(config.region.as_str())
            {
                return Err(
                    "Lambda requires a valid authorizer name and exact function ARN in the signing region",
                );
            }
            let path = invocation_uri(&binding.function_arn);
            if bindings
                .insert(binding.authorizer_name, (binding.function_arn, path))
                .is_some()
            {
                return Err("Duplicate Lambda authorizer binding");
            }
        }
        let transport = Transport::load(
            &config.origin,
            config.region,
            config.ca_file,
            config.credentials,
            directory,
            env,
        )?;
        Ok(Self {
            transport,
            bindings,
        })
    }

    pub(super) fn access_key(&self) -> &str {
        self.transport.access_key()
    }

    pub(super) fn permits(&self, definition: &Definition) -> bool {
        self.bindings
            .get(&definition.name)
            .is_some_and(|(arn, _)| arn == &definition.function_arn)
    }

    pub(super) async fn invoke(
        &self,
        definition: &Definition,
        event: &Event,
    ) -> Result<Callback, InvokeError> {
        let (arn, uri) = self
            .bindings
            .get(&definition.name)
            .ok_or(InvokeError::Unbound)?;
        if *arn != definition.function_arn {
            return Err(InvokeError::Unbound);
        }
        let event = serde_json::to_vec(event).map_err(|_| InvokeError::Unavailable)?;
        let reply = self
            .transport
            .invoke(uri, event, Callback::MAX_BYTES)
            .await?;
        Callback::decode(&reply).ok_or(InvokeError::InvalidResponse)
    }
}
