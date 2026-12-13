//! AWS credentials are resolved at connection time, never during --test-config.
use super::{ClusterError, SharedDatabaseConfig};
use aws_credential_types::{Credentials, provider::ProvideCredentials};
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign},
    sign::v4,
};
use serde::Deserialize;
use std::time::{Duration, SystemTime};

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Authentication {
    #[default]
    Password,
    Iam,
    SecretsManager,
}

fn invalid(message: &str) -> ClusterError {
    ClusterError::InvalidConfig(message.into())
}

// RDS signs a GET request, but the driver sends only the authority and query
// as its password. Include session tokens for temporary role credentials.
fn token(
    credentials: Credentials,
    region: &str,
    host: &str,
    port: u16,
    user: &str,
    now: SystemTime,
) -> Result<String, ClusterError> {
    let identity = credentials.into();
    let mut settings = SigningSettings::default();
    settings.signature_location = SignatureLocation::QueryParams;
    settings.expires_in = Some(Duration::from_secs(900));
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name("rds-db")
        .time(now)
        .settings(settings)
        .build()
        .map_err(|_| invalid("invalid RDS IAM signing parameters"))?
        .into();
    let escaped = percent_encoding::utf8_percent_encode(user, percent_encoding::NON_ALPHANUMERIC);
    let url = format!("https://{host}:{port}/?Action=connect&DBUser={escaped}");
    let bad_endpoint = || invalid("invalid RDS endpoint");
    let request = SignableRequest::new(
        "GET",
        url.as_str(),
        std::iter::empty(),
        SignableBody::Bytes(&[]),
    )
    .map_err(|_| bad_endpoint())?;
    let mut signed = http::Request::get(&url)
        .body(())
        .map_err(|_| bad_endpoint())?;
    sign(request, &params)
        .map_err(|_| invalid("could not sign RDS authentication token"))?
        .into_parts()
        .0
        .apply_to_request_http1x(&mut signed);
    Ok(format!(
        "{host}:{port}{}",
        signed.uri().path_and_query().unwrap()
    ))
}

impl SharedDatabaseConfig {
    pub(super) async fn password(
        &self,
        host: &str,
        port: u16,
        user: &str,
    ) -> Result<Option<String>, ClusterError> {
        if self.auth == Authentication::Password {
            return Ok(None);
        }
        let mut loader = aws_config::defaults(aws_config::BehaviorVersion::latest());
        if let Some(region) = &self.region {
            loader = loader.region(aws_config::Region::new(region.clone()));
        }
        let config = loader.load().await;
        let region = config
            .region()
            .ok_or_else(|| invalid("set shared_database.region or AWS_REGION"))?;
        if self.auth == Authentication::Iam {
            let creds = config
                .credentials_provider()
                .ok_or_else(|| invalid("AWS credentials provider unavailable"))?
                .provide_credentials()
                .await
                .map_err(|_| invalid("could not obtain AWS role credentials"))?;
            return token(creds, region.as_ref(), host, port, user, SystemTime::now()).map(Some);
        }
        #[derive(Deserialize)]
        struct Secret {
            username: String,
            password: String,
        }
        let result = aws_sdk_secretsmanager::Client::new(&config)
            .get_secret_value()
            .secret_id(self.secret_id.as_deref().unwrap())
            .send()
            .await
            .map_err(|_| {
                invalid(
                    "Secrets Manager GetSecretValue failed; check the region, role and secret ID",
                )
            })?;
        let secret: Secret = result
            .secret_string()
            .and_then(|v| serde_json::from_str(v).ok())
            .ok_or_else(|| {
                invalid("expected a Secrets Manager SecretString with username and password")
            })?;
        if secret.username != user || secret.password.is_empty() {
            return Err(invalid(
                "secret has a different database username or empty password",
            ));
        }
        Ok(Some(secret.password))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn role_token_is_bound_to_database_user_port_region_and_session() {
        let sign = |port| {
            token(
                Credentials::new(
                    "EXAMPLE",
                    "test-key",
                    Some("session/+=x".into()),
                    None,
                    "test",
                ),
                "us-east-2",
                "db.example.com",
                port,
                "db+writer@example.com",
                SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            )
            .unwrap()
        };
        let signed = sign(5432);
        let parse = |s: &str| {
            url::Url::parse(&format!("https://{s}"))
                .unwrap()
                .query_pairs()
                .into_owned()
                .collect::<std::collections::HashMap<_, _>>()
        };
        let query = parse(&signed);
        assert!(signed.starts_with("db.example.com:5432/?"));
        assert_eq!(query["DBUser"], "db+writer@example.com");
        assert_eq!(query["X-Amz-Security-Token"], "session/+=x");
        assert_eq!(
            query["X-Amz-Credential"],
            "EXAMPLE/20231114/us-east-2/rds-db/aws4_request"
        );
        assert_eq!(query["X-Amz-Expires"], "900");
        // Independent reference: botocore SigV4QueryAuth, same synthetic role and instant.
        assert_eq!(
            query["X-Amz-Signature"],
            "28b38fa74f339235a58b874983fc8839c63c959e7dfa8400ff18f47f014f46c2"
        );
        assert_ne!(
            query["X-Amz-Signature"],
            parse(&sign(3306))["X-Amz-Signature"]
        );
    }
}
