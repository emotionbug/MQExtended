use super::{Authentication, ClusterError, TIMEOUT};
use mysql_async::{OptsBuilder, SslOpts};
use openssl::ssl::{SslConnector, SslMethod};
use postgres_openssl::MakeTlsConnector;
use serde::Deserialize;
use std::{io, net::IpAddr, path::PathBuf};
use tokio_postgres::config::{Host, SslMode};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Engine {
    #[default]
    Postgresql,
    Mysql,
    Mariadb,
    Oracle,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaMode {
    /// Install missing migrations before starting the broker.
    #[default]
    Auto,
    /// Require an administrator to install the schema outside the broker.
    Manual,
}
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SharedDatabaseConfig {
    #[serde(default)]
    pub engine: Engine,
    #[serde(default)]
    pub schema_mode: SchemaMode,
    pub node_id: i64,
    pub connection_file: PathBuf,
    pub cafile: Option<PathBuf>,
    #[serde(default)]
    pub auth: Authentication,
    pub region: Option<String>,
    pub secret_id: Option<String>,
    #[serde(default)]
    pub import_mosquitto: bool,
}
impl Default for SharedDatabaseConfig {
    fn default() -> Self {
        Self {
            engine: Engine::Postgresql,
            schema_mode: SchemaMode::Auto,
            node_id: 1,
            connection_file: "/etc/mqextended/database.conf".into(),
            cafile: None,
            auth: Authentication::Password,
            region: None,
            secret_id: None,
            import_mosquitto: false,
        }
    }
}

pub(super) enum Settings {
    Postgres(Box<tokio_postgres::Config>, MakeTlsConnector),
    Mysql(mysql_async::Opts),
    Oracle {
        user: String,
        password: Option<String>,
        address: String,
    },
}
fn bad(message: &str) -> ClusterError {
    ClusterError::InvalidConfig(message.into())
}

impl SharedDatabaseConfig {
    pub fn check_options(&self) -> Result<(), ClusterError> {
        if self.node_id <= 0
            || self.connection_file.as_os_str().is_empty()
            || self
                .cafile
                .as_ref()
                .is_some_and(|p| p.as_os_str().is_empty())
        {
            return Err(bad(
                "shared_database requires a positive node_id and nonempty paths",
            ));
        }
        if self.engine == Engine::Oracle {
            if self.auth == Authentication::Iam {
                return Err(bad(
                    "RDS for Oracle does not support IAM database authentication; use secrets_manager",
                ));
            }
            if self.cafile.is_some() {
                return Err(bad(
                    "configure Oracle trust with a wallet and TNS_ADMIN, not cafile",
                ));
            }
        }
        if self
            .region
            .as_ref()
            .is_some_and(|r| r.trim().is_empty() || self.auth == Authentication::Password)
        {
            return Err(bad(
                "region requires AWS authentication and a nonempty name",
            ));
        }
        if self.secret_id.is_some() != (self.auth == Authentication::SecretsManager)
            || self.secret_id.as_ref().is_some_and(|s| s.trim().is_empty())
        {
            return Err(bad(
                "secret_id must be set only for secrets_manager authentication",
            ));
        }
        Ok(())
    }

    /// No database or AWS requests during configuration checks.
    pub fn validate(&self) -> Result<(), ClusterError> {
        self.settings().map(|_| ())
    }

    fn check_endpoint(
        &self,
        host: &str,
        user: &str,
        has_password: bool,
        plaintext: bool,
        local: bool,
    ) -> Result<(), ClusterError> {
        if self.auth != Authentication::Password
            && (has_password || user.is_empty() || host.is_empty() || plaintext)
        {
            return Err(bad(
                "AWS database authentication requires a TLS endpoint and username without a password",
            ));
        }
        if self.auth == Authentication::Iam
            && (host.parse::<IpAddr>().is_ok()
                || !host
                    .bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-')))
        {
            return Err(bad("use the RDS DNS endpoint for IAM authentication"));
        }
        if plaintext && (!local || self.cafile.is_some()) {
            return Err(bad(
                "sslmode=disable requires a loopback IP or Unix socket and no cafile",
            ));
        }
        if let Some(path) = &self.cafile {
            let certs = openssl::x509::X509::stack_from_pem(&std::fs::read(path)?)
                .map_err(io::Error::other)?;
            if certs.is_empty() {
                return Err(bad("cafile does not contain a PEM certificate"));
            }
        }
        Ok(())
    }

    pub(super) fn settings(&self) -> Result<Settings, ClusterError> {
        self.check_options()?;
        let contents = std::fs::read_to_string(&self.connection_file).map_err(|error| {
            bad(&format!(
                "cannot read shared_database.connection_file {}: {error}",
                self.connection_file.display()
            ))
        })?;
        let text = contents.trim();
        let malformed = || {
            bad(
                "invalid database connection file; check engine, host, username, port and database name",
            )
        };
        let loopback = |host: &str| host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
        if self.engine == Engine::Postgresql {
            let mut config: tokio_postgres::Config = text.parse().map_err(|_| malformed())?;
            let hosts = config.get_hosts();
            if hosts.is_empty() || config.get_dbname().is_none_or(str::is_empty) {
                return Err(malformed());
            }
            let local = hosts.iter().all(|h| match h {
                Host::Tcp(h) => loopback(h),
                #[cfg(unix)]
                Host::Unix(_) => true,
            }) && config.get_hostaddrs().iter().all(IpAddr::is_loopback);
            let host = match hosts {
                [Host::Tcp(h)]
                    if config.get_hostaddrs().is_empty() && config.get_ports().len() <= 1 =>
                {
                    h.as_str()
                }
                _ => "",
            };
            let plain = config.get_ssl_mode() == SslMode::Disable;
            self.check_endpoint(
                host,
                config.get_user().unwrap_or_default(),
                config.get_password().is_some(),
                plain,
                local,
            )?;
            if !plain {
                config.ssl_mode(SslMode::Require);
            }
            let mut tls = SslConnector::builder(SslMethod::tls()).map_err(io::Error::other)?;
            if let Some(path) = &self.cafile {
                tls.set_ca_file(path).map_err(io::Error::other)?;
            }
            config
                .application_name("mqextended")
                .connect_timeout(TIMEOUT);
            return Ok(Settings::Postgres(
                Box::new(config),
                MakeTlsConnector::new(tls.build()),
            ));
        }
        let url = url::Url::parse(text).map_err(|_| malformed())?;
        let decode = |v: &str| {
            percent_encoding::percent_decode_str(v)
                .decode_utf8()
                .map(|v| v.into_owned())
                .map_err(|_| malformed())
        };
        let user = decode(url.username())?;
        let password = url.password().map(decode).transpose()?;
        let name = decode(url.path().strip_prefix('/').ok_or_else(malformed)?)?;
        let host = url
            .host_str()
            .ok_or_else(malformed)?
            .trim_matches(['[', ']']);
        if user.is_empty()
            || name.is_empty()
            || name.contains('/')
            || url.fragment().is_some()
            || url.port() == Some(0)
        {
            return Err(malformed());
        }
        let plain = match url.query() {
            None | Some("sslmode=require") => false,
            Some("sslmode=disable") => true,
            _ => return Err(malformed()),
        };
        self.check_endpoint(host, &user, password.is_some(), plain, loopback(host))?;
        if self.engine == Engine::Oracle {
            if self.auth == Authentication::Password
                && password.as_ref().is_none_or(String::is_empty)
            {
                return Err(bad("Oracle password authentication requires a password"));
            }
            if url.scheme() != "oracle"
                || ![host, &name].iter().all(|v| {
                    v.bytes()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-'))
                })
            {
                return Err(malformed());
            }
            let port = url.port().unwrap_or(if plain { 1521 } else { 2484 });
            let address = if plain {
                format!("//{host}:{port}/{name}")
            } else {
                format!("tcps://{host}:{port}/{name}?ssl_server_dn_match=yes")
            };
            return Ok(Settings::Oracle {
                user,
                password,
                address,
            });
        }
        if !matches!(
            (self.engine, url.scheme()),
            (Engine::Mysql, "mysql") | (Engine::Mariadb, "mysql" | "mariadb")
        ) {
            return Err(malformed());
        }
        let mut options = OptsBuilder::default()
            .ip_or_hostname(host)
            .tcp_port(url.port().unwrap_or(3306))
            .db_name(Some(name))
            .user(Some(user))
            .pass(password)
            .prefer_socket(false)
            .enable_cleartext_plugin(self.auth == Authentication::Iam);
        if !plain {
            let mut tls = SslOpts::default();
            if let Some(path) = &self.cafile {
                tls = tls.with_root_certs(vec![path.clone().into()]);
            }
            options = options.ssl_opts(tls);
        }
        Ok(Settings::Mysql(options.into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn check_endpoints_without_network_or_credentials() {
        let tmp = tempfile::NamedTempFile::new().unwrap();
        for (engine, url) in [
            (Engine::Mysql, "mysql://user@db.example.com/mqx"),
            (Engine::Mariadb, "mariadb://user@db.example.com/mqx"),
            (Engine::Oracle, "oracle://user@db.example.com:2484/service"),
            (Engine::Postgresql, "postgresql://user@db.example.com/mqx"),
        ] {
            let mut db = SharedDatabaseConfig {
                engine,
                connection_file: tmp.path().into(),
                auth: Authentication::Iam,
                ..Default::default()
            };
            std::fs::write(tmp.path(), url).unwrap();
            assert_eq!(db.validate().is_ok(), engine != Engine::Oracle);
            db.auth = Authentication::SecretsManager;
            db.secret_id = Some("test".into());
            db.validate().unwrap();
            std::fs::write(tmp.path(), url.replace("user@", "user:private@")).unwrap();
            assert!(!db.validate().unwrap_err().to_string().contains("private"));
            std::fs::write(tmp.path(), format!("{url}?sslmode=disable")).unwrap();
            assert!(db.validate().is_err());
            db.auth = Authentication::Password;
            db.secret_id = None;
            assert!(db.validate().is_err());
            std::fs::write(
                tmp.path(),
                format!(
                    "{}?sslmode=disable",
                    url.replace("db.example.com", "127.0.0.1")
                        .replace("user@", "user:test@")
                ),
            )
            .unwrap();
            db.validate().unwrap();
        }
    }
}
