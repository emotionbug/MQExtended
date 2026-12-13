//! Schema versions are independent of the broker state format. Each script
//! records its own version last, whether a DBA or a broker ran it.
use super::{Engine, Error, ResultDb, SchemaMode, driver::Driver};
use tokio_postgres::error::SqlState;

impl Engine {
    /// Ordered, append-only migration scripts. File 001 installs version 1.
    pub fn schema_migrations(self) -> &'static [&'static str] {
        match self {
            Self::Postgresql => &[include_str!(
                "../../../../../sql/postgresql/001_initial.sql"
            )],
            Self::Mysql | Self::Mariadb => {
                &[include_str!("../../../../../sql/mysql/001_initial.sql")]
            }
            Self::Oracle => &[include_str!("../../../../../sql/oracle/001_initial.sql")],
        }
    }
}

fn missing_table(error: &Error) -> bool {
    match error {
        Error::Postgres(error) => matches!(
            error.code(),
            Some(&SqlState::UNDEFINED_TABLE | &SqlState::INVALID_SCHEMA_NAME)
        ),
        Error::Mysql(mysql_async::Error::Server(error)) => error.code == 1146,
        Error::Oracle(error) => error.oci_code() == Some(942),
        _ => false,
    }
}

impl Driver {
    async fn schema_version(&mut self, required: usize) -> ResultDb<usize> {
        let history = match self
            .query(
                "SELECT version FROM {db}schema_migrations ORDER BY version",
                vec![],
            )
            .await
        {
            Ok(history) => history,
            Err(err) if missing_table(&err) => return Ok(0),
            Err(err) => {
                return Err(Error::Schema(format!(
                    "cannot read schema_migrations; check SELECT privileges: {err}"
                )));
            }
        };
        for (index, row) in history.iter().enumerate() {
            let version = row.number(0)?;
            if version > required as i64 {
                return Err(Error::Schema(format!(
                    "installed version {version} is newer than supported version {required}; use a compatible broker"
                )));
            }
            if version != (index + 1) as i64 {
                return Err(Error::Schema(format!(
                    "invalid migration history: expected version {}, found {version}",
                    index + 1
                )));
            }
        }
        Ok(history.len())
    }

    pub(super) async fn ensure_schema(&mut self, engine: Engine, mode: SchemaMode) -> ResultDb<()> {
        let migrations = engine.schema_migrations();
        let required = migrations.len();
        let mut installed = self.schema_version(required).await?;
        if installed < required && mode == SchemaMode::Auto {
            for (index, sql) in migrations.iter().enumerate().skip(installed) {
                self.apply_migration(sql).await.map_err(|err| Error::Schema(format!(
                    "migration {} failed: {err}; for DBA-managed installations apply the SQL separately and set shared_database.schema_mode to manual", index + 1
                )))?;
            }
            installed = self.schema_version(required).await?;
        }
        if installed != required {
            return Err(Error::Schema(format!(
                "installed version {installed}, required version {required}; apply the missing SQL migrations and check SELECT privileges on schema_migrations"
            )));
        }
        // Do not seed the head or register a lease on an incomplete installation.
        self.query(
            "SELECT h.singleton, h.version, h.settings, h.pos, h.snapshot_pos, h.snapshot,
                    j.pos, j.data, n.id, n.token, n.applied, n.expires, n.{sample}
             FROM {db}head h CROSS JOIN {db}journal j CROSS JOIN {db}nodes n WHERE 1=0",
            vec![],
        )
        .await
        .map_err(|err| {
            Error::Schema(format!(
                "version {required} has missing or inaccessible tables or columns: {err}"
            ))
        })?;
        Ok(())
    }
}
