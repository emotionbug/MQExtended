#[path = "../../../test-support/postgres.rs"]
mod postgres;
use super::SharedDatabaseConfig;
pub(crate) use postgres::Postgres;
impl Postgres {
    pub(crate) fn new() -> Self {
        Self::start(std::path::Path::new("/tmp"))
    }
    pub(crate) fn config(&self, node_id: i64) -> SharedDatabaseConfig {
        SharedDatabaseConfig {
            node_id,
            connection_file: self.connection_file(),
            ..Default::default()
        }
    }
}
