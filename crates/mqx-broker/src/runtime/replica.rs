use super::{Applied, Cluster, ClusterError, Command, Machine, NodeStatus, database::Database};

/// Both backends serialize mutations. Only Raft has a peer mesh and voters.
pub(super) enum Replica {
    Raft(Cluster<Machine>),
    Database(Database),
}

impl Replica {
    pub(super) fn raft(&self) -> Option<&Cluster<Machine>> {
        match self {
            Self::Raft(cluster) => Some(cluster),
            Self::Database(_) => None,
        }
    }

    pub(super) fn read<R>(&self, f: impl FnOnce(&Machine) -> R) -> R {
        match self {
            Self::Raft(cluster) => cluster.read(f),
            Self::Database(db) => db.read(f),
        }
    }

    pub(super) async fn linearizable_read<R>(
        &self,
        f: impl FnOnce(&Machine) -> R,
    ) -> Result<R, ClusterError> {
        match self {
            Self::Raft(cluster) => cluster.linearizable_read(f).await,
            Self::Database(db) => {
                db.refresh().await?;
                Ok(db.read(f))
            }
        }
    }

    pub(super) async fn submit(&self, command: Command) -> Result<Applied, ClusterError> {
        match self {
            Self::Raft(cluster) => cluster.submit(command).await,
            Self::Database(db) => db
                .submit(command, false)
                .await?
                .ok_or(ClusterError::WriteRejected),
        }
    }

    pub(super) async fn submit_if_leader(
        &self,
        command: Command,
    ) -> Result<Option<Applied>, ClusterError> {
        match self {
            Self::Raft(cluster) => cluster.submit_if_leader(command).await,
            Self::Database(db) => db.submit(command, true).await,
        }
    }

    /// Which broker schedules shared clock, expiry and telemetry work, not
    /// which brokers can publish (all of them can).
    pub(super) fn leader(&self) -> Option<u64> {
        match self {
            Self::Raft(cluster) => cluster.leader(),
            Self::Database(db) => db.coordinator(),
        }
    }

    pub(super) fn voter_status(&self, id: u64) -> Option<NodeStatus> {
        match self {
            Self::Raft(cluster) => cluster.voter_status(id),
            Self::Database(db) => db.alive(id).then_some(NodeStatus::Alive),
        }
    }

    pub(super) fn running(&self) -> bool {
        match self {
            Self::Raft(cluster) => cluster.metrics().running,
            Self::Database(db) => db.serving(),
        }
    }

    pub(super) async fn shutdown(&self) -> Result<(), ClusterError> {
        match self {
            Self::Raft(cluster) => cluster.shutdown().await,
            Self::Database(db) => db.shutdown().await,
        }
    }
}
