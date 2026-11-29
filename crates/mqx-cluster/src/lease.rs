use std::collections::BTreeMap;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::node::{Leadership, LogId};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeStatus {
    /// No heartbeat or expiry has been applied for this member yet.
    Unknown,
    Alive,
    Down,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeEvent {
    pub index: u64,
    pub node_id: u64,
    pub status: NodeStatus,
    /// Timestamp on the proposing leader; lease expiry can use application time.
    pub occurred_at: Duration,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) struct Stamp {
    pub(crate) leader: Leadership,
    // Monotonic milliseconds since the proposing process started. Only compare
    // values within one leadership; other clocks are not synchronized.
    pub(crate) millis: u64,
    pub(crate) occurred_at: Duration,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Heartbeat {
    index: u64,
    stamp: Stamp,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub(crate) enum LeaseCommand {
    Heartbeat {
        node_id: u64,
        stamp: Stamp,
        versions: (u16, u16),
    },
    Expire {
        node_id: u64,
        heartbeat_index: Option<u64>,
        stamp: Stamp,
        timeout_ms: u64,
    },
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Lease {
    status: NodeStatus,
    heartbeat: Option<Heartbeat>,
    expired_at: Option<Stamp>,
    versions: Option<(u16, u16)>,
}

#[derive(Debug, Serialize, Deserialize)]
pub(crate) struct Leases(BTreeMap<u64, Lease>);

impl Leases {
    pub(crate) fn new(ids: impl Iterator<Item = u64>) -> Self {
        Self(
            ids.map(|id| {
                (
                    id,
                    Lease {
                        status: NodeStatus::Unknown,
                        heartbeat: None,
                        expired_at: None,
                        versions: None,
                    },
                )
            })
            .collect(),
        )
    }

    pub(crate) fn statuses(&self) -> BTreeMap<u64, NodeStatus> {
        self.0
            .iter()
            .map(|(&id, lease)| (id, lease.status))
            .collect()
    }

    pub(crate) fn ensure(&mut self, id: u64) {
        self.0.entry(id).or_insert(Lease {
            status: NodeStatus::Unknown,
            heartbeat: None,
            expired_at: None,
            versions: None,
        });
    }

    pub(crate) fn retain(&mut self, mut live: impl FnMut(u64, NodeStatus) -> bool) {
        self.0.retain(|&id, lease| live(id, lease.status));
    }

    pub(crate) fn remove(&mut self, id: u64) {
        self.0.remove(&id);
    }

    pub(crate) fn status(&self, id: u64) -> NodeStatus {
        self.0
            .get(&id)
            .map_or(NodeStatus::Unknown, |lease| lease.status)
    }

    pub(crate) fn versions(&self, id: u64) -> Option<(u16, u16)> {
        self.0.get(&id)?.versions
    }

    pub(crate) fn active_version(&self, active: u16, members: impl Iterator<Item = u64>) -> u16 {
        let mut candidate = None;
        for id in members {
            let Some((_, newest)) = self
                .0
                .get(&id)
                .filter(|lease| lease.status == NodeStatus::Alive)
                .and_then(|lease| lease.versions)
            else {
                return active;
            };
            candidate = Some(candidate.map_or(newest, |current: u16| current.min(newest)));
        }
        active.max(candidate.unwrap_or(0))
    }

    pub(crate) fn expired(&self, stamp: Stamp, timeout_ms: u64) -> Vec<LeaseCommand> {
        self.0
            .iter()
            .filter(|(node_id, lease)| {
                **node_id != stamp.leader.node_id && lease.is_expired(stamp, timeout_ms)
            })
            .map(|(&node_id, lease)| LeaseCommand::Expire {
                node_id,
                heartbeat_index: lease.heartbeat.map(|h| h.index),
                stamp,
                timeout_ms,
            })
            .collect()
    }

    // An accepted heartbeat may renew a lease without changing its status.
    pub(crate) fn apply(
        &mut self,
        log_id: LogId,
        command: LeaseCommand,
    ) -> Result<Option<NodeEvent>, ()> {
        let (node_id, stamp) = match command {
            LeaseCommand::Heartbeat { node_id, stamp, .. }
            | LeaseCommand::Expire { node_id, stamp, .. } => (node_id, stamp),
        };
        // A proposal can race with the local node stepping down and regaining leadership.
        if stamp.leader != log_id.leader_id {
            return Err(());
        }
        let lease = self.0.get_mut(&node_id).ok_or(())?;
        let status = match command {
            LeaseCommand::Heartbeat { versions, .. } => {
                if lease.expired_at.is_some_and(|expiry| {
                    expiry.leader == stamp.leader && expiry.millis >= stamp.millis
                }) || lease.heartbeat.is_some_and(|h| {
                    h.stamp.leader == stamp.leader && h.stamp.millis > stamp.millis
                }) {
                    return Err(());
                }
                lease.expired_at = None;
                lease.versions = Some(versions);
                lease.heartbeat = Some(Heartbeat {
                    index: log_id.index,
                    stamp,
                });
                NodeStatus::Alive
            }
            LeaseCommand::Expire {
                heartbeat_index,
                timeout_ms,
                ..
            } => {
                // A heartbeat committed ahead of this expiry invalidates the observation.
                if heartbeat_index != lease.heartbeat.map(|h| h.index)
                    || !lease.is_expired(stamp, timeout_ms)
                {
                    return Err(());
                }
                lease.expired_at = Some(stamp);
                NodeStatus::Down
            }
        };
        let changed = lease.status != status;
        lease.status = status;
        Ok(changed.then_some(NodeEvent {
            index: log_id.index,
            node_id,
            status,
            occurred_at: stamp.occurred_at,
        }))
    }
}

impl Lease {
    fn is_expired(&self, now: Stamp, timeout_ms: u64) -> bool {
        self.status != NodeStatus::Down
            && self.heartbeat.is_none_or(|h| {
                h.stamp.leader != now.leader
                    || now.millis.saturating_sub(h.stamp.millis) >= timeout_ms
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_does_not_override_a_newer_heartbeat_or_revive_on_an_old_one() {
        let leader = Leadership {
            term: 2,
            node_id: 1,
        };
        let stamp = |millis| Stamp {
            leader,
            millis,
            occurred_at: Duration::from_secs(1_000_000) + Duration::from_millis(millis),
        };
        let id = |index| LogId::new(leader, index);
        let heartbeat = |millis| LeaseCommand::Heartbeat {
            node_id: 2,
            stamp: stamp(millis),
            versions: (1, 1),
        };
        let mut leases = Leases::new([1, 2].into_iter());
        let alive = leases.apply(id(1), heartbeat(100)).unwrap().unwrap();
        assert_eq!(alive.status, NodeStatus::Alive);
        assert_eq!(alive.occurred_at, stamp(100).occurred_at);

        let expired = leases.expired(stamp(200), 100)[0];
        assert_eq!(leases.apply(id(2), heartbeat(190)), Ok(None));
        assert_eq!(leases.apply(id(3), expired), Err(()));
        assert_eq!(leases.statuses()[&2], NodeStatus::Alive);

        let expired = leases.expired(stamp(300), 100)[0];
        let down = leases.apply(id(4), expired).unwrap().unwrap();
        assert_eq!(down.status, NodeStatus::Down);
        assert_eq!(down.occurred_at, stamp(300).occurred_at);
        assert_eq!(leases.apply(id(5), expired), Err(()));
        assert_eq!(leases.apply(id(6), heartbeat(299)), Err(()));
        assert_eq!(
            leases.apply(id(7), heartbeat(301)).unwrap().unwrap().status,
            NodeStatus::Alive
        );
    }
}
