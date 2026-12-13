use std::sync::{Arc, Weak};

use crate::ClusterError;
use futures_util::{StreamExt, stream::FuturesOrdered};
use tokio::{
    sync::{mpsc, oneshot},
    time::Instant,
};

use crate::{
    inbox::PublishProperty,
    state::{BatchEntry, Command, Operation, Reply, ResolvedVerdict},
};

use super::{Inner, Log};

// Reserve space for MessagePack framing when grouping writes.
const INPUT_BUDGET: usize = 1536 * 1024;
const MAX_GROUPS: usize = 128;
const ENVELOPE: usize = 64 * 1024;

pub(super) struct Limits {
    input: usize,
    reply: usize,
}

impl Limits {
    pub(super) fn new(command: usize, append: usize) -> Self {
        Self {
            input: INPUT_BUDGET.min(command.saturating_sub(ENVELOPE)),
            reply: append.saturating_sub(ENVELOPE),
        }
    }
}

pub(super) struct Proposal {
    pub(super) queued_at: Instant,
    pub(super) entry: BatchEntry,
    pub(super) result: oneshot::Sender<Result<Vec<Reply>, ClusterError>>,
    pub(super) local_inbox: bool,
}

fn publication_cost(payload_len: usize, topic_len: usize, properties: &[PublishProperty]) -> usize {
    payload_len
        + topic_len
        + properties
            .iter()
            .map(|property| {
                32 + match property {
                    PublishProperty::ResponseTopic(value) | PublishProperty::ContentType(value) => {
                        value.len()
                    }
                    PublishProperty::CorrelationData(value) => value.len(),
                    PublishProperty::User(name, value) => name.len() + value.len(),
                    PublishProperty::PayloadFormat(_) => 1,
                }
            })
            .sum::<usize>()
}

fn verdict_cost(verdicts: &[ResolvedVerdict]) -> usize {
    verdicts
        .iter()
        .map(|entry| {
            64 + entry.key.topic.len()
                + entry.key.identity.client_id.as_deref().map_or(0, str::len)
                + entry.key.identity.username.as_deref().map_or(0, str::len)
        })
        .sum()
}

impl Proposal {
    fn can_pipeline(&self) -> bool {
        matches!(&self.entry, BatchEntry::Act(entry) if entry.operations.iter().all(|operation| {
            matches!(
                operation,
                Operation::Receive(_)
                    | Operation::ReceiveAdmitted(_)
                    | Operation::Forward(..)
                    | Operation::Release(..)
                    | Operation::Ack(..)
                    | Operation::ReserveOutbound(_)
                    | Operation::ReserveOutboundPrefix(_)
                    | Operation::Authorize(_)
            )
        }))
    }

    fn cost(&self) -> (usize, usize) {
        let entry = match &self.entry {
            BatchEntry::Act(entry) => entry,
            BatchEntry::Claim { request, .. } => {
                let id = request.publisher.id.len();
                let username = request
                    .publisher
                    .username
                    .as_ref()
                    .map_or(0, |name| name.len());
                let will = request.will.as_ref().map_or(0, |will| {
                    let properties = request
                        .v5
                        .as_ref()
                        .map_or(&[][..], |v5| v5.will_properties.as_slice());
                    publication_cost(will.payload.len(), will.topic.len(), properties)
                });
                return (
                    512 + id + username + will + verdict_cost(&request.verdicts),
                    256 + id,
                );
            }
        };
        let base = 512 + entry.lease.id.len();
        entry
            .operations
            .iter()
            .fold((base, 0), |(input, reply), operation| {
                let (body, result) = match operation {
                    Operation::Receive(publish)
                    | Operation::ReceiveAdmitted(publish)
                    | Operation::IotReceive(publish, ..)
                    | Operation::ReceiveBirth {
                        publication: publish,
                        ..
                    } => {
                        let body = publication_cost(
                            publish.packet.payload.len(),
                            publish.packet.topic.len(),
                            &publish.properties,
                        );
                        // Only non-admitted publishes with an id can hand a
                        // message back to a transient inbox. A lease fixes which
                        // inbox it uses; a new claim invalidates the old lease.
                        let local_message = self.local_inbox
                            && publish.packet.packet_id.is_some()
                            && matches!(
                                operation,
                                Operation::Receive(_)
                                    | Operation::IotReceive(_, false, _)
                                    | Operation::ReceiveBirth {
                                        admitted_local: false,
                                        ..
                                    }
                            );
                        let reply = if local_message { body + 128 * 1024 } else { 0 };
                        (body, reply)
                    }
                    Operation::Forward(message, _)
                    | Operation::IotForward(message, ..)
                    | Operation::ForwardBirth { message, .. } => (
                        publication_cost(
                            message.payload.len(),
                            message.topic.len(),
                            &message.properties,
                        ),
                        0,
                    ),
                    Operation::Subscribe(filters, _) => (
                        filters.iter().map(|entry| 128 + entry.filter.len()).sum(),
                        32 * filters.len(),
                    ),
                    Operation::Unsubscribe(filters) => (
                        filters.iter().map(|filter| 8 + filter.len()).sum(),
                        8 * filters.len(),
                    ),
                    Operation::Authorize(verdicts) => (verdict_cost(verdicts), 0),
                    _ => (0, 0),
                };
                (input + body + 256, reply + result + 256)
            })
    }
}

pub(super) async fn run(inner: Weak<Inner>, mut requests: mpsc::Receiver<Proposal>) {
    // Overlap sustained multi-packet bursts. With sparse traffic, let
    // arrivals coalesce in the channel while a single group commits.
    const PIPELINE: usize = 4;
    let mut inflight = FuturesOrdered::new();
    let mut next = None;
    loop {
        let first = if let Some(next) = next.take() {
            next
        } else {
            tokio::select! {
                biased;
                _ = inflight.next(), if !inflight.is_empty() => continue,
                request = requests.recv() => match request {
                    Some(request) => request,
                    None => break,
                },
            }
        };
        let Some(inner) = inner.upgrade() else {
            break;
        };
        let Log::Replicated(log) = &inner.log else {
            unreachable!()
        };
        let limits = &log.batch_limits;
        let eager = first.can_pipeline();
        if !eager && requests.is_empty() {
            tokio::task::yield_now().await;
        }
        let (mut input, mut output) = first.cost();
        let mut group = Vec::with_capacity(1 + requests.len().min(MAX_GROUPS - 1));
        group.push(first);
        while group.len() < MAX_GROUPS && input < limits.input && output < limits.reply {
            let Ok(request) = requests.try_recv() else {
                break;
            };
            let (more_input, more_output) = request.cost();
            if request.can_pipeline() != eager
                || input + more_input > limits.input
                || output + more_output > limits.reply
            {
                next = Some(request);
                break;
            }
            input += more_input;
            output += more_output;
            group.push(request);
        }
        if eager
            && (!inflight.is_empty()
                || next.is_some()
                || !requests.is_empty()
                || group
                    .iter()
                    .any(|p| matches!(&p.entry, BatchEntry::Act(a) if a.operations.len() > 1)))
        {
            inflight.push_back(submit(inner, group, true));
            if inflight.len() == PIPELINE {
                while inflight.next().await.is_some() {}
            }
        } else {
            // Control operations are barriers, including their peer fences.
            while inflight.next().await.is_some() {}
            submit(inner, group, eager).await;
        }
    }
    while inflight.next().await.is_some() {}
}

async fn submit(inner: Arc<Inner>, mut group: Vec<Proposal>, eager: bool) {
    let Log::Replicated(log) = &inner.log else {
        unreachable!()
    };
    // One observation per batch, starting with its first request. Include
    // channel backpressure, coalescing and waiting for earlier groups.
    log.proposal_queue_latency
        .record(group[0].queued_at.elapsed());
    if !eager
        && group.len() == 1
        && !matches!(&group[0].entry, BatchEntry::Act(entry) if entry.operations.len() != 1)
    {
        let Proposal { entry, result, .. } = group.pop().unwrap();
        let command = match entry {
            BatchEntry::Claim {
                owner,
                token,
                request,
            } => Command::Claim {
                owner,
                token,
                request: *request,
            },
            BatchEntry::Act(entry) => {
                Command::Act(entry.lease, entry.operations.into_iter().next().unwrap())
            }
        };
        let reply = log.submit(command).await;
        let _ = result.send(reply.map(|reply| vec![reply]).map_err(as_uncertain));
        return;
    }
    let mut waiters = Vec::with_capacity(group.len());
    let batch = group
        .into_iter()
        .map(|Proposal { entry, result, .. }| {
            waiters.push(result);
            entry
        })
        .collect();
    let command = if eager {
        Command::EagerBatch(batch)
    } else {
        Command::Batch(batch)
    };
    match log.submit(command).await {
        Ok(Reply::Batched(replies)) => {
            assert_eq!(waiters.len(), replies.len());
            for (waiter, reply) in waiters.into_iter().zip(replies) {
                let _ = waiter.send(Ok(reply));
            }
        }
        Err(error) => {
            let message = error.to_string();
            for waiter in waiters {
                let _ = waiter.send(Err(ClusterError::WriteUncertain(message.clone())));
            }
        }
        Ok(_) => unreachable!("broker batch did not return its replies"),
    }
}

fn as_uncertain(error: crate::BrokerError) -> ClusterError {
    match error {
        crate::BrokerError::Cluster(error) => error,
        _ => unreachable!("proposal submission only returns cluster errors"),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use mqx_codec::{PacketId, Publish, QoS};

    use super::*;
    use crate::state::{Lease, Mutations, Publication};

    #[test]
    fn publication_reply_budget_only_reserves_payload_for_local_handoffs() {
        let publish = |qos, id| {
            Publication::legacy(
                Publish {
                    dup: false,
                    qos,
                    retain: true,
                    topic: "data".into(),
                    packet_id: id,
                    payload: Bytes::from_static(b"payload"),
                },
                Duration::ZERO,
            )
        };
        let qos1 = || publish(QoS::AtLeastOnce, PacketId::new(1));
        let reply_cost = |local_inbox, operation| {
            let (result, _receiver) = oneshot::channel();
            Proposal {
                queued_at: Instant::now(),
                entry: BatchEntry::Act(Mutations {
                    lease: Lease {
                        id: "source".into(),
                        epoch: 1,
                    },
                    operations: vec![operation],
                }),
                result,
                local_inbox,
            }
            .cost()
            .1
        };
        let compact = reply_cost(false, Operation::Receive(qos1()));
        assert_eq!(
            reply_cost(true, Operation::ReceiveAdmitted(qos1())),
            compact
        );
        assert_eq!(
            reply_cost(true, Operation::receive(qos1(), true, true)),
            compact
        );
        assert_eq!(
            reply_cost(true, Operation::Receive(publish(QoS::AtMostOnce, None))),
            compact
        );
        let handoff = reply_cost(true, Operation::Receive(qos1()));
        assert!(handoff > compact + usize::from(u16::MAX)); // May carry a full-length source client ID.
        assert_eq!(
            reply_cost(true, Operation::receive(qos1(), false, true)),
            handoff
        );
    }
}
