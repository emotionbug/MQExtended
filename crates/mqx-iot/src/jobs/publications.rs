use serde_json::{Value, json};

use super::{Execution, Job, QueueChange, Status, Tenant, wire::arn};
use crate::events::{self, EventType};
use crate::{Event, Request};

/// Device notifications follow the pending queue independently of the opt-in monitoring topics.
/// Command replies are not publications: the broker sends them only to the requesting session.
pub(super) struct Publications<'a, 'out> {
    config: &'a events::Store,
    request: &'a Request,
    output: &'out mut Vec<Event>,
}

#[derive(Clone, Copy)]
pub(super) enum JobOperation {
    Completed,
    Canceled,
    Deleted,
}

impl JobOperation {
    fn labels(self) -> (&'static str, &'static str) {
        match self {
            Self::Completed => ("completed", "COMPLETED"),
            Self::Canceled => ("canceled", "CANCELED"),
            Self::Deleted => ("deleted", "DELETED"),
        }
    }
}

impl<'a, 'out> Publications<'a, 'out> {
    pub(super) fn new(
        config: &'a events::Store,
        request: &'a Request,
        output: &'out mut Vec<Event>,
    ) -> Self {
        Self {
            config,
            request,
            output,
        }
    }

    pub(super) fn notify(&mut self, tenant: &Tenant, change: QueueChange<'_>) {
        tenant.notify(self.output, self.request, change);
    }

    pub(super) fn job(&mut self, id: &str, job: &Job, operation: JobOperation) {
        if !self.config.enabled(EventType::Job) {
            return;
        }
        let (operation, status) = operation.labels();
        let r = self.request;
        let mut payload = json!({
            "jobId": id,
            "status": status,
            "targetSelection": "SNAPSHOT",
            "targets": job.targets,
            "createdAt": milliseconds(job.created),
            "lastUpdatedAt": milliseconds(if status == "DELETED" { job.updated.max(r.now) } else { job.updated }),
        });
        if let Some(description) = &job.description {
            payload["description"] = json!(description);
        }
        if status == "COMPLETED" {
            if let Some(completed) = job.completed {
                payload["completedAt"] = json!(milliseconds(completed));
            }
            let counts = job.execution_counts();
            payload["jobProcessDetails"] = json!({
                "numberOfCanceledThings": counts[Status::Canceled as usize],
                "numberOfRejectedThings": counts[Status::Rejected as usize],
                "numberOfFailedThings": counts[Status::Failed as usize],
                "numberOfRemovedThings": counts[Status::Removed as usize],
                "numberOfSucceededThings": counts[Status::Succeeded as usize],
            });
        }
        self.monitor(
            "JOB",
            format!("$aws/events/job/{id}/{operation}"),
            "",
            "",
            operation,
            payload,
        );
    }

    pub(super) fn execution_terminal(&mut self, id: &str, thing: &str, exec: &Execution) {
        let operation = match exec.status {
            Status::Succeeded => "succeeded",
            Status::Failed => "failed",
            Status::Rejected => "rejected",
            Status::Canceled => "canceled",
            Status::Removed => "removed",
            Status::TimedOut => "timed_out",
            Status::Queued | Status::InProgress => return,
        };
        self.execution(id, thing, exec, operation);
    }

    pub(super) fn execution_deleted(&mut self, id: &str, thing: &str, exec: &Execution) {
        self.execution(id, thing, exec, "deleted");
    }

    fn execution(&mut self, id: &str, thing: &str, exec: &Execution, operation: &'static str) {
        if !self.config.enabled(EventType::JobExecution) {
            return;
        }
        let mut payload = json!({
            "jobId": id,
            "thingArn": arn(self.request, "thing", thing),
            "status": if operation == "deleted" { json!("DELETED") } else { json!(exec.status) },
        });
        if let Some(details) = &exec.details {
            payload["statusDetails"] = json!(details);
        }
        self.monitor(
            "JOB_EXECUTION",
            format!("$aws/events/jobExecution/{id}/{operation}"),
            thing,
            &exec.thing_id,
            operation,
            payload,
        );
    }

    fn monitor(
        &mut self,
        event_type: &str,
        topic: String,
        thing: &str,
        thing_id: &str,
        operation: &str,
        mut payload: Value,
    ) {
        let r = self.request;
        let event_id = events::derived_id(
            b"mqx-iot-jobs-event-v1",
            &r.nonce,
            &[&r.region, &r.account, &topic, thing, thing_id],
        );
        payload["eventType"] = json!(event_type);
        payload["eventId"] = json!(event_id);
        payload["timestamp"] = json!(r.now);
        payload["operation"] = json!(operation);
        self.output.push(Event {
            topic,
            payload: serde_json::to_vec(&payload).expect("event payload is JSON"),
            qos: 1,
            retain: false,
        });
    }
}

fn milliseconds(timestamp: u64) -> u64 {
    timestamp.saturating_mul(1000)
}
