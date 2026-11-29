use serde_json::{Value, json};

use super::route::{DESCRIBE_DATA, PENDING, START_NEXT, UPDATE_EXEC};
use super::*;

impl Store {
    pub(super) fn data<'a>(
        &mut self,
        mut input: Input<'_>,
        publications: &mut Publications<'_, '_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Object> {
        let r = input.r;
        let thing = thing_name(r)?;
        let thing_id = lookup_thing(lookup, thing).ok_or_else(|| Failure::not_found("Thing"))?;
        match r.action.as_str() {
            PENDING => {
                input.check(&[], &[])?;
                let mut in_progress = Vec::new();
                let mut queued = Vec::new();
                if let Some(tenant) = self.tenant(r) {
                    for (id, _, exec) in tenant.pending(thing, thing_id) {
                        let rows = if exec.status == Status::Queued {
                            &mut queued
                        } else {
                            &mut in_progress
                        };
                        rows.push(Value::Object(exec.pending_summary(id)));
                    }
                }
                Ok(Object::from_iter([
                    ("inProgressJobs".into(), Value::Array(in_progress)),
                    ("queuedJobs".into(), Value::Array(queued)),
                ]))
            }
            DESCRIBE_DATA => self.describe_data(input, thing, thing_id),
            START_NEXT => {
                input.check(&[], &["statusDetails"])?;
                let details = input.details()?;
                self.start_next(r, thing, thing_id, details)
            }
            UPDATE_EXEC => {
                input.check(
                    &[],
                    &[
                        "executionNumber",
                        "expectedVersion",
                        "includeJobDocument",
                        "includeJobExecutionState",
                        "status",
                        "statusDetails",
                    ],
                )?;
                self.update_execution(input, publications, thing, thing_id)
            }
            _ => Err(Failure::invalid("Unknown Jobs data operation")),
        }
    }

    fn describe_data(&self, mut input: Input<'_>, thing: &str, thing_id: &str) -> Result<Object> {
        let r = input.r;
        let requested_id = job_id(r, 3, true)?;
        let (number, include_doc) = if r.mqtt {
            input.check(
                &[],
                &[
                    "executionNumber",
                    "includeJobDocument",
                    "jobId",
                    "thingName",
                ],
            )?;
            if input
                .take::<String>("jobId")?
                .is_some_and(|id| id != requested_id)
                || input
                    .take::<String>("thingName")?
                    .is_some_and(|name| name != thing)
            {
                return Err(Failure::invalid(
                    "The jobId and thingName must match the request topic",
                ));
            }
            (
                input.number("executionNumber")?,
                input.take::<bool>("includeJobDocument")?.unwrap_or(true),
            )
        } else {
            input.check(&["executionNumber", "includeJobDocument"], &[])?;
            (
                input.query_number("executionNumber")?,
                input.query_flag("includeJobDocument", true)?,
            )
        };
        let selected = if requested_id == "$next" {
            self.tenant(r)
                .and_then(|tenant| tenant.next(thing, thing_id))
        } else {
            self.tenant(r).and_then(|tenant| {
                let job = tenant.jobs.get(requested_id)?;
                let exec = job.execution(thing, thing_id)?;
                Some((requested_id, job, exec))
            })
        };
        let Some((id, job, exec)) = selected else {
            return if requested_id == "$next" && number.is_none() {
                Ok(Object::new())
            } else {
                Err(Failure::not_found("Job execution"))
            };
        };
        exec.check_number(number)?;
        if !exec.status.pending() {
            return Err(Failure::new(
                410,
                "TerminalStateException",
                "TerminalStateReached",
                "Job execution is in a terminal state",
            ));
        }
        Ok(execution_envelope(exec.data_details(
            id,
            thing,
            job,
            include_doc,
            r.mqtt,
        )))
    }

    fn start_next(
        &mut self,
        r: &Request,
        thing: &str,
        thing_id: &str,
        details: Option<Details>,
    ) -> Result<Object> {
        let Some(tenant) = self.tenant_mut(r) else {
            return Ok(Object::new());
        };
        let Some((id, job, current)) = tenant.next(thing, thing_id) else {
            return Ok(Object::new());
        };
        if current.status == Status::InProgress {
            // A retry of StartNext must return the same execution without modifying it.
            return Ok(execution_envelope(
                current.data_details(id, thing, job, true, r.mqtt),
            ));
        }
        let version = current.next_version()?;
        let id = id.to_owned();
        let job = tenant.jobs.get_mut(&id).expect("job already checked");
        let exec = job
            .executions
            .get_mut(thing)
            .expect("execution already checked");
        exec.transition(Status::InProgress, version, details, r.now, false);
        job.touch(r.now);
        // Starting the first queued execution preserves the pending membership and queue head.
        let response = job.executions[thing].data_details(&id, thing, job, true, r.mqtt);
        Ok(execution_envelope(response))
    }

    fn update_execution(
        &mut self,
        mut input: Input<'_>,
        publications: &mut Publications<'_, '_>,
        thing: &str,
        thing_id: &str,
    ) -> Result<Object> {
        let r = input.r;
        let id = job_id(r, 3, false)?;
        let status: String = input
            .take("status")?
            .ok_or_else(|| Failure::invalid("status is required"))?;
        let status = Status::parse(&status)?;
        if !matches!(
            status,
            Status::InProgress | Status::Succeeded | Status::Failed | Status::Rejected
        ) {
            return Err(Failure::invalid(
                "Devices can only set IN_PROGRESS, SUCCEEDED, FAILED, or REJECTED",
            ));
        }
        let include_doc = input.take::<bool>("includeJobDocument")?.unwrap_or(false);
        let include_state = input
            .take::<bool>("includeJobExecutionState")?
            .unwrap_or(false);
        let expected = input.number("expectedVersion")?;
        let number = input.number("executionNumber")?;
        let details = input.details()?;
        let tenant = self
            .tenant_mut(r)
            .ok_or_else(|| Failure::not_found("Job execution"))?;
        let current = tenant
            .jobs
            .get(id)
            .and_then(|job| job.execution(thing, thing_id))
            .ok_or_else(|| Failure::not_found("Job execution"))?;
        current.check_number(number)?;
        if expected.is_some_and(|version| version != current.version) {
            // The modeled REST API has no separate version exception; MQTT has VersionMismatch.
            return Err(Failure::new(
                409,
                "InvalidStateTransitionException",
                "VersionMismatch",
                "Job execution version does not match",
            )
            .with("executionState", current.state()));
        }
        if !current.status.pending()
            || current.status == Status::Queued
                && !matches!(status, Status::Rejected | Status::InProgress)
        {
            return Err(
                Failure::transition("Job execution cannot change to the requested status")
                    .with("executionState", current.state()),
            );
        }
        let version = current.next_version()?;
        let status_changed = current.status != status;
        let change =
            status_changed.then(|| tenant.queue_change(thing, thing_id, !status.pending()));
        let job = tenant.jobs.get_mut(id).expect("job already checked");
        let exec = job
            .executions
            .get_mut(thing)
            .expect("execution already checked");
        exec.transition(status, version, details, r.now, false);
        let mut body = Object::new();
        if include_state {
            body.insert("executionState".into(), exec.state());
        }
        publications.execution_terminal(id, thing, exec);
        if include_doc {
            body.insert("jobDocument".into(), job.data_document(r.mqtt));
        }
        if job.touch(r.now) {
            publications.job(id, job, JobOperation::Completed);
        }
        if let Some(change) = change {
            publications.notify(tenant, change);
        }
        Ok(body)
    }
}

fn execution_envelope(execution: Value) -> Object {
    Object::from_iter([("execution".into(), execution)])
}

impl Job {
    pub(super) fn data_document(&self, mqtt: bool) -> Value {
        if mqtt {
            // The inline document was already validated on creation. REST preserves its original
            // text, while AWS MQTT publishes it as a JSON object, not a quoted string.
            serde_json::from_str(&self.document).expect("stored job document is valid JSON")
        } else {
            json!(self.document)
        }
    }
}
