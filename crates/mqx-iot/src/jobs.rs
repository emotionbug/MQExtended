//! Deterministic local Jobs state. The caller authenticates, authorizes and supplies a registry
//! snapshot before applying a command; this module never fetches or runs a job document.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{Event, Request, Response};

mod control;
mod data;
mod publications;
mod route;
mod wire;

#[cfg(test)]
mod tests;

use publications::{JobOperation, Publications};
pub use route::{action, mqtt, reply_topic, reserved_mqtt, resource, signing_service};
use wire::{Failure, Input, Object, Result};

pub const MAX_TARGET_THINGS: usize = 256;
const MAX_JOBS: usize = 256;
const MAX_EXECUTIONS: usize = 4096;
const MAX_PENDING_VISIBLE: usize = 10;

type Details = BTreeMap<String, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    Thing,
    Group,
}

/// An immutable thing ID or the member names of a recursively expanded static group, as
/// observed in the same state-machine view. Group lookups must return up to the limit plus one
/// (not silently truncate to `MAX_TARGET_THINGS`).
pub enum Snapshot<'a> {
    Thing(&'a str),
    Group(Vec<String>),
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Store {
    // Region -> account -> job ID. Never combine account or region using an ambiguous key.
    regions: BTreeMap<String, BTreeMap<String, Tenant>>,
    // Never reuse execution numbers after job deletion/recreation, including after a restart.
    last_execution: i64,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
struct Tenant {
    jobs: BTreeMap<String, Job>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Job {
    document: String,
    targets: Vec<String>,
    description: Option<String>,
    created: u64,
    updated: u64,
    completed: Option<u64>,
    cancellation: Option<Cancellation>,
    executions: BTreeMap<String, Execution>,
    #[serde(default)]
    tags: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Cancellation {
    force: bool,
    reason: Option<String>,
    comment: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Execution {
    // A newly registered thing with the same name must not get the previous owner's document.
    thing_id: String,
    number: i64,
    version: i64,
    status: Status,
    details: Option<Details>,
    queued: u64,
    started: Option<u64>,
    updated: u64,
    force_canceled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
enum Status {
    Queued,
    InProgress,
    Succeeded,
    Failed,
    Rejected,
    Canceled,
    Removed,
    TimedOut,
}

impl Status {
    fn parse(value: &str) -> Result<Self> {
        Ok(match value {
            "QUEUED" => Self::Queued,
            "IN_PROGRESS" => Self::InProgress,
            "SUCCEEDED" => Self::Succeeded,
            "FAILED" => Self::Failed,
            "REJECTED" => Self::Rejected,
            "CANCELED" => Self::Canceled,
            "REMOVED" => Self::Removed,
            "TIMED_OUT" => Self::TimedOut,
            _ => return Err(Failure::invalid("Invalid job execution status")),
        })
    }

    fn pending(self) -> bool {
        matches!(self, Self::Queued | Self::InProgress)
    }
}

impl Store {
    pub(crate) fn apply<'a>(
        &mut self,
        r: &Request,
        config: &crate::events::Store,
        events: &mut Vec<Event>,
        mut lookup: impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Response {
        let mut body = match wire::parse(r) {
            Ok(body) => body,
            Err(err) => return err.response(r, None),
        };
        let token = if r.mqtt {
            match body.remove("clientToken") {
                Some(Value::String(token)) if token.len() <= 256 => Some(token),
                None => None,
                _ => return Failure::invalid("Invalid clientToken").response(r, None),
            }
        } else {
            None
        };
        let input = Input { r, body };
        let mut publications = Publications::new(config, r, events);
        let result = match signing_service(&r.action) {
            Some("iot") if !r.mqtt => self.control(input, &mut publications, &mut lookup),
            Some("iot-jobs-data") => {
                self.data(input, &mut publications, &mut lookup)
                    .map(|mut body| {
                        if r.mqtt {
                            wire::envelope(&mut body, r, token.as_deref());
                        }
                        Response::json(200, Value::Object(body))
                    })
            }
            _ => Err(Failure::invalid("Unknown Jobs operation")),
        };
        result.unwrap_or_else(|err| err.response(r, token.as_deref()))
    }

    pub(super) fn remove_thing(
        &mut self,
        r: &Request,
        thing: &str,
        thing_id: &str,
        config: &crate::events::Store,
        events: &mut Vec<Event>,
    ) {
        let Some(tenant) = self.tenant_mut(r) else {
            return;
        };
        let mut publications = Publications::new(config, r, events);
        for (id, job) in &mut tenant.jobs {
            let Some(exec) = job
                .executions
                .get_mut(thing)
                .filter(|exec| exec.thing_id == thing_id && exec.status.pending())
            else {
                continue;
            };
            // There is no longer a device queue for this immutable thing ID.
            // Keep the terminal history visible through ListJobExecutionsForJob.
            exec.transition(
                Status::Removed,
                exec.version.saturating_add(1),
                None,
                r.now,
                false,
            );
            publications.execution_terminal(id, thing, exec);
            if job.touch(r.now) {
                publications.job(id, job, JobOperation::Completed);
            }
        }
    }

    fn tenant(&self, r: &Request) -> Option<&Tenant> {
        self.regions.get(&r.region)?.get(&r.account)
    }

    fn tenant_mut(&mut self, r: &Request) -> Option<&mut Tenant> {
        self.regions.get_mut(&r.region)?.get_mut(&r.account)
    }

    fn remove_empty_tenant(&mut self, r: &Request) {
        if let Some(accounts) = self.regions.get_mut(&r.region) {
            if accounts
                .get(&r.account)
                .is_some_and(|tenant| tenant.jobs.is_empty())
            {
                accounts.remove(&r.account);
            }
            if accounts.is_empty() {
                self.regions.remove(&r.region);
            }
        }
    }
}

impl Tenant {
    fn executions_for<'a>(
        &'a self,
        thing: &'a str,
        thing_id: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a Job, &'a Execution)> {
        self.jobs
            .iter()
            .filter_map(move |(id, job)| Some((id.as_str(), job, job.execution(thing, thing_id)?)))
    }

    fn next<'a>(
        &'a self,
        thing: &'a str,
        thing_id: &'a str,
    ) -> Option<(&'a str, &'a Job, &'a Execution)> {
        self.executions_for(thing, thing_id)
            .filter(|(_, _, exec)| exec.status.pending())
            .min_by_key(|(_, _, exec)| exec.queue_key())
    }

    fn next_number(&self, thing: &str, thing_id: &str) -> Option<i64> {
        self.next(thing, thing_id).map(|(_, _, exec)| exec.number)
    }

    fn queue_change<'a>(
        &self,
        thing: &'a str,
        thing_id: &'a str,
        membership_changed: bool,
    ) -> QueueChange<'a> {
        QueueChange {
            thing,
            thing_id,
            previous_next: self.next_number(thing, thing_id),
            membership_changed,
        }
    }

    fn pending<'a>(
        &'a self,
        thing: &'a str,
        thing_id: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a Job, &'a Execution)> {
        // Keep only the visible head of the queue, even if hundreds of jobs target this thing.
        let mut head = [None::<(_, _, &Execution)>; MAX_PENDING_VISIBLE];
        for entry @ (_, _, exec) in self
            .executions_for(thing, thing_id)
            .filter(|(_, _, e)| e.status.pending())
        {
            let key = exec.queue_key();
            let index =
                head.partition_point(|row| row.is_some_and(|(_, _, e)| e.queue_key() < key));
            if index < head.len() {
                head.copy_within(index..MAX_PENDING_VISIBLE - 1, index + 1);
                head[index] = Some(entry);
            }
        }
        head.into_iter().flatten()
    }

    fn notify(&self, events: &mut Vec<Event>, r: &Request, change: QueueChange<'_>) {
        let QueueChange {
            thing,
            thing_id,
            previous_next,
            membership_changed,
        } = change;
        let next = if membership_changed {
            let mut queued = Vec::new();
            let mut active = Vec::new();
            let mut pending = self.pending(thing, thing_id);
            let next = pending.next();
            for (job, _, exec) in next.into_iter().chain(pending) {
                let group = if exec.status == Status::Queued {
                    &mut queued
                } else {
                    &mut active
                };
                group.push(Value::Object(exec.pending_summary(job)));
            }
            let mut jobs = Object::new();
            if !queued.is_empty() {
                jobs.insert("QUEUED".into(), Value::Array(queued));
            }
            if !active.is_empty() {
                jobs.insert("IN_PROGRESS".into(), Value::Array(active));
            }
            emit(
                events,
                thing,
                "notify",
                json!({"jobs": jobs, "timestamp": r.now}),
            );
            next
        } else {
            self.next(thing, thing_id)
        };
        if previous_next != next.map(|(_, _, exec)| exec.number) {
            let mut payload = json!({"timestamp": r.now});
            if let Some((id, job, exec)) = next {
                payload["execution"] = exec.data_details(id, thing, job, true, true);
            }
            emit(events, thing, "notify-next", payload);
        }
    }
}

struct QueueChange<'a> {
    thing: &'a str,
    thing_id: &'a str,
    previous_next: Option<i64>,
    membership_changed: bool,
}

fn emit(events: &mut Vec<Event>, thing: &str, suffix: &str, payload: Value) {
    events.push(Event {
        topic: format!("$aws/things/{thing}/jobs/{suffix}"),
        payload: serde_json::to_vec(&payload).expect("JSON Value is serializable"),
        qos: 1,
        retain: false,
    });
}

impl Job {
    fn execution(&self, thing: &str, thing_id: &str) -> Option<&Execution> {
        self.executions
            .get(thing)
            .filter(|exec| exec.thing_id == thing_id)
    }

    fn touch(&mut self, now: u64) -> bool {
        self.updated = self.updated.max(now);
        if self.completed.is_none() && self.executions.values().all(|exec| !exec.status.pending()) {
            self.completed = Some(self.updated);
            return self.cancellation.is_none();
        }
        false
    }

    fn execution_counts(&self) -> [usize; 8] {
        let mut counts = [0; 8];
        for e in self.executions.values() {
            counts[e.status as usize] += 1;
        }
        counts
    }
}

impl Execution {
    fn queue_key(&self) -> (bool, i64) {
        (self.status != Status::InProgress, self.number)
    }

    fn pending_summary(&self, job: &str) -> Object {
        let mut value = Object::from_iter([
            ("jobId".into(), json!(job)),
            ("queuedAt".into(), json!(self.queued)),
            ("lastUpdatedAt".into(), json!(self.updated)),
            ("executionNumber".into(), json!(self.number)),
            ("versionNumber".into(), json!(self.version)),
        ]);
        if let Some(started) = self.started {
            value.insert("startedAt".into(), json!(started));
        }
        value
    }

    fn state(&self) -> Value {
        let mut value = json!({"status": self.status, "versionNumber": self.version});
        if let Some(details) = &self.details {
            value["statusDetails"] = json!(details);
        }
        value
    }

    fn data_details(
        &self,
        id: &str,
        thing: &str,
        job: &Job,
        include_doc: bool,
        mqtt: bool,
    ) -> Value {
        let mut value = Value::Object(self.pending_summary(id));
        value["thingName"] = json!(thing);
        value["status"] = json!(self.status);
        if let Some(details) = &self.details {
            value["statusDetails"] = json!(details);
        }
        if include_doc {
            value["jobDocument"] = job.data_document(mqtt);
        }
        value
    }

    fn check_number(&self, number: Option<i64>) -> Result<()> {
        if number.is_some_and(|number| number != self.number) {
            Err(Failure::not_found("Job execution"))
        } else {
            Ok(())
        }
    }

    fn next_version(&self) -> Result<i64> {
        self.version
            .checked_add(1)
            .ok_or_else(|| Failure::limit("Execution version limit reached"))
    }

    fn transition(
        &mut self,
        to: Status,
        version: i64,
        details: Option<Details>,
        now: u64,
        forced: bool,
    ) {
        self.version = version;
        self.updated = self.updated.max(now);
        if to == Status::InProgress && self.started.is_none() {
            self.started = Some(self.updated);
        }
        self.status = to;
        if details.is_some() {
            self.details = details;
        }
        self.force_canceled = forced;
    }
}

fn lookup_thing<'a>(
    lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    name: &str,
) -> Option<&'a str> {
    match lookup(Target::Thing, name)? {
        Snapshot::Thing(id) if !id.is_empty() && id.len() <= 128 => Some(id),
        _ => None,
    }
}

fn thing_name(r: &Request) -> Result<&str> {
    r.path
        .get(1)
        .map(String::as_str)
        .filter(|name| valid_thing(name))
        .ok_or_else(|| Failure::invalid("Invalid thingName"))
}

fn job_id(r: &Request, index: usize, allow_next: bool) -> Result<&str> {
    r.path
        .get(index)
        .map(String::as_str)
        .filter(|id| valid_job(id) || allow_next && *id == "$next")
        .ok_or_else(|| Failure::invalid("Invalid jobId"))
}

fn valid_thing(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'-'))
}

pub(crate) fn valid_job(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}
