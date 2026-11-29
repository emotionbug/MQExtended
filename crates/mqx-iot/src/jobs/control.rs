use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};

use super::route::*;
use super::wire::{Page, arn, parse_number, valid_text};
use super::*;
use crate::policy::{Tag, apply_tags, validate_tags};

const MAX_TARGET_ARNS: usize = 256;
const MAX_DOCUMENT_BYTES: usize = 32 * 1024;

impl Store {
    pub(super) fn control<'a>(
        &mut self,
        mut input: Input<'_>,
        publications: &mut Publications<'_, '_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Response> {
        let r = input.r;
        match r.action.as_str() {
            CREATE => self.create(input, publications, lookup),
            LIST => self
                .list(&input, lookup)
                .map(|body| Response::json(200, body)),
            DESCRIBE | DOCUMENT => {
                input.check(&["beforeSubstitution"], &[])?;
                // This service never substitutes; both views of an inline document are identical.
                input.query_flag("beforeSubstitution", false)?;
                let id = job_id(r, 1, false)?;
                let job = self.job(r, id)?;
                let body = if r.action == DOCUMENT {
                    json!({"document": job.document})
                } else {
                    json!({"job": job.describe(r, id)})
                };
                Ok(Response::json(200, body))
            }
            CANCEL => self.cancel_job(input, publications, lookup),
            DELETE => self.delete_job(&input, publications, lookup),
            FOR_JOB => self
                .list_for_job(&input)
                .map(|body| Response::json(200, body)),
            FOR_THING => self
                .list_for_thing(&input, lookup)
                .map(|body| Response::json(200, body)),
            DESCRIBE_EXEC | CANCEL_EXEC | DELETE_EXEC => {
                let thing = thing_name(r)?;
                let id = job_id(r, 3, false)?;
                let thing_id =
                    lookup_thing(lookup, thing).ok_or_else(|| Failure::not_found("Thing"))?;
                let current = self
                    .job(r, id)?
                    .execution(thing, thing_id)
                    .ok_or_else(|| Failure::not_found("Job execution"))?;
                match r.action.as_str() {
                    DESCRIBE_EXEC => {
                        input.check(&["executionNumber"], &[])?;
                        current.check_number(input.query_number("executionNumber")?)?;
                        Ok(Response::json(
                            200,
                            json!({"execution": current.control_details(r, id, thing)}),
                        ))
                    }
                    CANCEL_EXEC => {
                        input.check(&["force"], &["expectedVersion", "statusDetails"])?;
                        let force = input.query_flag("force", false)?;
                        let expected = input.number("expectedVersion")?;
                        let details = input.details()?;
                        if details.as_ref().is_some_and(|d| d.len() > 10) {
                            return Err(Failure::invalid(
                                "CancelJobExecution allows at most 10 statusDetails entries",
                            ));
                        }
                        if expected.is_some_and(|version| version != current.version) {
                            return Err(Failure::new(
                                409,
                                "VersionConflictException",
                                "VersionMismatch",
                                "Job execution version does not match",
                            ));
                        }
                        if !current.status.pending()
                            || current.status == Status::InProgress && !force
                        {
                            return Err(Failure::transition(
                                "Job execution cannot be canceled in its current state",
                            ));
                        }
                        let version = current.next_version()?;
                        let tenant = self.tenant_mut(r).expect("execution already checked");
                        let change = tenant.queue_change(thing, thing_id, true);
                        let (job, completed) = tenant.transition(id, thing, r.now, |exec| {
                            exec.transition(Status::Canceled, version, details, r.now, force);
                        });
                        publications.execution_terminal(id, thing, &job.executions[thing]);
                        if completed {
                            publications.job(id, job, JobOperation::Completed);
                        }
                        publications.notify(tenant, change);
                        Ok(Response::empty(200))
                    }
                    DELETE_EXEC => {
                        input.check(&["force"], &[])?;
                        let number = r
                            .path
                            .get(5)
                            .ok_or_else(|| Failure::invalid("Missing executionNumber"))?;
                        current.check_number(Some(parse_number(number, "executionNumber")?))?;
                        let force = input.query_flag("force", false)?;
                        if current.status.pending() && !force {
                            return Err(Failure::transition(
                                "Deleting a pending job execution requires force=true",
                            ));
                        }
                        let pending = current.status.pending();
                        let tenant = self.tenant_mut(r).expect("execution already checked");
                        let change = pending.then(|| tenant.queue_change(thing, thing_id, true));
                        let job = tenant.jobs.get_mut(id).expect("job already checked");
                        let exec = job
                            .executions
                            .remove(thing)
                            .expect("execution already checked");
                        job.pending -= usize::from(pending);
                        publications.execution_deleted(id, thing, &exec);
                        if job.touch(r.now) {
                            publications.job(id, job, JobOperation::Completed);
                        }
                        tenant.unindex(id, thing, &exec);
                        if let Some(change) = change {
                            publications.notify(tenant, change);
                        }
                        Ok(Response::empty(200))
                    }
                    _ => unreachable!(),
                }
            }
            _ => Err(Failure::invalid("Unknown Jobs control operation")),
        }
    }

    fn job(&self, r: &Request, id: &str) -> Result<&Job> {
        self.tenant(r)
            .and_then(|tenant| tenant.jobs.get(id))
            .ok_or_else(|| Failure::not_found("Job"))
    }

    pub(crate) fn tags(&mut self, r: &Request, arn: &str) -> Response {
        // Root dispatch verifies the ARN's region, account and resource kind.
        let Some(id) = arn
            .split_once(":job/")
            .map(|(_, id)| id)
            .filter(|id| valid_job(id))
        else {
            return Response::error(400, "InvalidRequestException", "Invalid job ARN");
        };
        match self
            .tenant_mut(r)
            .and_then(|tenant| tenant.jobs.get_mut(id))
        {
            Some(job) => apply_tags(r, arn, &mut job.tags),
            None => Failure::not_found("Job").response(r, None),
        }
    }

    fn create<'a>(
        &mut self,
        mut input: Input<'_>,
        publications: &mut Publications<'_, '_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Response> {
        input.check(
            &[],
            &[
                "targets",
                "document",
                "description",
                "targetSelection",
                "tags",
            ],
        )?;
        let r = input.r;
        let id = job_id(r, 1, false)?;
        match input.take::<String>("targetSelection")?.as_deref() {
            None | Some("SNAPSHOT") => {}
            _ => {
                return Err(Failure::invalid(
                    "Only SNAPSHOT targetSelection is supported",
                ));
            }
        }
        let document: String = input
            .take("document")?
            .ok_or_else(|| Failure::invalid("An inline document is required"))?;
        if document.len() > MAX_DOCUMENT_BYTES || serde_json::from_str::<Object>(&document).is_err()
        {
            return Err(Failure::invalid(
                "Job document must be a JSON object of at most 32768 bytes",
            ));
        }
        let description = text(&mut input, "description")?;
        let tags = match validate_tags(input.take::<Vec<Tag>>("tags")?.unwrap_or_default()) {
            Ok(tags) => tags,
            Err(response) => return Ok(response),
        };
        let targets: Vec<String> = input
            .take("targets")?
            .ok_or_else(|| Failure::invalid("targets is required"))?;
        if targets.is_empty() || targets.len() > MAX_TARGET_ARNS {
            return Err(Failure::invalid("Provide between 1 and 256 target ARNs"));
        }
        if self
            .tenant(r)
            .is_some_and(|tenant| tenant.jobs.contains_key(id))
        {
            return Err(Failure::new(
                409,
                "ResourceAlreadyExistsException",
                "InvalidRequest",
                "Job already exists",
            )
            .with("resourceArn", json!(arn(r, "job", id)))
            .with("resourceId", json!(id)));
        }
        let mut total_jobs = 0;
        let mut total_executions = 0;
        for tenant in self.regions.values().flat_map(BTreeMap::values) {
            total_jobs += tenant.jobs.len();
            total_executions += tenant
                .jobs
                .values()
                .map(|job| job.executions.len())
                .sum::<usize>();
        }
        let things = expand(r, &targets, lookup)?;
        let fits =
            |jobs, executions| jobs < MAX_JOBS && executions + things.len() <= MAX_EXECUTIONS;
        let mut reclaim = Vec::new();
        // Plan reclamation before mutating so a rejected CreateJob leaves
        // even expired history intact. Job ID order is deterministic.
        if !fits(total_jobs, total_executions)
            && let Some(tenant) = self.tenant(r)
        {
            for (id, job) in &tenant.jobs {
                if job
                    .completed
                    .is_none_or(|at| r.now.saturating_sub(at) < JOB_HISTORY_SECONDS)
                    || (total_jobs < MAX_JOBS && job.executions.is_empty())
                {
                    continue;
                }
                reclaim.push(id.clone());
                total_jobs -= 1;
                total_executions -= job.executions.len();
                if fits(total_jobs, total_executions) {
                    break;
                }
            }
        }
        if total_jobs >= MAX_JOBS {
            return Err(Failure::limit("Local Jobs storage limit reached"));
        }
        if total_executions + things.len() > MAX_EXECUTIONS {
            return Err(Failure::limit("Local job execution storage limit reached"));
        }
        let last_execution = self
            .last_execution
            .checked_add(things.len() as i64)
            .ok_or_else(|| Failure::limit("Execution number limit reached"))?;
        let executions = things
            .iter()
            .enumerate()
            .map(|(i, (name, thing_id))| {
                (
                    name.clone(),
                    Execution {
                        thing_id: (*thing_id).into(),
                        number: self.last_execution + i as i64 + 1,
                        version: 1,
                        status: Status::Queued,
                        details: None,
                        queued: r.now,
                        started: None,
                        updated: r.now,
                        force_canceled: false,
                    },
                )
            })
            .collect();
        let job = Job {
            document,
            targets,
            description,
            created: r.now,
            updated: r.now,
            completed: things.is_empty().then_some(r.now),
            cancellation: None,
            executions,
            tags,
            pending: things.len(),
        };
        let response = job.identity(r, id);
        // All validation and expansion finish before this commit point.
        let tenant = self
            .regions
            .entry(r.region.clone())
            .or_default()
            .entry(r.account.clone())
            .or_default();
        for id in reclaim {
            tenant.remove_job(&id);
        }
        let changes: Vec<_> = things
            .iter()
            .map(|(thing, thing_id)| tenant.queue_change(thing, thing_id, true))
            .collect();
        tenant.insert_job(id, job);
        self.last_execution = last_execution;
        if things.is_empty() {
            publications.job(id, &tenant.jobs[id], JobOperation::Completed);
        }
        for change in changes {
            publications.notify(tenant, change);
        }
        Ok(Response::json(200, response))
    }

    fn list<'a>(
        &self,
        input: &Input<'_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Value> {
        input.check(
            &[
                "status",
                "targetSelection",
                "thingGroupName",
                "maxResults",
                "nextToken",
            ],
            &[],
        )?;
        let status = input.query("status");
        if status.is_some_and(|s| {
            !matches!(
                s,
                "IN_PROGRESS" | "COMPLETED" | "CANCELED" | "SCHEDULED" | "DELETION_IN_PROGRESS"
            )
        }) {
            return Err(Failure::invalid("Invalid job status"));
        }
        let matches_selection = match input.query("targetSelection") {
            None | Some("SNAPSHOT") => true,
            Some("CONTINUOUS") => false,
            _ => return Err(Failure::invalid("Invalid targetSelection")),
        };
        let group = if let Some(name) = input.query("thingGroupName") {
            if !valid_thing(name) {
                return Err(Failure::invalid("Invalid thingGroupName"));
            }
            if !matches!(lookup(Target::Group, name), Some(Snapshot::Group(_))) {
                return Err(Failure::not_found("Thing group"));
            }
            Some(arn(input.r, "thinggroup", name))
        } else {
            None
        };
        let page = Page::read(input)?;
        let rows = self
            .tenant(input.r)
            .into_iter()
            .flat_map(|tenant| tenant.jobs.range::<str, _>(page.bounds()))
            .filter(|(_, job)| {
                matches_selection
                    && status.is_none_or(|s| s == job.status())
                    && group.as_ref().is_none_or(|g| job.targets.contains(g))
            })
            .map(|(id, job)| (id.as_str(), job));
        Ok(page.render("jobs", rows, |id, job| job.summary(input.r, id)))
    }

    fn list_for_job(&self, input: &Input<'_>) -> Result<Value> {
        input.check(&["status", "maxResults", "nextToken"], &[])?;
        let status = input.query("status").map(Status::parse).transpose()?;
        let page = Page::read(input)?;
        let job = self.job(input.r, job_id(input.r, 1, false)?)?;
        let rows = job
            .executions
            .range::<str, _>(page.bounds())
            .filter(|(_, e)| status.is_none_or(|s| s == e.status))
            .map(|(thing, execution)| (thing.as_str(), execution));
        Ok(page.render("executionSummaries", rows, |thing, e| {
            json!({"thingArn": arn(input.r, "thing", thing), "jobExecutionSummary": e.control_summary()})
        }))
    }

    fn list_for_thing<'a>(
        &self,
        input: &Input<'_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Value> {
        input.check(&["status", "maxResults", "nextToken", "jobId"], &[])?;
        let status = input.query("status").map(Status::parse).transpose()?;
        let filter_id = input.query("jobId");
        if filter_id.is_some_and(|id| !valid_job(id)) {
            return Err(Failure::invalid("Invalid jobId"));
        }
        let page = Page::read(input)?;
        let thing = thing_name(input.r)?;
        let thing_id = lookup_thing(lookup, thing).ok_or_else(|| Failure::not_found("Thing"))?;
        let rows = self
            .tenant(input.r)
            .into_iter()
            .flat_map(|tenant| tenant.executions_for(thing, thing_id, page.bounds()))
            .filter(|(id, _, e)| {
                filter_id.is_none_or(|f| f == *id) && status.is_none_or(|s| s == e.status)
            })
            .map(|(id, _, execution)| (id, execution));
        Ok(page.render(
            "executionSummaries",
            rows,
            |id, e| json!({"jobId": id, "jobExecutionSummary": e.control_summary()}),
        ))
    }

    fn cancel_job<'a>(
        &mut self,
        mut input: Input<'_>,
        publications: &mut Publications<'_, '_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Response> {
        input.check(&["force"], &["reasonCode", "comment"])?;
        let r = input.r;
        let id = job_id(r, 1, false)?;
        let force = input.query_flag("force", false)?;
        let comment = text(&mut input, "comment")?;
        let reason: Option<String> = input.take("reasonCode")?;
        if reason.as_ref().is_some_and(|s| {
            s.is_empty()
                || s.chars().count() > 128
                || !s
                    .chars()
                    .all(|c| c.is_uppercase() || c.is_numeric() || c == '_')
        }) {
            return Err(Failure::invalid("Invalid reasonCode"));
        }
        let tenant = self
            .tenant_mut(r)
            .ok_or_else(|| Failure::not_found("Job"))?;
        let job = tenant
            .jobs
            .get(id)
            .ok_or_else(|| Failure::not_found("Job"))?;
        if job.completed.is_some() || job.cancellation.is_some() {
            return Err(Failure::invalid("Job is already in a terminal state"));
        }
        let cancels =
            |e: &Execution| e.status == Status::Queued || force && e.status == Status::InProgress;
        for exec in job.executions.values().filter(|e| cancels(e)) {
            exec.next_version()?;
        }
        let changes = affected(tenant, job, lookup, cancels);
        let job = tenant.jobs.get_mut(id).expect("job already checked");
        job.cancellation = Some(Cancellation {
            force,
            reason,
            comment,
        });
        for (thing, exec) in job.executions.iter_mut().filter(|(_, e)| cancels(e)) {
            let previous = exec.queue_key();
            exec.transition(Status::Canceled, exec.version + 1, None, r.now, force);
            tenant
                .by_thing
                .get_mut(thing)
                .expect("indexed thing")
                .transition(previous, exec);
            job.pending -= 1;
            publications.execution_terminal(id, thing, exec);
        }
        job.touch(r.now);
        publications.job(id, job, JobOperation::Canceled);
        let response = job.identity(r, id);
        for (thing, thing_id, previous_next) in changes {
            publications.notify(
                tenant,
                QueueChange {
                    thing: &thing,
                    thing_id,
                    previous_next,
                    membership_changed: true,
                },
            );
        }
        Ok(Response::json(200, response))
    }

    fn delete_job<'a>(
        &mut self,
        input: &Input<'_>,
        publications: &mut Publications<'_, '_>,
        lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    ) -> Result<Response> {
        input.check(&["force"], &[])?;
        let r = input.r;
        let id = job_id(r, 1, false)?;
        let force = input.query_flag("force", false)?;
        let tenant = self
            .tenant_mut(r)
            .ok_or_else(|| Failure::not_found("Job"))?;
        let job = tenant
            .jobs
            .get(id)
            .ok_or_else(|| Failure::not_found("Job"))?;
        if job.status() == "IN_PROGRESS" && !force {
            return Err(Failure::transition(
                "Deleting an in-progress job requires force=true",
            ));
        }
        let changes = affected(tenant, job, lookup, |e| e.status.pending());
        // Deletion is atomic; there is no observable DELETION_IN_PROGRESS state.
        let removed = tenant.remove_job(id);
        for (thing, exec) in &removed.executions {
            publications.execution_deleted(id, thing, exec);
        }
        publications.job(id, &removed, JobOperation::Deleted);
        for (thing, thing_id, previous_next) in changes {
            publications.notify(
                tenant,
                QueueChange {
                    thing: &thing,
                    thing_id,
                    previous_next,
                    membership_changed: true,
                },
            );
        }
        self.remove_empty_tenant(r);
        Ok(Response::empty(200))
    }
}

fn expand<'a>(
    r: &Request,
    targets: &[String],
    lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
) -> Result<BTreeMap<String, &'a str>> {
    let prefix = format!("arn:aws:iot:{}:{}:", r.region, r.account);
    let mut seen = BTreeSet::new();
    let mut things = BTreeMap::new();
    for target in targets {
        if !seen.insert(target.as_str()) {
            continue;
        }
        let (kind, name) = target
            .strip_prefix(&prefix)
            .and_then(|s| s.split_once('/'))
            .filter(|(_, name)| valid_thing(name))
            .ok_or_else(|| {
                Failure::invalid(
                    "Target must be a thing or static thing group ARN in this region and account",
                )
            })?;
        match kind {
            "thing" => add_thing(&mut things, lookup, name)?,
            "thinggroup" => {
                let Some(Snapshot::Group(members)) = lookup(Target::Group, name) else {
                    return Err(Failure::not_found("Thing group"));
                };
                if members.len() > MAX_TARGET_THINGS {
                    return Err(Failure::limit(
                        "Static thing group exceeds the local expansion limit",
                    ));
                }
                for member in members {
                    add_thing(&mut things, lookup, &member)?;
                }
            }
            _ => {
                return Err(Failure::invalid(
                    "Only thing and static thing group targets are supported",
                ));
            }
        }
    }
    Ok(things)
}

fn add_thing<'a>(
    things: &mut BTreeMap<String, &'a str>,
    lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    thing: &str,
) -> Result<()> {
    if !valid_thing(thing) {
        return Err(Failure::invalid("Invalid target thing name"));
    }
    if !things.contains_key(thing) {
        if things.len() == MAX_TARGET_THINGS {
            return Err(Failure::limit(
                "Job exceeds the local target expansion limit",
            ));
        }
        let thing_id =
            lookup_thing(lookup, thing).ok_or_else(|| Failure::not_found("Target thing"))?;
        things.insert(thing.into(), thing_id);
    }
    Ok(())
}

fn affected<'a>(
    tenant: &Tenant,
    job: &Job,
    lookup: &mut impl FnMut(Target, &str) -> Option<Snapshot<'a>>,
    predicate: impl Fn(&Execution) -> bool,
) -> Vec<(String, &'a str, Option<i64>)> {
    job.executions
        .iter()
        .filter(|(_, e)| predicate(e))
        .filter_map(|(thing, e)| {
            let thing_id = lookup_thing(lookup, thing).filter(|id| *id == e.thing_id)?;
            Some((thing.clone(), thing_id, tenant.next_number(thing, thing_id)))
        })
        .collect()
}

fn text(input: &mut Input<'_>, key: &'static str) -> Result<Option<String>> {
    let value: Option<String> = input.take(key)?;
    if value.as_ref().is_some_and(|s| !valid_text(s, 2028)) {
        return Err(Failure::invalid(format!("Invalid {key}")));
    }
    Ok(value)
}

impl Job {
    fn identity(&self, r: &Request, id: &str) -> Value {
        let mut value = json!({"jobArn": arn(r, "job", id), "jobId": id});
        if let Some(description) = &self.description {
            value["description"] = json!(description);
        }
        value
    }

    fn status(&self) -> &'static str {
        if self.cancellation.is_some() {
            "CANCELED"
        } else if self.completed.is_some() {
            "COMPLETED"
        } else {
            "IN_PROGRESS"
        }
    }

    fn summary(&self, r: &Request, id: &str) -> Value {
        let mut value = json!({
            "jobArn": arn(r, "job", id),
            "jobId": id,
            "status": self.status(),
            "targetSelection": "SNAPSHOT",
            "createdAt": self.created,
            "lastUpdatedAt": self.updated,
            "isConcurrent": false,
        });
        if let Some(completed) = self.completed {
            value["completedAt"] = json!(completed);
        }
        value
    }

    fn describe(&self, r: &Request, id: &str) -> Value {
        let mut value = self.summary(r, id);
        value["targets"] = json!(self.targets);
        if let Some(description) = &self.description {
            value["description"] = json!(description);
        }
        if let Some(cancellation) = &self.cancellation {
            value["forceCanceled"] = json!(cancellation.force);
            if let Some(reason) = &cancellation.reason {
                value["reasonCode"] = json!(reason);
            }
            if let Some(comment) = &cancellation.comment {
                value["comment"] = json!(comment);
            }
        }
        let counts = self.execution_counts();
        value["jobProcessDetails"] = json!({
            "processingTargets": [],
            "numberOfQueuedThings": counts[Status::Queued as usize],
            "numberOfInProgressThings": counts[Status::InProgress as usize],
            "numberOfSucceededThings": counts[Status::Succeeded as usize],
            "numberOfFailedThings": counts[Status::Failed as usize],
            "numberOfRejectedThings": counts[Status::Rejected as usize],
            "numberOfCanceledThings": counts[Status::Canceled as usize],
            "numberOfRemovedThings": counts[Status::Removed as usize],
            "numberOfTimedOutThings": counts[Status::TimedOut as usize],
        });
        value
    }
}

impl Execution {
    fn control_summary(&self) -> Value {
        let mut value = json!({
            "status": self.status,
            "queuedAt": self.queued,
            "lastUpdatedAt": self.updated,
            "executionNumber": self.number,
            "retryAttempt": 0,
        });
        if let Some(started) = self.started {
            value["startedAt"] = json!(started);
        }
        value
    }

    fn control_details(&self, r: &Request, id: &str, thing: &str) -> Value {
        let mut value = self.control_summary();
        value
            .as_object_mut()
            .expect("summary object")
            .remove("retryAttempt");
        value["jobId"] = json!(id);
        value["thingArn"] = json!(arn(r, "thing", thing));
        value["versionNumber"] = json!(self.version);
        value["forceCanceled"] = json!(self.force_canceled);
        if let Some(details) = &self.details {
            value["statusDetails"] = json!({"detailsMap": details});
        }
        value
    }
}
