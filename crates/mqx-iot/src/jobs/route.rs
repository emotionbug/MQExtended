use std::collections::BTreeMap;

use super::{valid_job, valid_thing};
use crate::Request;

pub(super) const CREATE: &str = "CreateJob";
pub(super) const DESCRIBE: &str = "DescribeJob";
pub(super) const LIST: &str = "ListJobs";
pub(super) const CANCEL: &str = "CancelJob";
pub(super) const DELETE: &str = "DeleteJob";
pub(super) const DOCUMENT: &str = "GetJobDocument";
pub(super) const FOR_JOB: &str = "ListJobExecutionsForJob";
pub(super) const FOR_THING: &str = "ListJobExecutionsForThing";
pub(super) const DESCRIBE_EXEC: &str = "DescribeJobExecution";
pub(super) const CANCEL_EXEC: &str = "CancelJobExecution";
pub(super) const DELETE_EXEC: &str = "DeleteJobExecution";
pub(super) const DESCRIBE_DATA: &str = "DescribeJobExecutionData";
pub(super) const PENDING: &str = "GetPendingJobExecutions";
pub(super) const START_NEXT: &str = "StartNextPendingJobExecution";
pub(super) const UPDATE_EXEC: &str = "UpdateJobExecution";

/// The control and device APIs share paths, but their SigV4 services and wire shapes differ.
pub fn action(method: &str, path: &[String], signing_service: &str) -> Option<&'static str> {
    Some(match (signing_service, method, path) {
        ("iot", "GET", [root]) if root == "jobs" => LIST,
        ("iot", method, [root, _]) if root == "jobs" => match method {
            "PUT" => CREATE,
            "GET" => DESCRIBE,
            "DELETE" => DELETE,
            _ => return None,
        },
        ("iot", "PUT", [root, _, op]) if root == "jobs" && op == "cancel" => CANCEL,
        ("iot", "GET", [root, _, op]) if root == "jobs" && op == "job-document" => DOCUMENT,
        ("iot", "GET", [root, _, op]) if root == "jobs" && op == "things" => FOR_JOB,
        ("iot", "GET", [root, _, jobs]) if root == "things" && jobs == "jobs" => FOR_THING,
        ("iot", "GET", [root, _, jobs, _]) if root == "things" && jobs == "jobs" => DESCRIBE_EXEC,
        ("iot", "PUT", [root, _, jobs, _, op])
            if root == "things" && jobs == "jobs" && op == "cancel" =>
        {
            CANCEL_EXEC
        }
        ("iot", "DELETE", [root, _, jobs, _, key, _])
            if root == "things" && jobs == "jobs" && key == "executionNumber" =>
        {
            DELETE_EXEC
        }
        ("iot-jobs-data", "GET", [root, _, jobs]) if root == "things" && jobs == "jobs" => PENDING,
        ("iot-jobs-data", method, [root, _, jobs, job]) if root == "things" && jobs == "jobs" => {
            match method {
                "GET" => DESCRIBE_DATA,
                "PUT" if job == "$next" => START_NEXT,
                "POST" => UPDATE_EXEC,
                _ => return None,
            }
        }
        _ => return None,
    })
}

pub fn signing_service(action: &str) -> Option<&'static str> {
    Some(match action {
        DESCRIBE_DATA | PENDING | START_NEXT | UPDATE_EXEC => "iot-jobs-data",
        CREATE | DESCRIBE | LIST | CANCEL | DELETE | DOCUMENT | FOR_JOB | FOR_THING
        | DESCRIBE_EXEC | CANCEL_EXEC | DELETE_EXEC => "iot",
        _ => return None,
    })
}

pub fn resource(action: &str, path: &[String], region: &str, account: &str) -> Option<String> {
    let kind = match action {
        CREATE | LIST => return Some("*".into()),
        DESCRIBE | CANCEL | DELETE | DOCUMENT | FOR_JOB => "job",
        FOR_THING | DESCRIBE_EXEC | CANCEL_EXEC | DELETE_EXEC | DESCRIBE_DATA | PENDING
        | START_NEXT | UPDATE_EXEC => "thing",
        _ => return None,
    };
    let name = path.get(1).map_or("", String::as_str);
    Some(format!("arn:aws:iot:{region}:{account}:{kind}/{name}"))
}

pub fn reserved_mqtt(topic: &str) -> bool {
    mqtt_levels(topic).is_some()
}

fn mqtt_levels(topic: &str) -> Option<(&str, impl Iterator<Item = &str>)> {
    let mut levels = topic.split('/');
    if levels.next()? != "$aws" || levels.next()? != "things" {
        return None;
    }
    let thing = levels.next()?;
    (levels.next()? == "jobs").then_some((thing, levels))
}

type MqttRoute = (&'static str, Vec<String>, BTreeMap<String, String>);

pub fn mqtt(topic: &str) -> Option<MqttRoute> {
    let (thing, mut levels) = mqtt_levels(topic)?;
    if !valid_thing(thing) {
        return None;
    }
    let (action, job) = match (levels.next()?, levels.next(), levels.next()) {
        ("get", None, None) => (PENDING, None),
        ("start-next", None, None) => (START_NEXT, Some("$next")),
        (job, Some("get"), None) if valid_job(job) || job == "$next" => (DESCRIBE_DATA, Some(job)),
        (job, Some("update"), None) if valid_job(job) => (UPDATE_EXEC, Some(job)),
        _ => return None,
    };
    let mut path = vec!["things".into(), thing.into(), "jobs".into()];
    path.extend(job.map(str::to_owned));
    Some((action, path, BTreeMap::new()))
}

/// A command reply is private to the publishing session; it is not a broker Event.
pub fn reply_topic(r: &Request, status: u16) -> Option<String> {
    if !r.mqtt {
        return None;
    }
    let thing = r.path.get(1)?;
    let result = if (200..300).contains(&status) {
        "accepted"
    } else {
        "rejected"
    };
    Some(match r.action.as_str() {
        PENDING => format!("$aws/things/{thing}/jobs/get/{result}"),
        START_NEXT => format!("$aws/things/{thing}/jobs/start-next/{result}"),
        DESCRIBE_DATA | UPDATE_EXEC => {
            let job = r.path.get(3)?;
            let op = if r.action == DESCRIBE_DATA {
                "get"
            } else {
                "update"
            };
            format!("$aws/things/{thing}/jobs/{job}/{op}/{result}")
        }
        _ => return None,
    })
}
