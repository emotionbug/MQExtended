use mqx_iot::{
    Response,
    provisioning::{Admin, Device, Owner as EnrollmentOwner},
};

use super::*;

impl State {
    pub(super) fn apply_fleet_admin(
        &mut self,
        request: Admin,
        policy_target: Option<&str>,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let response = (|| {
            let r = &request.request;
            let context = VerdictContext::new(Duration::from_secs(r.now));
            if self
                .iot
                .as_ref()
                .is_some_and(|s| !s.accepts_namespace(&r.region, &r.account))
            {
                return aws::forbidden("AWS IoT state belongs to another region or account");
            }
            if let Some(target) = policy_target {
                let action = format!("iot:{}", r.action);
                let resources = match mqx_iot::request_resources(r) {
                    Ok(resources) => resources,
                    Err(error) => return error,
                };
                let tags = match mqx_iot::tagging_resource(r) {
                    Ok(tags) => tags,
                    Err(error) => return error,
                };
                if self.iot.as_ref().is_none_or(|store| {
                    !resources.all_allowed(|resource| store.allows(target, &action, resource))
                        || tags.is_some_and(|arn| !store.allows(target, "iot:TagResource", &arn))
                }) {
                    return aws::forbidden("The attached IoT policies deny this action");
                }
            }
            let mut events = Vec::new();
            let response = self
                .iot
                .get_or_insert_with(Box::default)
                .fleet_admin(request, &mut events);
            if response.status == 200 {
                self.persistence_changes += 1;
            }
            self.publish_iot_events(events, context, effects, true);
            response
        })();
        Reply::Iot(Box::new(response))
    }

    pub(super) fn apply_fleet_device(
        &mut self,
        lease: &Lease,
        id: [u8; 16],
        command: Device,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        let Some(session) = self.claimed_session(lease) else {
            return Reply::Stale;
        };
        let Some(target) = session.publisher.device_target.as_deref() else {
            return Reply::Iot(Box::new(aws::forbidden(
                "Fleet provisioning requires an authenticated claim",
            )));
        };
        let owner = EnrollmentOwner {
            target: target.into(),
            client: lease.id.clone(),
            epoch: lease.epoch,
            connection: id,
        };
        let Some((region, account)) = self.config.iot.as_ref() else {
            return Reply::Iot(Box::new(aws::forbidden(
                "Fleet provisioning is not configured",
            )));
        };
        let Some(store) = self.iot.as_mut() else {
            return Reply::Iot(Box::new(aws::forbidden(
                "Fleet provisioning is not configured",
            )));
        };
        let mut events = Vec::new();
        let response =
            store.fleet_device(command, owner, now.as_secs(), region, account, &mut events);
        if response.status == 200 {
            self.persistence_changes += 1;
        }
        self.publish_iot_events(events, VerdictContext::new(now), effects, true);
        Reply::Iot(Box::new(response))
    }

    pub(crate) fn fleet_default_provider(
        &self,
        lease: &Lease,
        service: &mqx_iot::provisioning::Service,
        from_csr: bool,
        now: Duration,
    ) -> Option<Option<mqx_iot::certificate_provider::Definition>> {
        let (region, account) = self.config.iot.as_ref()?;
        let target = self
            .claimed_session(lease)?
            .publisher
            .device_target
            .as_deref()?;
        let store = self.iot.as_deref()?;
        service
            .can_issue(store, target, now.as_secs(), region, account)
            .then(|| {
                if from_csr {
                    store.certificate_provider(region, account).cloned()
                } else {
                    None
                }
            })
    }

    pub(crate) fn fleet_write_allowed(
        &self,
        lease: &Lease,
        topic: Option<&str>,
        now: Duration,
    ) -> bool {
        let Some((region, account)) = self.config.iot.as_ref() else {
            return false;
        };
        let Some(session) = self.claimed_session(lease) else {
            return false;
        };
        let Some(target) = session.publisher.device_target.as_deref() else {
            return false;
        };
        if topic.is_some_and(|topic| !session.filters.contains_key(topic)) {
            return false;
        }
        self.iot
            .as_ref()
            .is_some_and(|store| store.fleet_can_reply(target, now.as_secs(), region, account))
    }

    pub(super) fn reject_reserved_fleet(&self) -> Reply {
        Reply::Iot(Box::new(Response::error(
            403,
            "UnauthorizedException",
            "Use the dedicated fleet provisioning interface",
        )))
    }
}
