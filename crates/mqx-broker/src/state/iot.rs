use mqx_iot::{Event, Request, Response};

use super::*;

impl Acls<'_> {
    pub(super) fn device_allows(
        &self,
        publisher: &Publisher,
        action: &str,
        kind: &str,
        key: &str,
    ) -> bool {
        let Some(target) = publisher.device_target.as_deref() else {
            return false;
        };
        let Some((store, scope @ (region, account))) = self.iot else {
            return false;
        };
        if iot_authorizer::is_marker(target) {
            return self.iot_authorizers.is_some_and(|grants| {
                grants.allows(
                    store,
                    scope,
                    publisher,
                    action,
                    (kind, key),
                    self.context.now,
                )
            });
        }
        let resource = format!("arn:aws:iot:{region}:{account}:{kind}/{key}");
        store.allows_device(
            target,
            &publisher.id,
            action,
            &resource,
            self.context.now.as_secs(),
            region,
            account,
        )
    }

    pub(super) fn owns_shadow(&self, publisher: &Publisher, verified: bool, thing: &str) -> bool {
        if let Some(target) = publisher.device_target.as_deref() {
            return self.iot.is_some_and(|(store, _)| {
                store.attached_thing(target, &publisher.id) == Some(thing)
            });
        }
        verified && publisher.username.as_deref() == Some(thing)
    }

    pub(super) fn session_owns_shadow(&self, session: &Session, thing: &str) -> bool {
        !session.bridge
            && session.internal_bridge.is_none()
            && self.owns_shadow(&session.publisher, session.username_verified, thing)
    }
}

impl State {
    pub(super) fn apply_iot_jitr(
        &mut self,
        attempt: mqx_iot::certificates::jitr::Attempt,
        domain: Option<&mqx_iot::domains::Binding>,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) {
        let Some((region, account)) = self.config.iot.as_ref() else {
            return;
        };
        let mut events = Vec::new();
        if !self.iot.as_mut().is_some_and(|store| {
            store.apply_jitr(
                attempt,
                domain,
                now.as_secs(),
                (region, account),
                &mut events,
            )
        }) {
            return;
        }
        self.persistence_changes += 1;
        self.publish_iot_events(events, VerdictContext::new(now), effects, true);
    }

    pub(crate) fn iot_delivery_allowed(
        &self,
        lease: &Lease,
        message: &Message,
        now: Duration,
    ) -> bool {
        if message.source.id.as_ref() == aws::DIRECT_SOURCE {
            return self.iot_direct_allowed(lease, message, now);
        }
        let Some(session) = self.claimed_session(lease) else {
            return false;
        };
        let acl = self.acl_at(VerdictContext::new(now));
        let topic = &message.topic;
        if aws::event_topic(topic) && self.config.iot.is_some() {
            return message.source.id.as_ref() == aws::SERVICE_SOURCE
                && session
                    .publisher
                    .device_target
                    .as_deref()
                    .is_some_and(|target| aws::certificate_principal(target).is_some())
                && acl.device_allows(&session.publisher, "iot:Receive", "topic", topic);
        }
        if aws::reserved(topic) {
            if !aws::compatible_namespace(self.iot.as_deref(), self.config.iot.as_ref()) {
                return false;
            }
            let thing = aws::broadcast_thing(topic)
                .or_else(|| aws::job_reply(topic).then(|| aws::jobs_topic(topic).unwrap().0));
            if message.source.id.as_ref() != aws::SERVICE_SOURCE
                || thing.is_none_or(|thing| !acl.session_owns_shadow(session, thing))
            {
                return false;
            }
        }
        // File and external MQTT policies already ran in the delivery paths.
        // Enrolled principals must still be active at the point of send.
        session.publisher.device_target.is_none()
            || acl.device_allows(&session.publisher, "iot:Receive", "topic", topic)
    }

    pub(super) fn apply_iot(
        &mut self,
        request: Request,
        policy_target: Option<&str>,
        effects: &mut Vec<Effect>,
    ) -> Response {
        if self
            .iot
            .as_ref()
            .is_some_and(|s| !s.accepts_namespace(&request.region, &request.account))
        {
            return aws::forbidden("AWS IoT state belongs to another region or account");
        }
        if matches!(request.action.as_str(), "Publish" | "GetRetainedMessage")
            && request.path.len() < 2
        {
            return aws::invalid("A topic is required");
        }
        let include_socket_information = if request.action == "GetConnection" {
            match mqx_iot::get_connection_socket_information(&request) {
                Ok(include) => include,
                Err(error) => return error,
            }
        } else {
            false
        };
        if let Some(target) = policy_target {
            let resources = match mqx_iot::request_resources(&request) {
                Ok(resources) => resources,
                Err(error) => return error,
            };
            if self.iot.as_ref().is_none_or(|store| {
                if request.action == "GetConnection" {
                    !resources.all_allowed(|resource| {
                        store.allows_get_connection(target, resource, include_socket_information)
                    })
                } else {
                    let action = format!("iot:{}", mqx_iot::iam_operation(&request.action));
                    !resources.all_allowed(|resource| store.allows(target, &action, resource))
                }
            }) {
                if request.action == "GetConnection" {
                    return Response::error(
                        403,
                        "ForbiddenException",
                        "The attached IoT policies deny this action",
                    );
                }
                return aws::forbidden("The attached IoT policies deny this action");
            }
            match mqx_iot::tagging_resource(&request) {
                Ok(Some(arn))
                    if !self
                        .iot
                        .as_ref()
                        .is_some_and(|s| s.allows(target, "iot:TagResource", &arn)) =>
                {
                    return aws::forbidden("The attached IoT policies deny tagging this resource");
                }
                Err(error) => return error,
                _ => (),
            }
        }
        if !self.pin_iot_namespace(&request) {
            return aws::forbidden("AWS IoT state belongs to another region or account");
        }
        let now = Duration::from_secs(request.now);
        match request.action.as_str() {
            "Publish" => {
                let message = match aws::publish(request) {
                    Ok(message) => message,
                    Err(error) => return error,
                };
                if publish_oversize(&self.config, message.payload.len()) {
                    return aws::invalid("MQTT payload exceeds the broker limit");
                }
                if message.retain && !self.config.retain_available {
                    return aws::invalid("Retained publications are disabled");
                }
                let reason = self.publish_application(
                    message.published(now),
                    VerdictContext::new(now),
                    effects,
                );
                match reason {
                    R::QUOTA_EXCEEDED => aws::throttled(),
                    R::NOT_AUTHORIZED => aws::forbidden("This MQTT topic is owned by AWS IoT"),
                    _ => Response::empty(200),
                }
            }
            "GetRetainedMessage" => {
                aws::get_retained(&request, &self.retained, self.config.retain_max_age)
            }
            "ListRetainedMessages" => {
                aws::list_retained(&request, &self.retained, self.config.retain_max_age)
            }
            "GetConnection" | "DeleteConnection" | "ListSubscriptions" | "SendDirectMessage" => {
                self.apply_iot_connection(request, include_socket_information, now, effects)
            }
            _ => self.apply_iot_service(&request, now, effects),
        }
    }

    fn pin_iot_namespace(&mut self, request: &Request) -> bool {
        let first = self.iot.is_none();
        let accepted = self
            .iot
            .get_or_insert_with(Box::default)
            .pin_namespace(&request.region, &request.account);
        self.persistence_changes += u64::from(first && accepted);
        accepted
    }

    fn apply_iot_service(
        &mut self,
        r: &Request,
        now: Duration,
        effects: &mut Vec<Effect>,
    ) -> Response {
        let mut events = Vec::new();
        let response = self
            .iot
            .get_or_insert_with(Box::default)
            .apply(r, &mut events);
        if (200..300).contains(&response.status) {
            self.persistence_changes += 1;
        }
        self.publish_iot_events(events, VerdictContext::new(now), effects, true);
        response
    }

    pub(super) fn apply_mqtt_service(
        &mut self,
        lease: &Lease,
        message: Arc<Message>,
        scope: MqttScope,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) -> Reply {
        if message.expired(context.now) {
            return Reply::PublishReason(R::SUCCESS.0);
        }
        let Some(request) = scope.request(&message.topic, &message.payload, context.now) else {
            return Reply::PublishReason(R::TOPIC_NAME_INVALID.0);
        };
        if !self.pin_iot_namespace(&request) {
            return Reply::PublishReason(R::NOT_AUTHORIZED.0);
        }
        let response = self.apply_iot_service(&request, context.now, effects);
        if let Some(topic) = mqx_iot::jobs::reply_topic(&request, response.status) {
            self.deliver_job_reply(lease, topic, response.body, context, effects);
        }
        // The MQTT acknowledgment confirms receipt. The service status and
        // client token are carried by a separate /accepted or /rejected publish.
        Reply::PublishReason(R::SUCCESS.0)
    }

    fn deliver_job_reply(
        &self,
        lease: &Lease,
        topic: String,
        payload: Vec<u8>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) {
        let Some((thing, _)) = aws::jobs_topic(&topic).filter(|_| aws::job_reply(&topic)) else {
            return;
        };
        let Some(session) = self.claimed_session(lease) else {
            return;
        };
        let acl = self.acl_at(context);
        if !acl.session_owns_shadow(session, thing)
            || acl.session_check(session, &topic, Access::Read) != AclDecision::Allow
        {
            return;
        }
        let mut source = aws::source();
        source.id = Arc::from(aws::SERVICE_SOURCE);
        let message = Message {
            source,
            topic: topic.into_boxed_str(),
            payload: payload.into(),
            qos: QoS::AtMostOnce,
            retain: false,
            properties: Vec::new(),
            expires: None,
            broker_expires: Some(context.now.saturating_add(Duration::from_secs(30))),
        }
        .published(context.now);
        // AWS Jobs response messages bypass subscription matching and never
        // enter the session inbox: a takeover must not receive the old reply.
        effects.push(Effect::IotDirect {
            owner: lease.epoch,
            packet: Delivery {
                message,
                qos: QoS::AtMostOnce,
                retain: false,
                dedup_id: None,
                subscription_identifier: 0,
            },
        });
    }

    pub(super) fn publish_application(
        &mut self,
        message: Arc<Message>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) -> R {
        if message.expired(context.now) {
            return R::NO_MATCHING_SUBSCRIBERS;
        }
        if message.source.device_target.is_some()
            && !self.acl_at(context).device_allows(
                &message.source,
                "iot:Publish",
                "topic",
                &message.topic,
            )
        {
            return R::NOT_AUTHORIZED;
        }
        if let Some((region, account)) = &self.config.iot {
            let namespace_matches = self
                .iot
                .as_ref()
                .is_none_or(|store| store.accepts_namespace(region, account));
            let ingest = aws::basic_ingest(&message.topic);
            if ingest
                && (!namespace_matches || message.retain || !aws::valid_ingest(&message.topic))
            {
                return R::NOT_AUTHORIZED;
            }
            if aws::service_thing(&message.topic).is_some() || aws::event_topic(&message.topic) {
                // Old admitted operations and non-service sources cannot turn
                // a reserved publication into an authenticated service request.
                return R::NOT_AUTHORIZED;
            }
            if !self.ingest_iot_rules(&message, context, effects) {
                return R::QUOTA_EXCEEDED;
            }
            if ingest {
                return R::SUCCESS;
            }
        }
        if self.publish_with_verdicts(message, context, effects) {
            R::SUCCESS
        } else {
            R::NO_MATCHING_SUBSCRIBERS
        }
    }

    pub(super) fn ingest_iot_rules(
        &mut self,
        message: &Message,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) -> bool {
        let Some((region, account)) = &self.config.iot else {
            return true;
        };
        let Some(store) = self
            .iot
            .as_mut()
            .filter(|store| store.has_rules() && store.accepts_namespace(region, account))
        else {
            return true;
        };
        let had_work = store.pending().is_some();
        let mut events = Vec::new();
        if !store.ingest(
            &message.topic,
            &message.payload,
            &message.source.id,
            context.now.as_secs(),
            &mut events,
        ) {
            return false;
        }
        self.persistence_changes += u64::from(had_work || store.pending().is_some());
        self.publish_iot_events(events, context, effects, false);
        true
    }

    pub(super) fn publish_iot_alert(
        &mut self,
        message: Arc<Message>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
    ) {
        let Some(scope) = self.config.iot.as_ref() else {
            return;
        };
        if !aws::compatible_namespace(self.iot.as_deref(), Some(scope)) {
            return;
        }
        if !self.ingest_iot_rules(&message, context, effects) {
            // Outbox pressure cannot fail the underlying service operation
            // or suppress delivery to authorized MQTT subscribers.
            self.sys_counters.add(Metric::Dropped, 1);
        }
        self.publish_routed(message, context, effects, false);
    }

    pub(super) fn publish_iot_events(
        &mut self,
        events: impl IntoIterator<Item = Event>,
        context: VerdictContext<'_>,
        effects: &mut Vec<Effect>,
        service: bool,
    ) {
        for event in events {
            let qos = match event.qos {
                0 => QoS::AtMostOnce,
                1 => QoS::AtLeastOnce,
                _ => continue,
            };
            if mqx_topic::validate_topic_name(&event.topic).is_err() {
                continue;
            }
            let mut source = aws::source();
            let (scoped_thing, alert) = if service {
                let scoped_thing = aws::broadcast_thing(&event.topic).is_some();
                let alert = aws::event_topic(&event.topic)
                    && (mqx_iot::registry_event_topic(&event.topic)
                        || mqx_iot::job_event_topic(&event.topic)
                        || mqx_iot::certificates::jitr::event_topic(&event.topic));
                if (!scoped_thing && !alert) || event.retain {
                    continue;
                }
                source.id = Arc::from(aws::SERVICE_SOURCE);
                (scoped_thing, alert)
            } else {
                if !aws::allows_republish(&event.topic) {
                    continue;
                }
                (false, false)
            };
            let message = Message {
                source,
                topic: event.topic.into_boxed_str(),
                payload: event.payload.into(),
                qos,
                retain: event.retain && self.config.retain_available,
                properties: Vec::new(),
                expires: None,
                broker_expires: None,
            }
            .published(context.now);
            if alert {
                self.publish_iot_alert(message, context, effects);
                continue;
            }
            // Direct routing is deliberate: republish runs for one hop only.
            self.publish_routed(message, context, effects, scoped_thing);
        }
    }
}
