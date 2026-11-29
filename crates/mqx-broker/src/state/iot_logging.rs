use std::net::IpAddr;

use mqx_iot::{
    Response,
    logging::{Control, Event, EventKind, Sink},
};

use super::*;

impl State {
    pub(super) fn apply_iot_logging(
        &mut self,
        control: Control,
        binding: Option<&Sink>,
        policy_target: Option<&str>,
    ) -> Response {
        let (region, account) = control.namespace();
        if self
            .iot
            .as_ref()
            .is_some_and(|store| !store.accepts_namespace(region, account))
        {
            return aws::forbidden("AWS IoT state belongs to another region or account");
        }
        if let Some(target) = policy_target
            && self
                .iot
                .as_ref()
                .is_none_or(|store| !store.allows(target, control.action(), "*"))
        {
            return aws::forbidden("The attached IoT policies deny this action");
        }
        let mutated = control.mutates();
        let response = if let Some(store) = self.iot.as_deref_mut() {
            store.apply_logging(control, binding)
        } else {
            let mut store = mqx_iot::Store::default();
            let response = store.apply_logging(control, binding);
            if store.logging_configured() {
                self.iot = Some(Box::new(store));
            }
            response
        };
        if mutated && response.status == 200 {
            self.persistence_changes += 1;
        }
        response
    }

    pub(super) fn log_iot_session(&mut self, id: &str, kind: EventKind, now: Duration) {
        let Some(store) = self
            .iot
            .as_deref_mut()
            .filter(|store| store.logging_enabled())
        else {
            return;
        };
        let Some(session) = self.sessions.get(id) else {
            return;
        };
        let Some(target) = session.publisher.device_target.as_deref() else {
            return;
        };
        let source_ip = self
            .iot_lifecycle
            .get(&session.epoch)
            .and_then(|lifecycle| lifecycle.source_ip);
        self.persistence_changes += u64::from(enqueue(store, id, target, source_ip, kind, now));
    }

    pub(super) fn log_iot_publish_result(&mut self, id: &str, reply: &Reply, now: Duration) {
        let kind = match *reply {
            Reply::PublishReason(reason) | Reply::ReceiveLocal(_, reason)
                if reason == R::NOT_AUTHORIZED.0 =>
            {
                EventKind::PublishDenied
            }
            Reply::PublishReason(reason) | Reply::ReceiveLocal(_, reason)
                if reason == R::QUOTA_EXCEEDED.0 =>
            {
                EventKind::PublishThrottled
            }
            Reply::PublishReason(reason) if reason < 0x80 => EventKind::Publish,
            Reply::NoChange => EventKind::Publish,
            _ => return,
        };
        self.log_iot_session(id, kind, now);
    }

    pub(super) fn log_iot_connect_denied(
        &mut self,
        id: &str,
        target: &str,
        ip: Option<IpAddr>,
        now: Duration,
    ) {
        let Some(store) = self
            .iot
            .as_deref_mut()
            .filter(|store| store.logging_enabled())
        else {
            return;
        };
        self.persistence_changes += u64::from(enqueue(
            store,
            id,
            target,
            ip,
            EventKind::ConnectDenied,
            now,
        ));
    }
}

fn enqueue(
    store: &mut mqx_iot::Store,
    id: &str,
    target: &str,
    source_ip: Option<IpAddr>,
    kind: EventKind,
    now: Duration,
) -> bool {
    let Some(principal) = aws::certificate_principal(target) else {
        return false;
    };
    let Ok(timestamp_ms) = now.as_millis().try_into() else {
        return false;
    };
    store.record_logging(
        target,
        Event {
            kind,
            timestamp_ms,
            client_id: id,
            principal_id: Some(principal),
            source_ip,
        },
    )
}
