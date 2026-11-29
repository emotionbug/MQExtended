use hyper::http::Uri;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Service {
    Wireless,
    DeviceAdvisor,
}

impl Service {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Wireless => "iotwireless",
            Self::DeviceAdvisor => "iotdeviceadvisor",
        }
    }

    pub(super) fn operations(self) -> &'static [Operation] {
        match self {
            Self::Wireless => WIRELESS,
            Self::DeviceAdvisor => DEVICE_ADVISOR,
        }
    }
}

pub(super) struct Operation {
    pub(super) action: &'static str,
    pub(super) method: &'static str,
    path: &'static str,
    query: &'static str,
}

impl Operation {
    pub(super) fn matches_path(&self, uri: &Uri) -> bool {
        let mut path = uri.path().split('/');
        self.path.split('/').all(|expected| {
            path.next().is_some_and(|segment| match expected {
                "{resourceArn}" => valid_arn_segment(segment),
                expected if expected.starts_with('{') => valid_id_segment(segment),
                expected => segment == expected,
            })
        }) && path.next().is_none()
    }

    pub(super) fn matches_query(&self, uri: &Uri) -> bool {
        // The pinned SDK models have at most eight URI query fields per operation.
        // Use a mask to track presence, including repeated modeled list fields.
        let mut fields_seen = 0u16;
        if let Some(query) = uri.query() {
            for pair in query.split('&') {
                let Some((key, value)) = pair.split_once('=') else {
                    return false;
                };
                let Some((index, field)) = self
                    .query
                    .split_ascii_whitespace()
                    .enumerate()
                    .find(|(_, field)| key == field.trim_start_matches('!').trim_end_matches('*'))
                else {
                    return false;
                };
                let flag = 1 << index;
                if (fields_seen & flag != 0 && !field.ends_with('*'))
                    || (field.starts_with('!') && value.is_empty())
                    || !valid_query_value(value)
                {
                    return false;
                }
                fields_seen |= flag;
            }
        }
        self.query
            .split_ascii_whitespace()
            .enumerate()
            .all(|(index, field)| !field.starts_with('!') || fields_seen & (1 << index) != 0)
    }
}

fn unreserved(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

// SDK URI serialization escapes reserved bytes with uppercase hex. Keeping only
// that spelling (and literal unreserved characters) avoids a different wire
// interpretation than the canonical query signed by SigV4.
fn valid_query_value(value: &str) -> bool {
    decode_component(value, unreserved).is_some_and(|value| !value.chars().any(char::is_control))
}

fn valid_id_segment(segment: &str) -> bool {
    segment.len() <= 1024 * 3
        && decode_component(segment, |b| unreserved(b) || b == b':')
            .is_some_and(|id| safe_identifier(&id))
}

fn safe_identifier(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id.bytes().all(|byte| unreserved(byte) || byte == b':')
}

fn valid_arn_segment(segment: &str) -> bool {
    // Device Advisor tags use a non-greedy URI label: the resource ARN slash
    // is percent-encoded by SDKs, unlike a slash separating route segments.
    // Only this label can hold a decoded slash, and no empty or dot components
    // or second round of escaping are permitted.
    if segment.len() > 2048 * 3 {
        return false;
    }
    let Some(arn) = decode_component(segment, |b| unreserved(b) || b == b':') else {
        return false;
    };
    let mut parts = arn.splitn(6, ':');
    match (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) {
        (
            Some("arn"),
            Some(partition),
            Some("iotdeviceadvisor"),
            Some(region),
            Some(account),
            Some(resource),
        ) => {
            partition.starts_with("aws")
                && safe_identifier(partition)
                && safe_identifier(region)
                && account.len() == 12
                && account.bytes().all(|b| b.is_ascii_digit())
                && valid_advisor_resource(resource)
        }
        _ => false,
    }
}

fn valid_advisor_resource(resource: &str) -> bool {
    let mut parts = resource.split('/');
    match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some("suitedefinition"), Some(definition), None, None) => safe_identifier(definition),
        (Some("suiterun"), Some(definition), Some(run), None) => {
            safe_identifier(definition) && safe_identifier(run)
        }
        _ => false,
    }
}

fn decode_component(raw: &str, literal: impl Fn(u8) -> bool) -> Option<std::borrow::Cow<'_, str>> {
    if !raw.contains('%') {
        return raw
            .bytes()
            .all(literal)
            .then_some(std::borrow::Cow::Borrowed(raw));
    }
    let mut decoded = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let value = hex(bytes.next()?)? << 4 | hex(bytes.next()?)?;
            if unreserved(value) {
                return None;
            }
            decoded.push(value);
        } else if literal(byte) {
            decoded.push(byte);
        } else {
            return None;
        }
    }
    String::from_utf8(decoded).ok().map(std::borrow::Cow::Owned)
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

macro_rules! routes {
    ($service:literal; $($method:ident $path:literal => $operation:ident $(, $query:literal)?;)*) => {
        &[$(Operation {
            action: concat!($service, ":", stringify!($operation)),
            method: stringify!($method),
            path: $path,
            query: routes!(@query $($query)?),
        }),*]
    };
    (@query $query:literal) => { $query };
    (@query) => { "" };
}

// REST-JSON routes and query members from botocore 1.44.13, service models
// iotwireless-2020-11-22 and iotdeviceadvisor-2020-09-18. No SDK operation
// is enabled by this table alone. `!` requires a query field, `*` allows repeats.
static WIRELESS: &[Operation] = routes!("iotwireless";
    POST "/partner-accounts" => AssociateAwsAccountWithPartnerAccount;
    PUT "/fuota-tasks/{Id}/multicast-group" => AssociateMulticastGroupWithFuotaTask;
    PUT "/fuota-tasks/{Id}/wireless-device" => AssociateWirelessDeviceWithFuotaTask;
    PUT "/multicast-groups/{Id}/wireless-device" => AssociateWirelessDeviceWithMulticastGroup;
    PUT "/wireless-devices/{Id}/thing" => AssociateWirelessDeviceWithThing;
    PUT "/wireless-gateways/{Id}/certificate" => AssociateWirelessGatewayWithCertificate;
    PUT "/wireless-gateways/{Id}/thing" => AssociateWirelessGatewayWithThing;
    DELETE "/multicast-groups/{Id}/session" => CancelMulticastGroupSession;
    POST "/destinations" => CreateDestination;
    POST "/device-profiles" => CreateDeviceProfile;
    POST "/fuota-tasks" => CreateFuotaTask;
    POST "/multicast-groups" => CreateMulticastGroup;
    POST "/network-analyzer-configurations" => CreateNetworkAnalyzerConfiguration;
    POST "/service-profiles" => CreateServiceProfile;
    POST "/wireless-devices" => CreateWirelessDevice;
    POST "/wireless-gateways" => CreateWirelessGateway;
    POST "/wireless-gateways/{Id}/tasks" => CreateWirelessGatewayTask;
    POST "/wireless-gateway-task-definitions" => CreateWirelessGatewayTaskDefinition;
    DELETE "/destinations/{Name}" => DeleteDestination;
    DELETE "/device-profiles/{Id}" => DeleteDeviceProfile;
    DELETE "/fuota-tasks/{Id}" => DeleteFuotaTask;
    DELETE "/multicast-groups/{Id}" => DeleteMulticastGroup;
    DELETE "/network-analyzer-configurations/{ConfigurationName}" => DeleteNetworkAnalyzerConfiguration;
    DELETE "/wireless-devices/{Id}/data" => DeleteQueuedMessages, "!messageId WirelessDeviceType";
    DELETE "/service-profiles/{Id}" => DeleteServiceProfile;
    DELETE "/wireless-devices/{Id}" => DeleteWirelessDevice;
    DELETE "/wireless_device_import_task/{Id}" => DeleteWirelessDeviceImportTask;
    DELETE "/wireless-gateways/{Id}" => DeleteWirelessGateway;
    DELETE "/wireless-gateways/{Id}/tasks" => DeleteWirelessGatewayTask;
    DELETE "/wireless-gateway-task-definitions/{Id}" => DeleteWirelessGatewayTaskDefinition;
    PATCH "/wireless-devices/{Identifier}/deregister" => DeregisterWirelessDevice, "WirelessDeviceType";
    DELETE "/partner-accounts/{PartnerAccountId}" => DisassociateAwsAccountFromPartnerAccount, "!partnerType";
    DELETE "/fuota-tasks/{Id}/multicast-groups/{MulticastGroupId}" => DisassociateMulticastGroupFromFuotaTask;
    DELETE "/fuota-tasks/{Id}/wireless-devices/{WirelessDeviceId}" => DisassociateWirelessDeviceFromFuotaTask;
    DELETE "/multicast-groups/{Id}/wireless-devices/{WirelessDeviceId}" => DisassociateWirelessDeviceFromMulticastGroup;
    DELETE "/wireless-devices/{Id}/thing" => DisassociateWirelessDeviceFromThing;
    DELETE "/wireless-gateways/{Id}/certificate" => DisassociateWirelessGatewayFromCertificate;
    DELETE "/wireless-gateways/{Id}/thing" => DisassociateWirelessGatewayFromThing;
    GET "/destinations/{Name}" => GetDestination;
    GET "/device-profiles/{Id}" => GetDeviceProfile;
    GET "/event-configurations-resource-types" => GetEventConfigurationByResourceTypes;
    GET "/fuota-tasks/{Id}" => GetFuotaTask;
    GET "/log-levels" => GetLogLevelsByResourceTypes;
    GET "/metric-configuration" => GetMetricConfiguration;
    POST "/metrics" => GetMetrics;
    GET "/multicast-groups/{Id}" => GetMulticastGroup;
    GET "/multicast-groups/{Id}/session" => GetMulticastGroupSession;
    GET "/network-analyzer-configurations/{ConfigurationName}" => GetNetworkAnalyzerConfiguration;
    GET "/partner-accounts/{PartnerAccountId}" => GetPartnerAccount, "!partnerType";
    GET "/positions/{ResourceIdentifier}" => GetPosition, "!resourceType";
    GET "/position-configurations/{ResourceIdentifier}" => GetPositionConfiguration, "!resourceType";
    POST "/position-estimate" => GetPositionEstimate;
    GET "/event-configurations/{Identifier}" => GetResourceEventConfiguration, "!identifierType partnerType";
    GET "/log-levels/{ResourceIdentifier}" => GetResourceLogLevel, "!resourceType";
    GET "/resource-positions/{ResourceIdentifier}" => GetResourcePosition, "!resourceType";
    GET "/service-endpoint" => GetServiceEndpoint, "serviceType";
    GET "/service-profiles/{Id}" => GetServiceProfile;
    GET "/wireless-devices/{Identifier}" => GetWirelessDevice, "!identifierType";
    GET "/wireless_device_import_task/{Id}" => GetWirelessDeviceImportTask;
    GET "/wireless-devices/{Id}/statistics" => GetWirelessDeviceStatistics;
    GET "/wireless-gateways/{Identifier}" => GetWirelessGateway, "!identifierType";
    GET "/wireless-gateways/{Id}/certificate" => GetWirelessGatewayCertificate;
    GET "/wireless-gateways/{Id}/firmware-information" => GetWirelessGatewayFirmwareInformation;
    GET "/wireless-gateways/{Id}/statistics" => GetWirelessGatewayStatistics;
    GET "/wireless-gateways/{Id}/tasks" => GetWirelessGatewayTask;
    GET "/wireless-gateway-task-definitions/{Id}" => GetWirelessGatewayTaskDefinition;
    GET "/destinations" => ListDestinations, "maxResults nextToken";
    GET "/device-profiles" => ListDeviceProfiles, "nextToken maxResults deviceProfileType";
    GET "/wireless_device_import_task" => ListDevicesForWirelessDeviceImportTask, "!id maxResults nextToken status";
    GET "/event-configurations" => ListEventConfigurations, "!resourceType maxResults nextToken";
    GET "/fuota-tasks" => ListFuotaTasks, "nextToken maxResults";
    GET "/multicast-groups" => ListMulticastGroups, "nextToken maxResults";
    GET "/fuota-tasks/{Id}/multicast-groups" => ListMulticastGroupsByFuotaTask, "nextToken maxResults";
    GET "/network-analyzer-configurations" => ListNetworkAnalyzerConfigurations, "maxResults nextToken";
    GET "/partner-accounts" => ListPartnerAccounts, "nextToken maxResults";
    GET "/position-configurations" => ListPositionConfigurations, "resourceType maxResults nextToken";
    GET "/wireless-devices/{Id}/data" => ListQueuedMessages, "nextToken maxResults WirelessDeviceType";
    GET "/service-profiles" => ListServiceProfiles, "nextToken maxResults";
    GET "/tags" => ListTagsForResource, "!resourceArn";
    GET "/wireless_device_import_tasks" => ListWirelessDeviceImportTasks, "maxResults nextToken";
    GET "/wireless-devices" => ListWirelessDevices, "maxResults nextToken destinationName deviceProfileId serviceProfileId wirelessDeviceType fuotaTaskId multicastGroupId";
    GET "/wireless-gateway-task-definitions" => ListWirelessGatewayTaskDefinitions, "maxResults nextToken taskDefinitionType";
    GET "/wireless-gateways" => ListWirelessGateways, "nextToken maxResults";
    PUT "/position-configurations/{ResourceIdentifier}" => PutPositionConfiguration, "!resourceType";
    PUT "/log-levels/{ResourceIdentifier}" => PutResourceLogLevel, "!resourceType";
    DELETE "/log-levels" => ResetAllResourceLogLevels;
    DELETE "/log-levels/{ResourceIdentifier}" => ResetResourceLogLevel, "!resourceType";
    POST "/multicast-groups/{Id}/data" => SendDataToMulticastGroup;
    POST "/wireless-devices/{Id}/data" => SendDataToWirelessDevice;
    PATCH "/multicast-groups/{Id}/bulk" => StartBulkAssociateWirelessDeviceWithMulticastGroup;
    POST "/multicast-groups/{Id}/bulk" => StartBulkDisassociateWirelessDeviceFromMulticastGroup;
    PUT "/fuota-tasks/{Id}" => StartFuotaTask;
    PUT "/multicast-groups/{Id}/session" => StartMulticastGroupSession;
    POST "/wireless_single_device_import_task" => StartSingleWirelessDeviceImportTask;
    POST "/wireless_device_import_task" => StartWirelessDeviceImportTask;
    POST "/tags" => TagResource, "!resourceArn";
    POST "/wireless-devices/{Id}/test" => TestWirelessDevice;
    DELETE "/tags" => UntagResource, "!resourceArn !tagKeys*";
    PATCH "/destinations/{Name}" => UpdateDestination;
    PATCH "/event-configurations-resource-types" => UpdateEventConfigurationByResourceTypes;
    PATCH "/fuota-tasks/{Id}" => UpdateFuotaTask;
    POST "/log-levels" => UpdateLogLevelsByResourceTypes;
    PUT "/metric-configuration" => UpdateMetricConfiguration;
    PATCH "/multicast-groups/{Id}" => UpdateMulticastGroup;
    PATCH "/network-analyzer-configurations/{ConfigurationName}" => UpdateNetworkAnalyzerConfiguration;
    PATCH "/partner-accounts/{PartnerAccountId}" => UpdatePartnerAccount, "!partnerType";
    PATCH "/positions/{ResourceIdentifier}" => UpdatePosition, "!resourceType";
    PATCH "/event-configurations/{Identifier}" => UpdateResourceEventConfiguration, "!identifierType partnerType";
    PATCH "/resource-positions/{ResourceIdentifier}" => UpdateResourcePosition, "!resourceType";
    PATCH "/wireless-devices/{Id}" => UpdateWirelessDevice;
    PATCH "/wireless_device_import_task/{Id}" => UpdateWirelessDeviceImportTask;
    PATCH "/wireless-gateways/{Id}" => UpdateWirelessGateway;
);

static DEVICE_ADVISOR: &[Operation] = routes!("iotdeviceadvisor";
    POST "/suiteDefinitions" => CreateSuiteDefinition;
    DELETE "/suiteDefinitions/{suiteDefinitionId}" => DeleteSuiteDefinition;
    GET "/endpoint" => GetEndpoint, "thingArn certificateArn deviceRoleArn authenticationMethod";
    GET "/suiteDefinitions/{suiteDefinitionId}" => GetSuiteDefinition, "suiteDefinitionVersion";
    GET "/suiteDefinitions/{suiteDefinitionId}/suiteRuns/{suiteRunId}" => GetSuiteRun;
    GET "/suiteDefinitions/{suiteDefinitionId}/suiteRuns/{suiteRunId}/report" => GetSuiteRunReport;
    GET "/suiteDefinitions" => ListSuiteDefinitions, "maxResults nextToken";
    GET "/suiteRuns" => ListSuiteRuns, "suiteDefinitionId suiteDefinitionVersion maxResults nextToken";
    GET "/tags/{resourceArn}" => ListTagsForResource;
    POST "/suiteDefinitions/{suiteDefinitionId}/suiteRuns" => StartSuiteRun;
    POST "/suiteDefinitions/{suiteDefinitionId}/suiteRuns/{suiteRunId}/stop" => StopSuiteRun;
    POST "/tags/{resourceArn}" => TagResource;
    DELETE "/tags/{resourceArn}" => UntagResource, "!tagKeys*";
    PATCH "/suiteDefinitions/{suiteDefinitionId}" => UpdateSuiteDefinition;
);
