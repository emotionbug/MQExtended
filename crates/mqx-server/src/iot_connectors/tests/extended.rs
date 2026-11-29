use super::*;

const DB: &str = "dynamodb.us-east-1.amazonaws.com";
const KINESIS: &str = "kinesis.us-east-1.amazonaws.com";
const FIREHOSE: &str = "firehose.us-east-1.amazonaws.com";
const MONITORING: &str = "monitoring.us-east-1.amazonaws.com";
const LOGS: &str = "logs.us-east-1.amazonaws.com";
const STATES: &str = "states.us-east-1.amazonaws.com";
const GEO: &str = "tracking.geo.us-east-1.amazonaws.com";
const SEARCH: &str = "search-events-yxnudlufi7ku57xnjppco6l5bq.us-east-1.es.amazonaws.com";
const SEARCH_URL: &str =
    "https://search-events-yxnudlufi7ku57xnjppco6l5bq.us-east-1.es.amazonaws.com";
const TIMESTREAM: &str = "ingest.timestream.us-east-1.amazonaws.com";
const CELL: &str = "ingest-cell1.timestream.us-east-1.amazonaws.com";

fn bind(action: &str, resource: &str) -> Value {
    json!({"service":"aws", "action":action, "role_arn": ROLE, "resource": resource})
}

fn connectors(capture: &Capture, bindings: Vec<Value>) -> Connectors {
    let bindings: Vec<_> = bindings
        .into_iter()
        .map(|value| capture.aws_binding(value))
        .collect();
    Connectors::new(config(json!(bindings))).unwrap()
}

async fn deliver(
    capture: &Capture,
    connectors: &Connectors,
    action: Value,
    payload: &[u8],
    reply: &'static [u8],
) -> (Result<(), DeliveryError>, Captured) {
    tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            connectors.deliver(dispatch(action, payload)),
            capture.reply(StatusCode::OK, None, reply)
        )
    })
    .await
    .unwrap()
}

fn payload(capture: &Captured, operation: &str, version: &str) -> Value {
    assert_eq!(capture.parts.method, Method::POST);
    assert_eq!(capture.parts.uri.path(), "/");
    assert_eq!(capture.parts.headers["x-amz-target"], operation);
    assert_eq!(
        capture.parts.headers[header::CONTENT_TYPE],
        format!("application/x-amz-json-{version}").as_str()
    );
    serde_json::from_slice(&capture.body).unwrap()
}

#[tokio::test]
async fn dynamodb_and_streams_wire_requests() {
    let capture = Capture::new(&[DB, KINESIS, FIREHOSE]).await;
    let connectors = connectors(
        &capture,
        vec![
            bind("dynamoDB", "events"),
            bind("dynamoDBv2", "events"),
            bind("kinesis", "source"),
            bind("firehose", "sink"),
        ],
    );
    let (result, request) = deliver(&capture, &connectors, json!({"dynamoDB": {
        "roleArn": ROLE, "tableName":"events", "hashKeyField":"key", "hashKeyValue":"abc",
        "rangeKeyField":"at", "rangeKeyValue":"1.25", "rangeKeyType":"NUMBER", "payloadField":"raw",
    }}), b"\xff\0", b"{}").await;
    result.unwrap();
    signed_at(&request, "dynamodb", DB);
    assert_eq!(
        payload(&request, "DynamoDB_20120810.PutItem", "1.0"),
        json!({
            "TableName": "arn:aws:dynamodb:us-east-1:123456789012:table/events",
            "Item": {"key":{"S":"abc"}, "at":{"N":"1.25"}, "raw":{"B":"/wA="}},
        })
    );

    let (result, request) = deliver(
        &capture,
        &connectors,
        json!({"dynamoDBv2": {
            "roleArn": ROLE, "putItem":{"tableName":"events"},
        }}),
        br#"{"key":"abc","data":{"a":[true,null,9223372036854775808]}}"#,
        b"{}",
    )
    .await;
    result.unwrap();
    signed_at(&request, "dynamodb", DB);
    assert_eq!(
        payload(&request, "DynamoDB_20120810.PutItem", "1.0"),
        json!({
            "TableName": "arn:aws:dynamodb:us-east-1:123456789012:table/events",
            "Item": {"key":{"S":"abc"}, "data":{"M":{"a":{"L":[{"BOOL":true},{"NULL":true},{"N":"9223372036854775808"}]}}}},
        })
    );

    let (result, request) = deliver(
        &capture,
        &connectors,
        json!({"kinesis": {
            "roleArn": ROLE, "streamName":"source","partitionKey":"device/1",
        }}),
        b"\xff\0",
        b"{}",
    )
    .await;
    result.unwrap();
    signed_at(&request, "kinesis", KINESIS);
    assert_eq!(
        payload(&request, "Kinesis_20131202.PutRecord", "1.1"),
        json!({
            "StreamARN":"arn:aws:kinesis:us-east-1:123456789012:stream/source", "PartitionKey":"device/1", "Data":"/wA=",
        })
    );

    let (result, request) = deliver(
        &capture,
        &connectors,
        json!({"firehose": {
            "roleArn": ROLE, "deliveryStreamName":"sink","separator":"\r\n",
        }}),
        b"foo",
        b"{}",
    )
    .await;
    result.unwrap();
    signed_at(&request, "firehose", FIREHOSE);
    assert_eq!(
        payload(&request, "Firehose_20150804.PutRecord", "1.1"),
        json!({
            "DeliveryStreamName":"sink", "Record":{"Data":"Zm9vDQo="},
        })
    );
}

#[tokio::test]
async fn aws_json_throttling_code_is_retryable_without_logging_the_body() {
    let capture = Capture::new(&[DB]).await;
    let connectors = connectors(&capture, vec![bind("dynamoDBv2", "events")]);
    let action = json!({"dynamoDBv2":{"roleArn":ROLE,"putItem":{"tableName":"events"}}});
    let (result, request) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(
            connectors.deliver(dispatch(action, br#"{"id":"one"}"#)),
            capture.reply(StatusCode::BAD_REQUEST, None,
                br#"{"__type":"com.amazonaws.dynamodb.v20120810#ProvisionedThroughputExceededException","message":"not-for-logs"}"#),
        )
    }).await.unwrap();
    let error = result.unwrap_err();
    assert!(!error.is_permanent());
    assert!(!error.to_string().contains("not-for-logs"));
    signed_at(&request, "dynamodb", DB);
}

#[tokio::test]
async fn cloudwatch_alarm_metric_and_log_wire_requests() {
    let capture = Capture::new(&[MONITORING, LOGS]).await;
    let mut metric = bind("cloudwatchMetric", "iot/devices");
    metric["secondary_resource"] = json!("test metric");
    let mut logs = bind("cloudwatchLogs", "/iot/demo");
    logs["log_stream"] = json!("devices");
    let connectors = connectors(
        &capture,
        vec![metric, logs, bind("cloudwatchAlarm", "test alarm")],
    );
    let (result, request) = deliver(&capture, &connectors, json!({"cloudwatchMetric": {
        "roleArn":ROLE, "metricNamespace":"iot/devices", "metricName":"test metric","metricValue":"1.25", "metricUnit":"Count",
    }}), b"ignored", b"").await;
    result.unwrap();
    signed_at(&request, "monitoring", MONITORING);
    assert_eq!(&request.body[..], b"Action=PutMetricData&Version=2010-08-01&Namespace=iot%2Fdevices&MetricData.member.1.MetricName=test%20metric&MetricData.member.1.Value=1.25&MetricData.member.1.Unit=Count&MetricData.member.1.Timestamp=2023-11-14T22%3A13%3A20.123Z");

    let (result, request) = deliver(
        &capture,
        &connectors,
        json!({"cloudwatchAlarm": {
            "roleArn":ROLE, "alarmName":"test alarm", "stateReason":"a + b", "stateValue":"ALARM"
        }}),
        b"ignored",
        b"",
    )
    .await;
    result.unwrap();
    signed_at(&request, "monitoring", MONITORING);
    assert_eq!(&request.body[..], b"Action=SetAlarmState&Version=2010-08-01&AlarmName=test%20alarm&StateReason=a%20%2B%20b&StateValue=ALARM");

    let action =
        json!({"cloudwatchLogs": {"roleArn":ROLE, "logGroupName":"/iot/demo", "batchMode":true}});
    let batch = br#"[{"timestamp":1700000000111,"message":"last"},{"timestamp":1700000000000,"message":"first"}]"#;
    let (result, request) = deliver(&capture, &connectors, action.clone(), batch, b"{}").await;
    result.unwrap();
    signed_at(&request, "logs", LOGS);
    assert_eq!(
        payload(&request, "Logs_20140328.PutLogEvents", "1.1"),
        json!({
            "logGroupName":"/iot/demo", "logStreamName":"devices", "logEvents":[
                {"timestamp":1700000000000_i64, "message":"first"}, {"timestamp":1700000000111_i64,"message":"last"}
            ],
        })
    );
    let (result, _) = deliver(
        &capture,
        &connectors,
        action,
        batch,
        br#"{"rejectedLogEventsInfo":{"tooOldLogEventEndIndex":0}}"#,
    )
    .await;
    assert!(matches!(result, Err(DeliveryError::Rejected)));
}

#[tokio::test]
async fn step_functions_opensearch_and_location_wire_requests() {
    let capture = Capture::new(&[STATES, SEARCH, GEO]).await;
    let mut search = bind("openSearch", SEARCH_URL);
    search["secondary_resource"] = json!("events-2023");
    let connectors = connectors(
        &capture,
        vec![
            search,
            bind("stepFunctions", "process"),
            bind("location", "devices"),
        ],
    );
    let (result, request) = deliver(
        &capture,
        &connectors,
        json!({"stepFunctions": {
            "roleArn": ROLE, "stateMachineName":"process",
        }}),
        br#"{ "device": 42 }"#,
        b"{}",
    )
    .await;
    result.unwrap();
    signed_at(&request, "states", STATES);
    assert_eq!(
        payload(&request, "AWSStepFunctions.StartExecution", "1.0"),
        json!({
            "stateMachineArn":"arn:aws:states:us-east-1:123456789012:stateMachine:process",
            "input":"{ \"device\": 42 }",
        })
    );

    let (result, request) = deliver(&capture, &connectors, json!({"openSearch": {
        "roleArn": ROLE, "endpoint": SEARCH_URL, "index":"events-2023", "type":"_doc", "id":"device_42",
    }}), br#"{ "device": 42 }"#, b"{}").await;
    result.unwrap();
    signed_at(&request, "es", SEARCH);
    assert_eq!(request.parts.method, Method::PUT);
    assert_eq!(request.parts.uri.path(), "/events-2023/_doc/device_42");
    assert_eq!(&request.body[..], br#"{ "device": 42 }"#);

    let action = json!({"location": {
        "roleArn":ROLE, "trackerName":"devices", "deviceId":"sensor-1", "latitude":"12.5", "longitude":"-13.25",
        "timestamp":{"value":"1700000000123456", "unit":"MICROSECONDS"},
    }});
    let (result, request) = deliver(
        &capture,
        &connectors,
        action.clone(),
        b"ignored",
        br#"{"Errors":[]}"#,
    )
    .await;
    result.unwrap();
    signed_at(&request, "geo", GEO);
    assert_eq!(
        request.parts.uri.path(),
        "/tracking/v0/trackers/devices/positions"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({"Updates":[{
            "Position":[-13.25,12.5], "DeviceId":"sensor-1", "SampleTime":"2023-11-14T22:13:20.123456Z"
        }]})
    );
    let (result, _) = deliver(
        &capture,
        &connectors,
        action,
        b"ignored",
        br#"{"Errors":[{"DeviceId":"sensor-1","Error":{"Code":"ValidationError"}}]}"#,
    )
    .await;
    assert!(matches!(result, Err(DeliveryError::Rejected)));
}

#[tokio::test]
async fn timestream_discovery_obeys_the_same_send_gate_as_delivery() {
    use tokio::io::AsyncReadExt as _;

    let capture = Capture::new(&[TIMESTREAM, CELL]).await;
    let mut binding = bind("timestream", "iot");
    binding["secondary_resource"] = json!("events");
    binding["endpoint"] = json!(CELL);
    let connectors = connectors(&capture, vec![binding]);
    let action = json!({"timestream": {
        "roleArn": ROLE, "databaseName": "iot", "tableName": "events",
        "dimensions": [{"name": "device", "value": "test-01"}],
    }});
    let (result, received) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(
            connectors.deliver_guarded(
                dispatch(action, br#"{"temperature":22.5}"#),
                || false,
                None
            ),
            async {
                let mut tls = capture.stream().await;
                Pin::new(&mut tls).accept().await.unwrap();
                tls.read_u8().await
            },
        )
    })
    .await
    .unwrap();
    assert!(matches!(result, Err(DeliveryError::NotApproved)));
    assert!(
        received.is_err(),
        "a fenced action sent a discovery request"
    );
}

#[tokio::test]
async fn timestream_requires_discovery_to_confirm_the_approved_cell_and_caches_it() {
    const DISCOVERED: &[u8] = br#"{"Endpoints":[{"Address":"ingest-cell1.timestream.us-east-1.amazonaws.com","CachePeriodInMinutes":15}]}"#;
    const UNAPPROVED: &[u8] = br#"{"Endpoints":[{"Address":"ingest-cell2.timestream.us-east-1.amazonaws.com","CachePeriodInMinutes":15}]}"#;
    let capture = Capture::new(&[TIMESTREAM, CELL]).await;
    let mut binding = bind("timestream", "iot");
    binding["secondary_resource"] = json!("events");
    binding["endpoint"] = json!(CELL);
    let connectors = connectors(&capture, vec![binding]);
    let action = json!({"timestream": {"roleArn":ROLE, "databaseName":"iot", "tableName":"events", "dimensions":[
        {"name":"device", "value":"test-01"},
    ]}});
    let data = br#"{"temperature":22.5,"ready":true,"count":42,"meta":{"x":1}}"#;
    let (result, unapproved_discovery) =
        deliver(&capture, &connectors, action.clone(), data, UNAPPROVED).await;
    assert!(matches!(result, Err(DeliveryError::NotApproved)));
    signed_at(&unapproved_discovery, "timestream", TIMESTREAM);
    assert!(
        tokio::time::timeout(Duration::from_millis(10), capture.listener.accept())
            .await
            .is_err()
    );

    let (result, (discovery, write)) = tokio::time::timeout(Duration::from_secs(8), async {
        tokio::join!(connectors.deliver(dispatch(action.clone(), data)), async {
            let discovery = capture.reply(StatusCode::OK, None, DISCOVERED).await;
            let write = capture.reply(StatusCode::OK, None, b"{}").await;
            (discovery, write)
        })
    })
    .await
    .unwrap();
    result.unwrap();
    signed_at(&discovery, "timestream", TIMESTREAM);
    assert_eq!(
        payload(&discovery, "Timestream_20181101.DescribeEndpoints", "1.0"),
        json!({})
    );
    signed_at(&write, "timestream", CELL);
    let mut batch = payload(&write, "Timestream_20181101.WriteRecords", "1.0");
    // JSON object field order does not change the submitted measures.
    batch["Records"]
        .as_array_mut()
        .unwrap()
        .sort_unstable_by(|a, b| a["MeasureName"].as_str().cmp(&b["MeasureName"].as_str()));
    assert_eq!(
        batch,
        json!({
            "DatabaseName":"iot", "TableName":"events", "CommonAttributes":{
                "Time":"1700000000123", "TimeUnit":"MILLISECONDS", "Dimensions":[{"Name":"device", "Value":"test-01"}]
            },
            "Records":[
                {"MeasureName":"count","MeasureValue":"42","MeasureValueType":"BIGINT"},
                {"MeasureName":"meta","MeasureValue":"{\"x\":1}","MeasureValueType":"VARCHAR"},
                {"MeasureName":"ready","MeasureValue":"true","MeasureValueType":"BOOLEAN"},
                {"MeasureName":"temperature","MeasureValue":"22.5","MeasureValueType":"DOUBLE"},
            ],
        })
    );

    let (result, next) = deliver(&capture, &connectors, action, data, b"{}").await;
    result.unwrap();
    signed_at(&next, "timestream", CELL);
    assert_eq!(
        next.parts.headers["x-amz-target"],
        "Timestream_20181101.WriteRecords"
    );
}

#[tokio::test]
async fn extended_bindings_deny_unapproved_roles_resources_and_url_variants_before_connecting() {
    let capture = Capture::new(&[SEARCH]).await;
    let mut scope = bind("openSearch", SEARCH_URL);
    scope["secondary_resource"] = json!("events");
    let connectors = connectors(&capture, vec![scope]);
    let original = json!({"openSearch": {"roleArn": ROLE, "endpoint":SEARCH_URL, "index":"events", "type":"_doc", "id":"1"}});
    for (field, value) in [
        ("index", "different"),
        ("roleArn", "arn:aws:iam::123456789012:role/Other"),
        (
            "endpoint",
            "https://search-unapproved.us-east-1.es.amazonaws.com",
        ),
    ] {
        let mut action = original.clone();
        action["openSearch"][field] = json!(value);
        assert!(matches!(
            connectors.deliver(dispatch(action, b"{}")).await,
            Err(DeliveryError::NotApproved)
        ));
    }
    for (field, value) in [
        ("id", "%2e%2e"),
        ("type", "_search"),
        (
            "endpoint",
            "https://search-unapproved.us-east-1.es.amazonaws.com:444",
        ),
    ] {
        let mut action = original.clone();
        action["openSearch"][field] = json!(value);
        assert!(matches!(
            connectors.deliver(dispatch(action, b"{}")).await,
            Err(DeliveryError::Action)
        ));
    }
    assert!(
        tokio::time::timeout(Duration::from_millis(10), capture.listener.accept())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn sitewise_wire_request_has_exact_property_and_typed_samples() {
    const SITEWISE: &str = "data.iotsitewise.us-east-1.amazonaws.com";
    const ASSET: &str = "7e24f2a0-db04-40a2-a152-18b64166ae70";
    const PROPERTY: &str = "096ab7d5-3801-4b7b-8101-14bbe48bce71";
    let capture = Capture::new(&[SITEWISE]).await;
    let mut ids = bind("iotSiteWise", ASSET);
    ids["secondary_resource"] = json!(PROPERTY);
    let connectors = connectors(&capture, vec![bind("iotSiteWise", "/wind/rpm"), ids]);
    let action = json!({"iotSiteWise":{
        "roleArn":ROLE,"putAssetPropertyValueEntries":[{
            "propertyAlias":"/wind/rpm","entryId":"one","propertyValues":[{
                "value":{"doubleValue":"1.25"},"timestamp":{"timeInSeconds":"1700000000","offsetInNanos":"123"},"quality":"GOOD"
            },{
                "value":{"integerValue":"42"},"timestamp":{"timeInSeconds":"1700000001"}
            }]
        }]
    }});
    let (result, request) = deliver(
        &capture,
        &connectors,
        action.clone(),
        b"ignored",
        br#"{"errorEntries":[]}"#,
    )
    .await;
    result.unwrap();
    signed_at(&request, "iotsitewise", SITEWISE);
    assert_eq!(request.parts.method, Method::POST);
    assert_eq!(request.parts.uri.path(), "/properties");
    assert_eq!(
        serde_json::from_slice::<Value>(&request.body).unwrap(),
        json!({
            "entries":[{
                "propertyAlias":"/wind/rpm","entryId":"one","propertyValues":[{
                    "value":{"doubleValue":1.25},"timestamp":{"timeInSeconds":1700000000_i64,"offsetInNanos":123},"quality":"GOOD"
                },{
                    "value":{"integerValue":42},"timestamp":{"timeInSeconds":1700000001_i64}
                }]
            }]
        })
    );
    let mut id_action = action.clone();
    let entry = id_action["iotSiteWise"]["putAssetPropertyValueEntries"][0]
        .as_object_mut()
        .unwrap();
    entry.remove("propertyAlias");
    entry.insert("assetId".into(), json!(ASSET));
    entry.insert("propertyId".into(), json!(PROPERTY));
    let (result, request) = deliver(
        &capture,
        &connectors,
        id_action.clone(),
        b"",
        br#"{"errorEntries":[{}]}"#,
    )
    .await;
    assert!(matches!(result, Err(DeliveryError::Rejected)));
    signed_at(&request, "iotsitewise", SITEWISE);
    let value: Value = serde_json::from_slice(&request.body).unwrap();
    assert_eq!(value["entries"][0]["assetId"], ASSET);
    assert_eq!(value["entries"][0]["propertyId"], PROPERTY);
    assert!(value["entries"][0].get("propertyAlias").is_none());

    id_action["iotSiteWise"]["putAssetPropertyValueEntries"][0]["propertyId"] = json!(ASSET);
    assert!(matches!(
        connectors.deliver(dispatch(id_action, b"")).await,
        Err(DeliveryError::NotApproved)
    ));
    assert!(
        tokio::time::timeout(Duration::from_millis(10), capture.listener.accept())
            .await
            .is_err()
    );
}
