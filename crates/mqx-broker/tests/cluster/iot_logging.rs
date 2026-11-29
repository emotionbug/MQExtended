use mqx_iot::logging::Sink;
use serde_json::{Value, json};

use super::*;

#[tokio::test]
async fn logging_binding_is_admitted_at_the_leader_and_replicated_to_followers() {
    let role = "arn:aws:iam::123456789012:role/IoTLogging";
    let mut config = iot_config();
    config.iot_logging = Some(Sink {
        role_arn: role.into(),
        region: "us-east-1".into(),
        log_group_name: "AWSIotLogsV2".into(),
        fingerprint: [0x70; 32],
    });
    let cluster = ClusterFixture::new(config).await;
    let (leader, follower) = timeout(WAIT, async {
        loop {
            if let Some(leader) = cluster.brokers.iter().find(|b| b.iot_destination_serving())
                && let Some(follower) = cluster
                    .brokers
                    .iter()
                    .find(|b| !b.iot_destination_serving())
            {
                return (leader, follower);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    let patch = serde_json::to_vec(&json!({"roleArn": role, "defaultLogLevel": "INFO"})).unwrap();
    let set = iot_request("SetV2LoggingOptions", &["v2LoggingOptions"], &patch);
    assert_eq!(follower.iot_request(set.clone()).await.unwrap().status, 503);
    assert_eq!(leader.iot_request(set).await.unwrap().status, 200);
    let get = iot_request("GetV2LoggingOptions", &["v2LoggingOptions"], b"");
    let observed = follower.iot_request(get.clone()).await.unwrap();
    assert_eq!(observed.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&observed.body).unwrap(),
        json!({
            "roleArn":role,"defaultLogLevel":"INFO","disableAllLogs":false,
        })
    );
    let mut disable = iot_request(
        "SetV2LoggingOptions",
        &["v2LoggingOptions"],
        br#"{"disableAllLogs":true}"#,
    );
    disable.nonce = [0x51; 16];
    assert_eq!(follower.iot_request(disable).await.unwrap().status, 200);
    let observed = leader.iot_request(get).await.unwrap();
    assert_eq!(observed.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&observed.body).unwrap()["disableAllLogs"],
        true
    );
}
