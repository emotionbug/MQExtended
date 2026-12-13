# 규칙 액션

이 문서를 따라 아웃바운드 규칙 전달을 설정하고 테스트하세요. 규칙에는 액션과 대상을 지정하지만, 실제 전달은 `iot.json`에 운영자가 설정한 바인딩을 통해서만 이루어집니다.

## 지원하는 바인딩

바인딩이 없으면 액션은 네트워크 요청을 보낼 수 없습니다. HTTPS 웹훅은 정확한 URL과 일치해야 합니다. Lambda를 제외한 모든 AWS 액션은 대상뿐 아니라 설정된 정확한 `role_arn`과도 일치해야 합니다. Lambda는 정확한 함수 ARN과 일치해야 합니다. 규칙 전달에서 `roleArn`은 로컬 바인딩을 선택할 뿐 STS 교환을 시작하지 않습니다. `iot.json`은 외부에 공개하지 마세요. 아웃바운드 자격 증명으로 `access_key_id`, `secret_access_key`, 그리고 임시 자격 증명인 경우 `session_token`을 명시적으로 지정하고, 권한을 바인딩된 작업과 리소스로 제한하세요. 규칙, AWS 프로파일 또는 인스턴스 메타데이터의 자격 증명은 사용하지 않습니다.

기존 대상별 바인딩은 `s3`(`role_arn`, `region`, `bucket`, `account`; `/`로 끝나는 `key_prefix`와 `allowed_canned_acls`는 선택 사항), `sqs`(`role_arn`, `region`, `queue_url`; 표준 큐만 지원), `sns`(`role_arn`, `region`, `topic_arn`; 표준 토픽만 지원), `lambda`(`region`, `function_arn`; 비동기 호출)입니다. `http`는 쿼리를 포함해 정확한 `url`과 일치해야 하며, 임의의 규칙 헤더, 아웃바운드 인증, 일괄 처리는 지원하지 않습니다. 모든 바인딩에 `ca_file`을 지정할 수 있습니다. AWS 바인딩에는 모의 AWS 서비스에 연결하기 위해 `connect_loopback`을 지정할 수 있습니다. 커넥터는 바인딩을 최대 256개까지 허용합니다. `timeout_ms`의 기본값은 5000(1–60000)이며, `max_payload_bytes`의 기본값은 1048576(1–16777216, 서비스별로 더 낮은 한도가 적용될 수 있음)입니다. 리디렉션은 따르지 않습니다.

아래 액션에는 `service: "aws"`와 함께 대소문자까지 정확한 규칙 `action` 이름, `role_arn`, `region`, `resource`, `credentials`를 사용하세요. `secondary_resource`, `log_stream`, `endpoint` 필드는 표에 표시된 경우에만 적용됩니다.

| 규칙 액션 | `resource` | 추가 바인딩 필드 | 지원하는 전달 방식 |
| --- | --- | --- | --- |
| `dynamoDB` | `tableName` | — | `PutItem`(`INSERT`만 지원). 문자열 또는 숫자 키 속성을 명시하며, JSON 또는 바이너리 결과를 단일 페이로드 속성에 저장 |
| `dynamoDBv2` | `putItem.tableName` | — | `PutItem`에 JSON 객체에서 가져온 타입이 지정된 속성을 전달. 객체에는 테이블의 기본 키가 포함되어야 함 |
| `kinesis` | `streamName` | — | `PutRecord`로 역할이 속한 계정의 스트림 ARN에 전달. `partitionKey`를 지정해야 함 |
| `firehose` | `deliveryStreamName` | — | `PutRecord`에 리터럴 구분자를 선택적으로 지정. Firehose 일괄 처리는 지원하지 않음 |
| `cloudwatchMetric` | `metricNamespace` | `secondary_resource`: `metricName` | `PutMetricData`에 액션의 유한한 숫자 값, 단위, 선택적 에포크 초 타임스탬프를 전달 |
| `cloudwatchAlarm` | `alarmName` | — | `SetAlarmState`에 액션의 상태와 이유를 전달 |
| `cloudwatchLogs` | `logGroupName` | `log_stream`: 기존 스트림 이름 | `PutLogEvents`에 UTF-8 메시지 하나를 전달하거나, `batchMode: true`로 `{ "timestamp": epoch_milliseconds, "message": "..." }`의 JSON 배열을 전달 |
| `stepFunctions` | `stateMachineName` | — | `StartExecution`으로 역할이 속한 계정의 상태 머신 ARN에 JSON 입력을 전달. `executionNamePrefix`는 선택 사항 |
| `timestream` | `databaseName` | `secondary_resource`: `tableName`, `endpoint`: `https://`를 제외한 승인된 `ingest-cell…` 호스트 이름 | `WriteRecords`로 기존 LiveAnalytics 테이블에 JSON 객체에서 가져온 타입이 지정된 측정값, 차원, 선택적 에포크 타임스탬프를 전달 |
| `openSearch` | `endpoint`: 공개 AWS 관리형 HTTPS 오리진과 정확히 일치하는 값 | `secondary_resource`: `index` | `PUT /{index}/_doc/{id}`로 JSON 객체를 전달. `type`은 `_doc`로 해석되어야 하고 `id`는 예약되지 않은 문자로 이루어진 경로 세그먼트여야 함 |
| `location` | `trackerName` | — | `BatchUpdateDevicePosition`에 디바이스 하나의 좌표와 선택적 에포크 타임스탬프를 전달 |
| `iotSiteWise` | 정확한 `propertyAlias` 또는 `assetId` | `secondary_resource`: `propertyId`(`assetId` 사용 시) | `BatchPutAssetPropertyValue`에 바인딩된 속성의 항목 하나와 값의 타입이 지정된 값/타임스탬프 샘플 1–10개를 전달. 품질은 선택 사항 |

커넥터는 테이블, 트래커, 스트림, 인덱스 등 인프라를 프로비저닝하지 않습니다. 도메인이 허용하는 경우 AWS는 문서를 삽입할 때 OpenSearch 인덱스를 생성할 수 있습니다. 필요하면 자격 증명의 권한과 도메인의 자동 생성 정책을 제한하세요. Timestream에서 승인된 인제스트 호스트 이름은 설정된 리전의 AWS `DescribeEndpoints`가 반환해야 합니다. 검색 결과가 다른 호스트 이름을 인가할 수는 없습니다. AWS가 계정을 다른 인제스트 엔드포인트로 옮기면 운영자 바인딩을 업데이트하세요. 엔드포인트 검색과 쓰기는 하나의 전달 시간 한도를 공유합니다. 타임스탬프가 명시되지 않으면 CloudWatch 메트릭, 단일 메시지 Logs, Timestream, Location은 재시도 시각이 아니라 최초 규칙 처리 시각을 사용합니다.

지원이 종료된 `iotAnalytics`와 `iotEvents` 액션, 레거시 `elasticsearch`, `influxDB`, `kafka`, `salesforce`는 규칙 액션으로 받아들이지 않습니다. 웹훅 어댑터로 대체 처리하지도 않습니다. 지원하지 않는 필드와 속성은 무시하지 않고 거부합니다.

## 로컬에서 바인딩 테스트

[로컬에서 실행해 보기](endpoint.md#로컬에서-실행해-보기)의 루프백 HTTPS 예제에 있는 `aws_local`로 테스트 규칙을 제출하세요.

로컬에서 테스트하려면 9444에서 `POST /events`를 받는 HTTPS 웹훅, 9445에서 SQS 호환 HTTPS 테스트 서버를 실행합니다. 다음 객체를 `iot.json`에 합치고 재시작하세요.

```json
{
  "connectors": {
    "bindings": [
      {
        "service": "http",
        "url": "https://127.0.0.1:9444/events",
        "ca_file": "/path/to/webhook-ca.pem"
      },
      {
        "service": "sqs",
        "role_arn": "arn:aws:iam::123456789012:role/MqxRule",
        "region": "us-east-1",
        "queue_url": "https://sqs.us-east-1.amazonaws.com/123456789012/demo",
        "credentials": {
          "access_key_id": "MQXSQSFIXTURE",
          "secret_access_key": "local-sqs-fixture-only-secret"
        },
        "connect_loopback": "127.0.0.1:9445",
        "ca_file": "/path/to/sqs-fixture-ca.pem"
      }
    ]
  }
}
```

웹훅 인증서에는 `127.0.0.1`에 대한 IP SAN이 필요합니다. SQS 테스트 서버에는 `sqs.us-east-1.amazonaws.com`에 대한 DNS SAN이 필요합니다. `connect_loopback`은 소켓 주소만 재정의하며, 서명된 Host와 TLS에서 검증할 서버 이름은 바꾸지 않습니다. `connect_loopback`은 로컬 테스트에만 사용하세요. 이 경우 AWS로 요청이 전송되지 않습니다.

규칙 관리 키에 `"*"`에 대한 명시적 `iot:CreateTopicRule` 권한 항목(grant)을 부여하세요. 다음 페이로드를 `rule.json`으로 저장한 뒤 `aws_local iot create-topic-rule --rule-name demo_bindings --topic-rule-payload file://rule.json`으로 제출하세요.

```json
{
  "sql": "SELECT * FROM 'demo/events'",
  "awsIotSqlVersion": "2016-03-23",
  "actions": [
    { "http": { "url": "https://127.0.0.1:9444/events" } },
    {
      "sqs": {
        "queueUrl": "https://sqs.us-east-1.amazonaws.com/123456789012/demo",
        "roleArn": "arn:aws:iam::123456789012:role/MqxRule"
      }
    }
  ]
}
```

`demo/events`에 JSON 페이로드를 발행해 두 바인딩을 모두 시험하세요. 발행이 성공했다고 해서 비동기 액션의 전달이 끝났다는 뜻은 아닙니다. 이 예제는 고정 로컬 웹훅 바인딩을 사용합니다. 전달 전에 엔드포인트 소유권 확인과 활성화를 요구하려면 [HTTP 규칙 대상](rule-destinations.md)을 확인 절차와 함께 사용하세요.

## 전달 재시도

실패나 장애 조치 후에는 같은 내용이 다시 전달될 수 있습니다.

전달 워커는 일시적 실패가 나면 1초, 2초, 4초 후에 재시도하며, 네 번째 시도도 실패하면 액션을 폐기합니다. 영구적 실패는 즉시 폐기합니다. 폐기한 액션은 10초에 최대 한 번, 이전 보고 이후 실패 횟수와 함께 로그에 기록합니다.

