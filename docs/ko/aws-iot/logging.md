# CloudWatch Logs 전달

AWS SDK의 `iot` 클라이언트에 MQExtended HTTPS 엔드포인트, 리전, 로컬 SigV4 자격 증명, 인증서 신뢰 설정을 지정해 사용하세요. 이 엔드포인트는 `GetV2LoggingOptions`, `SetV2LoggingOptions`, `ListV2LoggingLevels`, `SetV2LoggingLevel`, `DeleteV2LoggingLevel`을 구현합니다. 필요한 `iot:` 액션을 각각 `*`에 부여하세요. AWS는 이 다섯 오퍼레이션에서 리소스 ARN을 지원하지 않습니다. `roleArn`을 설정하려면 운영자 자격 증명의 `allow` 목록에 정확히 해당하는 로컬 역할 ARN에 대한 `iam:PassRole` 권한도 있어야 합니다. 연결된 IoT 정책이 있다면 그 정책에서도 IoT 액션을 허용해야 합니다. 정적 PassRole 권한 항목(grant)은 연결된 IoT 정책과 별개입니다.

## 고정 CloudWatch Logs 바인딩

기본값은 꺼짐입니다. `iot.json`에서 `connectors.logging`에 `cloudwatchLogs` 바인딩 하나의 역할과 로그 그룹을 지정하세요. [규칙 바인딩](rule-actions.md#지원하는-바인딩)이 이미 있으면 기존 `bindings` 배열에 추가합니다.

예제는 실제 자격 증명이 아닙니다. 전달을 켜기 전에 지정한 스트림에만 쓸 수 있는 전용 키로 바꾸고 `iot.json` 접근을 제한하세요.

```json
{
  "connectors": {
    "logging": {
      "role_arn": "arn:aws:iam::123456789012:role/IoTLogging",
      "log_group_name": "AWSIotLogsV2"
    },
    "bindings": [{
      "service": "aws",
      "action": "cloudwatchLogs",
      "region": "us-east-1",
      "role_arn": "arn:aws:iam::123456789012:role/IoTLogging",
      "resource": "AWSIotLogsV2",
      "log_stream": "message-broker",
      "credentials": {
        "access_key_id": "MQXLOGSFIXTURE",
        "secret_access_key": "fixture-only-not-an-aws-key"
      }
    }]
  }
}
```

그룹과 스트림을 먼저 만들고 모든 브로커에 같은 바인딩을 적용합니다. 커넥터는 지정한 자격 증명으로 `logs:PutLogEvents`를 호출합니다. 역할을 맡거나 자격 증명을 자동으로 찾지 않습니다.

바인딩이 필요한 요청에 `ServiceUnavailableException`(HTTP 503)이 오면 설치를 확인하고 조정 노드로 요청하세요. 설정 조회, 개별 설정 제거와 `{"disableAllLogs":true}`는 서비스 중인 모든 노드에서 가능합니다.

바인딩을 활성화한 뒤 해당 `roleArn`과 `defaultLogLevel`을 지정해 `SetV2LoggingOptions`를 호출하세요. 개별 옵션은 부분 업데이트로 변경하세요. 바인딩이 바뀌면 역할을 다시 지정해 새 바인딩을 승인하세요. 설정 전에는 `GetV2LoggingOptions`와 `ListV2LoggingLevels`가 `NotConfiguredException`을 반환합니다. 목록에는 `DEFAULT` 항목이 포함되며 `targetType`, `maxResults`(1–250), `nextToken`을 지원합니다. 기본값은 리소스별 변경 오퍼레이션이 아니라 `SetV2LoggingOptions`로 변경하세요. `eventConfigurations`와 `verbose=true`는 거부됩니다. V1 로깅은 구현되어 있지 않습니다.

## 적용되는 수준과 전달

`disableAllLogs`는 모든 수준에 우선합니다. 그렇지 않으면 일치하는 `THING_GROUP`, `CLIENT_ID`, `SOURCE_IP`, `PRINCIPAL_ID` 규칙이 기본값을 재정의합니다. 소스 IP는 개별 IPv4 또는 IPv6 주소여야 합니다. IPv4 주소와 그 IPv4 매핑 IPv6 주소는 같은 피어와 일치합니다. `PRINCIPAL_ID`는 등록된 디바이스 인증서 ID와 일치합니다. 사물 그룹은 검증된 인증서에 연결된 사물을 기준으로 확인합니다. 그 연결이 배타적이거나 사물 이름이 클라이언트 ID와 일치해야 합니다. 각 계층에서는 설정된 그룹 중 가장 가까운 그룹이 우선합니다. 일치하는 리소스 규칙이 여러 개면 로그를 가장 많이 기록하는 수준이 적용됩니다(`DEBUG`, `INFO`, `WARN`, `ERROR`, `DISABLED` 순). 일치한 규칙이 `DISABLED`이면 더 상세한 기본값이 설정되어 있어도 로그를 남기지 않을 수 있습니다.

로그 레코드는 등록된 인증서로 인증한 세션에서 지원되는 MQTT 오퍼레이션의 확정된 결과를 기록합니다. 여기에는 연결과 연결 해제, 연결 인가 거부, 구독 성공 또는 거부, 성공적으로 반영된 구독 해제, 수신 발행 성공 또는 인가 거부나 할당량 제약이 포함됩니다. 레코드에는 이벤트 이름, 수준, 상태, 시간과 해당 클라이언트, 인증서, 소스 IP 메타데이터가 포함됩니다. MQTT 페이로드, 토픽, 필터, 자격 증명과 정책 데이터, 임의의 오류 메시지는 포함되지 않습니다. `DEBUG`는 현재 구현된 모든 레코드를 기록합니다. 그 밖의 AWS IoT 이벤트 유형과 디버그 전용 레코드는 생성하지 않습니다.

서명한 `PutLogEvents`는 용량 제한이 있는 외부 액션 큐로 전송합니다. SQL 모드에서는 조정 노드만 전송합니다. 전달 전에 바인딩이 바뀌거나 로깅을 끄면 이전 기록은 보내지 않습니다. 로그가 공유 큐에서 512건이나 4 MiB를 넘으면 MQTT를 지연시키지 않고 초과 기록을 버립니다. 일시적 오류는 정해진 횟수만큼 재시도하며 공급자 응답 본문은 오류 보고에 포함하지 않습니다. 공급자가 수락한 뒤 확인을 기록하기 전에 장애가 나면 중복될 수 있습니다. SDK 성공은 설정 변경을 의미하며 실제 전달을 보장하지 않습니다.
