# CloudWatch Logs 전달

AWS SDK의 `iot` 클라이언트에 MQExtended HTTPS 엔드포인트, 리전, 로컬 SigV4 자격 증명, 인증서 신뢰 설정을 지정해 사용하세요. 이 엔드포인트는 `GetV2LoggingOptions`, `SetV2LoggingOptions`, `ListV2LoggingLevels`, `SetV2LoggingLevel`, `DeleteV2LoggingLevel`을 구현합니다. 필요한 `iot:` 액션을 각각 `*`에 부여하세요. AWS는 이 다섯 오퍼레이션에서 리소스 ARN을 지원하지 않습니다. `roleArn`을 설정하려면 운영자 자격 증명의 `allow` 목록에 정확히 해당하는 로컬 역할 ARN에 대한 `iam:PassRole` 권한도 있어야 합니다. 연결된 IoT 정책이 있다면 그 정책에서도 IoT 액션을 허용해야 합니다. 정적 PassRole 권한 항목(grant)은 연결된 IoT 정책과 별개입니다.

## 고정 CloudWatch Logs 바인딩

V2 로깅은 명시적으로 활성화해야 합니다. `aws_iot_config` JSON 파일의 `connectors.logging`에 기존 `cloudwatchLogs` 커넥터를 정확히 하나 선택하는 역할과 로그 그룹을 지정하세요. 다음 예시는 필요한 연결 관계를 보여 줍니다. 커넥터의 `credentials`는 [규칙 액션](rule-actions.md#지원하는-바인딩)의 설명에 따라 추가하세요.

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
      "log_stream": "message-broker"
    }]
  }
}
```

모든 복제본에서 같은 바인딩과 권한 범위를 사용하세요. 그룹과 스트림은 미리 만들어 두어야 하며, 설정한 커넥터 자격 증명에는 해당 스트림에 대한 `logs:PutLogEvents` 권한이 있어야 합니다. 커넥터는 그 자격 증명을 직접 사용합니다. MQExtended는 SDK 호출자를 대신해 새 역할을 맡거나 리소스를 생성하거나 클라우드 자격 증명을 탐색하지 않습니다. 요청에서 다른 역할, 스트림 또는 대상을 선택할 수 없습니다. 바인딩이 필요한 오퍼레이션은 바인딩이 없거나 엔드포인트가 요청을 처리하는 리더에 없으면 `ServiceUnavailableException`(HTTP 503)을 반환합니다. 요청을 처리하는 리더에서 다시 시도하세요. 조회, 재정의 제거, `{"disableAllLogs":true}`만 지정한 업데이트는 요청을 처리하는 모든 클러스터 노드에서 로컬 바인딩 없이 동작합니다.

바인딩을 활성화한 뒤 해당 `roleArn`과 `defaultLogLevel`을 지정해 `SetV2LoggingOptions`를 호출하세요. 개별 옵션은 부분 업데이트로 변경하세요. 바인딩이 바뀌면 역할을 다시 지정해 새 바인딩을 승인하세요. 설정 전에는 `GetV2LoggingOptions`와 `ListV2LoggingLevels`가 `NotConfiguredException`을 반환합니다. 목록에는 `DEFAULT` 항목이 포함되며 `targetType`, `maxResults`(1–250), `nextToken`을 지원합니다. 기본값은 리소스별 변경 오퍼레이션이 아니라 `SetV2LoggingOptions`로 변경하세요. `eventConfigurations`와 `verbose=true`는 거부됩니다. V1 로깅은 구현되어 있지 않습니다.

## 적용되는 수준과 전달

`disableAllLogs`는 모든 수준에 우선합니다. 그렇지 않으면 일치하는 `THING_GROUP`, `CLIENT_ID`, `SOURCE_IP`, `PRINCIPAL_ID` 규칙이 기본값을 재정의합니다. 소스 IP는 개별 IPv4 또는 IPv6 주소여야 합니다. IPv4 주소와 그 IPv4 매핑 IPv6 주소는 같은 피어와 일치합니다. `PRINCIPAL_ID`는 등록된 디바이스 인증서 ID와 일치합니다. 사물 그룹은 검증된 인증서에 연결된 사물을 기준으로 확인합니다. 그 연결이 배타적이거나 사물 이름이 클라이언트 ID와 일치해야 합니다. 각 계층에서는 설정된 그룹 중 가장 가까운 그룹이 우선합니다. 일치하는 리소스 규칙이 여러 개면 로그를 가장 많이 기록하는 수준이 적용됩니다(`DEBUG`, `INFO`, `WARN`, `ERROR`, `DISABLED` 순). 일치한 규칙이 `DISABLED`이면 더 상세한 기본값이 설정되어 있어도 로그를 남기지 않을 수 있습니다.

로그 레코드는 등록된 인증서로 인증한 세션에서 지원되는 MQTT 오퍼레이션의 확정된 결과를 기록합니다. 여기에는 연결과 연결 해제, 연결 인가 거부, 구독 성공 또는 거부, 성공적으로 반영된 구독 해제, 수신 발행 성공 또는 인가 거부나 할당량 제약이 포함됩니다. 레코드에는 이벤트 이름, 수준, 상태, 시간과 해당 클라이언트, 인증서, 소스 IP 메타데이터가 포함됩니다. MQTT 페이로드, 토픽, 필터, 자격 증명과 정책 데이터, 임의의 오류 메시지는 포함되지 않습니다. `DEBUG`는 현재 구현된 모든 레코드를 기록합니다. 그 밖의 AWS IoT 이벤트 유형과 디버그 전용 레코드는 생성하지 않습니다.

브로커는 기존의 용량이 제한된 외부 액션 아웃박스를 통해 서명된 `PutLogEvents`를 보냅니다. 클러스터에서는 요청을 처리하는 리더만 전송합니다. 전달 전에 고정 바인딩이 바뀌거나 로깅을 끄면 이전 레코드의 전송이 차단됩니다. 로깅에는 공유 아웃박스에서 대기 중인 액션 최대 512개와 큐에 쌓인 페이로드 최대 4 MiB를 사용할 수 있습니다. 이 몫을 초과하는 레코드는 MQTT를 지연시키지 않고 폐기합니다. 워커는 일시적 실패를 정해진 횟수 이내에서 재시도하며, 공급자 응답 본문을 복사하지 않고 전달 실패를 보고합니다. 공급자가 수락한 뒤 확인 응답이 복제되기 전에 장애가 나면 같은 레코드를 다시 보낼 수 있습니다. SDK에서 반환하는 성공은 설정이 반영되었다는 뜻이지 CloudWatch에 전달되었다는 뜻이 아닙니다.
