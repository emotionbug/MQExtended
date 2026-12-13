# 레지스트리와 Jobs 이벤트

레지스트리와 Jobs 모니터링 이벤트는 기본적으로 꺼져 있습니다. 사용하려면 HTTPS 자격 증명에 `*` 리소스의 `iot:UpdateEventConfigurations` 및 `iot:DescribeEventConfigurations` 권한을 부여하세요. 로컬 [AWS IoT HTTPS 엔드포인트](endpoint.md)와 해당 TLS CA 번들을 사용하세요.

```sh
aws iot update-event-configurations \
  --endpoint-url https://127.0.0.1:8843 --ca-bundle ca.pem \
  --event-configurations '{"THING":{"Enabled":true},"THING_GROUP_MEMBERSHIP":{"Enabled":true}}'
aws iot describe-event-configurations \
  --endpoint-url https://127.0.0.1:8843 --ca-bundle ca.pem
```

`PATCH /event-configurations`는 지정한 옵션만 변경합니다. 키는 정확히 `Enabled`로 쓰세요. `GET /event-configurations`는 이벤트 유형을 반환하며 첫 변경 후 생성·수정 시각도 표시합니다. 설정은 엔드포인트의 계정과 리전에 속합니다. SQL이나 파일 저장을 켠 단독 모드에서는 재시작 후에도 유지되고 메모리 모드에서는 사라집니다.

| 옵션 | `$aws/events/` 아래 토픽 |
| --- | --- |
| `THING` | `thing/{thing}/{created,updated,deleted}` |
| `THING_TYPE` | `thingType/{type}/{created,updated,deleted}` |
| `THING_GROUP` | `thingGroup/{group}/{created,updated,deleted}` |
| `THING_TYPE_ASSOCIATION` | `thingTypeAssociation/thing/{thing}/thingType/{type}/{added,removed}` |
| `THING_GROUP_MEMBERSHIP` | `thingGroupMembership/thingGroup/{group}/thing/{thing}/{added,removed}` |
| `THING_GROUP_HIERARCHY` | `thingGroupHierarchy/thingGroup/{parent}/childThingGroup/{child}/{added,removed}` |
| `JOB` | `job/{jobId}/{completed,canceled,deleted}` |
| `JOB_EXECUTION` | `jobExecution/{jobId}/{succeeded,failed,rejected,canceled,removed,deleted}` |

이벤트를 수신하려면 AWS IoT MQTT 리스너를 통해 연결하고 이벤트 필터에 `iot:Subscribe`, 해당 토픽에 `iot:Receive`를 허용하세요. 이벤트는 retained 메시지가 아닌 JSON으로 QoS 1에서 발행됩니다. `eventId`로 중복을 제거하세요. 같은 명령을 재생해도 이 값은 바뀌지 않습니다.

레지스트리 페이로드의 타임스탬프는 Unix 밀리초 단위입니다. 같은 리소스나 관계를 추가하고 제거할 때 두 이벤트에 담기는 리소스 ID나 관계 ID는 같습니다. 사물 유형을 사용 중단 상태로 전환하거나 해제하면 유형 업데이트 이벤트가 발생합니다. 태그 편집, 변경 사항이 없는 작업, 거부된 오퍼레이션, 롤백된 프로비저닝 변경에서는 레지스트리 이벤트가 발생하지 않습니다.

Jobs 모니터링 이벤트는 커밋된 작업 또는 작업 실행의 상태 전환을 나타냅니다. `$aws/things/` 아래에서 디바이스에 개별적으로 전달되는 Jobs 응답 및 알림과는 별개입니다. 사물을 삭제하면 대기 중인 작업 실행이 `REMOVED`로 표시되며, 대기 중인 실행이 더 이상 없고 취소되지 않은 작업은 완료됩니다. 같은 이름으로 사물을 다시 등록해도 이전 작업 실행을 이어받지 않습니다.

`POLICY`, `CERTIFICATE`, `CA_CERTIFICATE`는 이 API로 설정할 수 없습니다. 하나라도 활성화하려 하면 업데이트 전체가 거부되며, 이 API로 조회하면 항상 비활성으로 표시됩니다.

로컬 레지스트리의 한도는 사물 16,384개, 사물 유형 4,096개, 정적 사물 그룹 4,096개, 정적 그룹당 직접 멤버 1,024개, 결제 그룹 20,000개입니다. 속성과 태그 데이터, 결제 그룹 설명에는 총 64 MiB의 한도가 적용됩니다. 이벤트를 꺼도 이 한도는 적용됩니다. 하위 그룹이 없는 사물 그룹을 삭제하면 같은 오퍼레이션에서 직접 멤버십도 제거되므로 직접 멤버 한도는 이에 따른 멤버십 이벤트의 수도 제한합니다. 결제 그룹은 정적 사물 그룹 이벤트를 발행하지 않습니다.
