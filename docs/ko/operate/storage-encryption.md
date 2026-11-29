# AWS KMS 스토리지 암호화

`storage_kms` 설정은 브로커가 디스크에 두는 데이터를 암호화합니다. 단독 브로커의 저장된 상태, 또는 클러스터 노드의 Raft 스냅샷과 WAL 항목 페이로드가 대상입니다. 브로커는 자체 데이터 키로 암호화하고, 그 데이터 키는 여러분이 고른 AWS KMS 키로 감싸서 저장합니다.

암호화되지 않는 것도 있습니다. Raft 인덱스, 투표 정보, 노드 ID, 파일 이름과 크기는 그대로 보입니다. 로그, 설정 파일, 프로세스 메모리, 스왑, 외부 서비스로 보낸 내용은 이 설정의 범위 밖입니다. 이 설정은 AWS IAM 역할을 만들지 않고, AWS `UpdateEncryptionConfiguration` API를 구현하지도 않습니다.

## 설정

```json
{
  "persistence": true,
  "persistence_location": "/var/lib/mqextended/data",
  "storage_kms": {
    "region": "us-east-1",
    "key_arn": "arn:aws:kms:us-east-1:123456789012:key/01234567-89ab-cdef-0123-456789abcdef",
    "origin": "https://kms.us-east-1.amazonaws.com",
    "envelope_file": "/var/lib/mqextended/keys/standalone.json",
    "credentials": {
      "access_key_id_env": "MQX_KMS_ACCESS_KEY_ID",
      "secret_access_key_env": "MQX_KMS_SECRET_ACCESS_KEY",
      "session_token_env": "MQX_KMS_SESSION_TOKEN"
    }
  }
}
```

스토리지 디렉터리와 별도의 비공개 봉투(envelope) 파일 디렉터리를 미리 만드세요(권한 모드 `0700`, 소유자는 브로커 사용자). 비어 있는 스토리지로 시작하세요. 이 기능은 기존 평문 데이터를 제자리에서 마이그레이션하는 기능이 **아닙니다**. KMS 호출에 사용하는 보안 주체에 지정된 대칭 키에 대해서만 `kms:GenerateDataKey`와 `kms:Decrypt` 권한을 부여하세요. 선택 사항인 `ca_file`을 절대 경로로 지정하면 사설 HTTPS 신뢰 루트를 고정할 수 있습니다. 세션 토큰이 없는 자격 증명을 사용한다면 `session_token_env`를 생략하세요. `--test-config`는 KMS에 접속하지 않고 설정을 검증합니다. 정상 기동 시에는 설정된 오리진에 접속합니다. 예제의 오리진은 실제 AWS 오리진이며 테스트용이 아닙니다.

KMS 권한 항목(grant)을 더 제한하려면 `kms:EncryptionContext:purpose`가 `mqextended-storage-at-rest-v1`과 같고 `kms:EncryptionContext:store`가 해당 노드의 절대 경로인 `envelope_file`과 같도록 요구하세요. 여러 스토어가 KMS 보안 주체를 공유한다면 봉투 파일 경로는 각각 다르게 지정하세요. 자격 증명에 KMS 키 생성, 교체, 삭제 권한은 필요하지 않습니다.

새 단독 브로커는 클라이언트를 받아들이기 전에 인증된 빈 스냅샷을 씁니다. 암호화 모드를 기록하기 위해 첫 자동 저장까지 기다리지 않습니다. 준비용 파일을 쓰기 시작한 뒤 초기화가 중단되면 원래 봉투 파일로 재시작하세요. 설정을 다시 불러올 때 기존 네이티브 또는 Mosquitto 데이터베이스가 있는 경로로 전환할 수 없습니다. 해당 데이터베이스를 불러오려면 재시작하세요.

## 키와 백업

처음 시작할 때 브로커는 KMS로 래핑한 데이터 키만 `envelope_file`에 영구 저장합니다. 재시작 시 서비스가 실행되려면 KMS에서 이 데이터 키의 래핑을 풀어야 합니다. 이 파일을 암호화된 스토리지와 함께 백업하고 **동일한 절대 경로**에 복원하세요. 암호화 컨텍스트에 경로가 포함되기 때문입니다. 봉투 파일을 삭제하거나 해당 KMS 키 ARN을 바꾸지 마세요. 복호화 권한도 유지해야 합니다. KMS 키를 삭제하면 백업을 영구히 읽을 수 없게 될 수 있습니다. `storage_kms`를 제거해도 기존 스토어는 복호화되지 않습니다.

브로커는 실행 중에 래핑을 푼 데이터 키를 프로세스 메모리에 보관합니다. KMS 접근 권한을 취소하면 이후 기동은 막을 수 있지만 이미 실행 중인 브로커의 키를 지우지는 못합니다. 자격 증명이나 키의 변경 사항을 적용하려면 재시작하세요. 인증된 암호화는 변조를 감지하지만 이전의 완전한 백업으로 교체하는 것은 감지하지 못합니다. 백업 버전, 봉투 파일, 자격 증명은 각각 롤백되지 않도록 보호하세요.

## 클러스터에서

Raft를 사용할 때는 **각** 노드에 `storage_kms`를 설정하고 최상위 [`auto_recover`](cluster.md#자동-복구)를 `false`로 지정하세요. 단독 브로커용 `persistence`는 비활성화한 채로 두고 노드마다 별도의 봉투 파일을 사용하세요. 암호화된 데이터 키는 피어 간에 공유하지 않습니다. 노드 간 트래픽을 보호하려면 [피어 상호 TLS(mTLS)](cluster.md#설정)를 별도로 설정하세요.
