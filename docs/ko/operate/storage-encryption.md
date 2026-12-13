# AWS KMS로 로컬 저장소 암호화

`storage_kms`는 [단독 모드의 로컬 파일](backup-and-restore.md#단독-브로커)을 암호화합니다. SQL은 DB 서비스에서 데이터와 백업 암호화를 설정하세요. 두 방식 모두 로그와 설정 파일은 보호하지 않습니다. 토큰으로 로그인하려면 [KMS 서명 CONNECT](../security/kms-signed-connect.md)를 사용합니다.

## 설정

```json
{
  "standalone": true,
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

저장 디렉터리와 별도의 비공개 키 봉투 디렉터리(브로커 사용자 소유, `0700`)를 먼저 만듭니다. 빈 저장소에서 시작하세요. 기존 평문 데이터는 변환하지 않습니다. 지정한 대칭 키에 대해 `kms:GenerateDataKey`와 `kms:Decrypt`를 허용하세요. 절대 경로 `ca_file`로 사설 HTTPS 신뢰 루트를 지정할 수 있습니다. 세션 토큰이 없다면 `session_token_env`를 생략합니다. `--test-config`는 KMS에 접속하지 않지만 정상 시작 시 예제의 AWS 주소로 실제 요청을 보냅니다.

권한을 더 제한하려면 `kms:EncryptionContext:purpose`를 `mqextended-storage-at-rest-v1`로, `kms:EncryptionContext:store`를 해당 노드의 `envelope_file` 절대 경로로 제한합니다. 역할을 공유할 때도 저장소별로 경로를 다르게 합니다. 키 생성·교체·삭제 권한은 필요 없습니다.

새 브로커는 첫 자동 저장까지 기다리지 않고 클라이언트를 받기 전에 인증된 빈 파일을 씁니다. 초기화 도중 중단되면 기존 봉투로 다시 시작하세요. 설정을 다시 읽을 때 기존 DB가 있는 경로로 바꾸는 것은 거부합니다. 그 데이터를 읽으려면 재시작하세요.

## 키와 백업

처음 시작할 때 KMS로 감싼 데이터 키만 `envelope_file`에 저장합니다. 재시작 시 KMS로 키를 풀어야 합니다. 암호화한 데이터와 함께 봉투를 백업하고 **같은 절대 경로**로 복원하세요. 경로도 암호화 컨텍스트에 들어갑니다. 봉투를 지우거나 키 ARN을 변경하거나 복호화 권한을 잃지 않도록 하세요. KMS 키 삭제로 백업을 영구히 읽지 못할 수 있습니다. `storage_kms`를 설정에서 제거해도 파일은 복호화되지 않습니다.

실행 중인 프로세스의 메모리에는 풀린 키가 남습니다. 권한을 취소하면 다음 시작은 차단되지만 실행 중인 키까지 지우지는 않습니다. 자격 증명과 키 변경은 재시작으로 반영합니다. 인증 암호화는 변조를 탐지하지만 과거의 완전한 백업으로 바꿔치기한 경우는 탐지하지 못합니다. 백업 버전, 키 봉투와 인증 정보는 별도로 보호하세요.
