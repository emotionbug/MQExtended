# 브로커를 공유 DB에 연결하기

브로커가 한 대든 여러 대든 한 배포 환경은 **쓰기 가능한 DB 하나**를 씁니다. 읽기 복제본이 아닌 기본 엔드포인트로 연결하세요. 브로커끼리 직접 연결할 필요는 없습니다. DB를 쓰지 않으려면 [단독 모드](../overview.md#db-없이-한-대만-실행)를 선택하세요.

## DB 준비

전용 DB와 브로커 계정을 만드세요. Oracle은 전용 스키마를 사용합니다. 브로커 한 대당 저널, 임대 갱신, MQTT 테이블 갱신에 연결 세 개를 사용합니다. 설치 확인과 교체 작업에 쓸 연결도 남겨 두세요.

| 테이블 설치 주체 | JSON의 `schema_mode` | Helm의 `database.schemaMode` | 준비 사항 |
| --- | --- | --- | --- |
| 브로커(기본값) | `auto` | `auto` | 테이블·인덱스 생성 권한, PostgreSQL은 `mqextended` 스키마 생성 권한도 필요 |
| DBA | `manual` | `manual` | [DDL 적용과 권한 부여](../reference/database.md#ddl-직접-적용) 후 **모든** 브로커에 수동 모드 설정 |

IAM은 로그인 방법입니다. SQL 권한은 따로 부여해야 하며 어느 설치 방식에서든 [AWS 인증](#aws)을 쓸 수 있습니다.

## 연결 파일

서비스와 관리자만 읽을 수 있는 `database.conf`에 엔진에 맞는 한 줄을 작성합니다. 다음은 비밀번호 방식입니다. 호스트, DB 이름, 사용자, 비밀번호를 교체하세요.

| `engine` | `database.conf` |
| --- | --- |
| `postgresql` | `host=db.example.org port=5432 dbname=mqtt user=mqx password='replace-me'` |
| `mysql` | `mysql://mqx:replace-me@db.example.org:3306/mqtt` |
| `mariadb` | `mariadb://mqx:replace-me@db.example.org:3306/mqtt` |
| `oracle` | `oracle://mqx:replace-me@db.example.org:2484/MQTTPDB` |

URL의 사용자 정보에 들어가는 예약 문자는 퍼센트 인코딩합니다. PostgreSQL은 `postgresql://` URL도 받습니다. MySQL과 MariaDB의 `max_allowed_packet`은 가장 큰 메시지, 배치, 확장 데이터가 들어갈 만큼 크게 설정하세요.

원격 DB는 TLS가 필요합니다. 사설 CA는 `shared_database.cafile`에 PEM 파일로 지정하고, 이미 시스템이 신뢰하면 생략합니다. Oracle은 URL의 서비스 이름과 `TNS_ADMIN`이 가리키는 Oracle Net 지갑을 씁니다. `cafile`은 사용하지 않습니다. Oracle Client를 라이브러리 경로에 넣고 네이티브 빌드를 사용하세요. musl 정적 빌드는 Oracle Client를 불러올 수 없습니다.

로컬 테스트에 한해 비밀번호 방식에서 루프백 **IP 주소** 또는 PostgreSQL 유닉스 소켓을 쓰고 `cafile`을 생략하면 `sslmode=disable`을 허용합니다. URL은 `?sslmode=disable`을 붙입니다. `localhost`는 IP 주소가 아닙니다.

### 브로커 JSON

[Linux 배포 파일](../install/linux.md)에서 위 PostgreSQL 설정과 함께 쓸 예입니다. 익명 리스너는 로컬 전용입니다. 외부에 열기 전에 [인증과 TLS](configuration.md#클라이언트-접근-제어)를 설정하세요.

```json
{
  "shared_database": {
    "engine": "postgresql",
    "schema_mode": "auto",
    "node_id": 1,
    "connection_file": "/etc/mqextended/database.conf"
  },
  "listeners": [
    {"host": "127.0.0.1", "port": 1883, "listener_allow_anonymous": true}
  ]
}
```

`shared_database`를 생략하면 위 DB 설정이 기본입니다. 객체를 직접 지정한다면 `node_id`와 `connection_file`을 모두 넣으세요. [Helm](../install/kubernetes.md)은 두 값을 자동으로 만들므로 파일만 Secret으로 제공합니다.

## AWS

EC2 인스턴스 프로파일, EKS Pod Identity, IRSA 등 워크로드 역할을 사용하세요. `shared_database.region`이나 SDK의 `AWS_REGION` 등으로 리전을 지정합니다. 두 인증 방식 모두 TLS와 사용자 이름이 필요하며 **연결 파일에 비밀번호를 넣지 않습니다**.

### PostgreSQL·MySQL·MariaDB의 RDS IAM

1. RDS에서 [IAM DB 인증](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.IAMDBAuth.html)을 켜고 DB 사용자도 IAM 인증으로 설정합니다. 역할에는 해당 DB 리소스 ID와 사용자의 `rds-db:connect`를 허용합니다.
2. IP나 별칭 대신 실제 RDS DNS 이름을 씁니다. PostgreSQL은 호스트 하나만 지정하고 `hostaddr`는 생략합니다.

   ```text
   host=example.abcdefghijkl.us-east-1.rds.amazonaws.com port=5432 dbname=mqtt user=mqx
   ```

   MySQL과 MariaDB는 `mysql://mqx@hostname:3306/mqtt`처럼 RDS 호스트 이름으로 작성합니다.

3. [RDS CA](https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/UsingWithRDS.SSL.html)와 DBA가 설치한 테이블을 쓴다면 다음처럼 설정합니다.

   ```json
   {
     "shared_database": {
       "engine": "postgresql",
       "node_id": 1,
       "connection_file": "/etc/mqextended/database.conf",
       "schema_mode": "manual",
       "auth": "iam",
       "region": "us-east-1",
       "cafile": "/etc/mqextended/rds-ca.pem"
     }
   }
   ```

새 연결을 열 때 15분간 유효한 서명 토큰을 발급합니다. 토큰이 만료되어도 연결된 세션은 끊기지 않습니다.

### 네 엔진 모두 가능한 Secrets Manager

RDS Oracle은 IAM DB 로그인을 지원하지 않습니다. `"auth": "secrets_manager"`와 `"secret_id": "mqx/database"`를 지정하고 역할에 `secretsmanager:GetSecretValue`를 허용하세요. 고객 관리형 키를 쓰면 `kms:Decrypt`도 필요합니다.

JSON `SecretString`에 `username`과 비어 있지 않은 `password`를 넣습니다. 사용자 이름은 연결 파일(예: `oracle://mqx@hostname:2484/MQTTPDB`)과 같아야 합니다. DB 인증에는 여전히 비밀번호를 씁니다. 다른 인증 방식에는 `secret_id`를 설정하지 마세요.

## 연결 확인

브로커와 같은 파일 및 AWS 자격 증명을 사용할 수 있는 계정으로 실행합니다. 실행 파일이 `PATH`에 없으면 절대 경로를 쓰세요.

```sh
mqextended --test-config -c /etc/mqextended/mqextended.json
mqextended --check-schema -c /etc/mqextended/mqextended.json
```

- `--test-config`는 JSON, 연결 파일, DB CA를 읽지만 DB나 AWS에 접속하지 않습니다.
- `--check-schema`는 DB에 접속해 설치된 스키마만 확인합니다. DDL을 실행하거나 쓰기 권한을 확인하지 않습니다. 자동 모드로 빈 DB를 쓰면 첫 브로커를 먼저 시작하세요. 수동 모드라면 DBA 작업 후 브로커를 시작하기 전에 확인합니다.
- 한 대를 시작해 [준비 상태](monitoring.md)와 실제 발행을 확인하세요. 연결 파일, DB 인증 정보, `shared_database`를 바꿨다면 재시작합니다.

## 브로커 추가와 제거

1. 같은 DB에 고유한 양의 정수 `node_id`로 연결합니다. [공유 설정](configuration.md#공유-설정), 보안 정책, IoT 네임스페이스를 맞추세요. [Dynamic Security](../security/dynamic-security.md)는 증설 전에 초기화합니다.
2. 한 브로커에서 구독하고 다른 브로커에서 발행합니다. 준비 상태와 메시지 수신을 확인한 뒤 트래픽을 받습니다.
3. 제거할 때는 로드 밸런서에서 먼저 빼고 종료합니다. 나머지 브로커 설정은 바꿀 필요가 없습니다. 기존 연결은 재접속해야 합니다.

## 장애와 복구

각 브로커는 DB에 자신의 노드 ID 사용 권한(임대)을 주기적으로 갱신합니다. 실행 중인 브로커 중 가장 작은 ID가 정기 작업을 맡지만 쓰기는 모두 처리합니다. 임대를 잃은 브로커는 서비스를 멈추므로 프로세스 관리자가 다시 시작해야 합니다. DB가 정상이면 한 대만 남아도 동작합니다.

| 증상 | 확인할 내용 |
| --- | --- |
| `shared_database.node_id already in use` | ID 중복 여부를 확인하세요. 비정상 종료 후에는 마지막 갱신부터 6초가 지날 때까지 기다립니다. 행을 직접 지우지 마세요. |
| 스키마가 없거나 접근할 수 없음 | DB, 로그인 계정, [설치 이력과 권한](../reference/database.md)을 확인합니다. |
| `shared database state version or broker settings differ` | 빌드와 [첫 시작 때 저장된 설정](configuration.md#공유-설정)을 비교합니다. 전체 재시작으로 덮어쓸 수 없습니다. |
| 시간 초과나 반복 재시작 | 쓰기 엔드포인트, TLS, 연결 수, 잠금 대기, 커밋 지연을 확인하세요. |
| `gap in shared database journal` | 배포를 중지합니다. 행을 추가하거나 번호를 고치지 말고 [DB 전체를 일관된 시점으로 복원](backup-and-restore.md#sql-백업과-복원)하세요. |

저널의 정상적인 번호 건너뛰기와 실제 누락은 [복구 방법](../internals/data-model.md#복구)에서 설명합니다.
