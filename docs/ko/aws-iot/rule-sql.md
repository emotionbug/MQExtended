# 규칙 SQL

MQExtended는 원본 MQTT 또는 REST 발행 메시지에 대해 규칙을 평가합니다. `FROM` 필터에는 MQTT 토픽 일치 규칙을 적용합니다. Basic Ingest 전용 규칙이면 `FROM`을 생략할 수 있습니다. `$aws/rules/<rule>/<suffix>`로 발행하면 이름으로 지정한 규칙만 선택되고, `topic()`은 Basic Ingest 접두사를 제외한 접미사를 읽습니다. `WHERE` 조건과 액션의 치환식은 `SELECT`에서 생성된 별칭이나 값이 아니라 원본 메시지를 읽습니다. SQL에서는 네트워크나 파일 시스템 I/O를 수행하지 않습니다.

배열 및 객체 리터럴과 아래에 나열된 v2 함수를 사용하려면 `awsIotSqlVersion: "2016-03-23"`을 지정하세요. 생략하면 AWS CLI와 SDK 요청은 `2015-10-08`을 사용합니다. MQExtended는 `beta`와 알 수 없는 버전을 거부합니다.

```sql
SELECT *, round(sensor.temperature) AS metrics.rounded,
       CASE sensor.mode WHEN 'normal' THEN 'ok' ELSE 'check' END AS status,
       topic(2) AS device, timestamp() AS observed_at
FROM 'devices/+/reading'
WHERE NOT isUndefined(sensor.temperature) AND sensor.mode IN ['normal', 'test']
```

## 지원하는 표현식

- `SELECT *` 또는 `SELECT VALUE *`로 원본 메시지를 선택하세요. JSON이 아닌 페이로드를 포함해 원본 바이트를 그대로 유지합니다. `SELECT *, x AS alias`는 필드를 JSON 객체에 병합하고, `SELECT * AS original`은 원본 JSON을 필드 하나에 중첩합니다. `SELECT VALUE x`는 JSON 값 하나를 출력합니다. 최상위에 배열을 출력하려면 v2가 필요합니다.
- 대소문자를 구분하는 속성 이름(`sensor.temperature`), 0부터 시작하는 배열 인덱스(`readings[0]`) 또는 `get(object, 'non-identifier-key')`를 사용하세요. `get`은 0부터 시작하는 인덱스로 문자열의 문자나 배열 요소도 읽습니다. 출력 열 목록의 계산된 필드와 중첩 속성에는 `AS` 별칭이 필요합니다. 점으로 구분된 별칭은 중첩된 출력 객체를 만듭니다.
- 작은따옴표 문자열에서는 작은따옴표를 두 번 써서 이스케이프하고, 큰따옴표 문자열에서는 JSON 이스케이프를 사용하세요. 숫자, 불리언 및 `NULL`도 사용할 수 있습니다. v2는 배열 리터럴(`[n, 2]`)과 객체 리터럴(`{'reading': n}`)도 지원합니다. 값이 없거나 피연산자가 호환되지 않으면 보통 `Undefined`가 됩니다. 객체 필드의 경우 생략하고, 배열 리터럴에서는 `null`로 직렬화합니다. `WHERE`의 결과가 참이어야 규칙이 실행됩니다. 문자열 `"true"`와 `"false"`는 대소문자를 구분하지 않고 불리언으로 받아들입니다.
- `NOT`, `AND`, `OR`, `=`, `<>`(또는 `!=`), `<`, `<=`, `>`, `>=`, `IN`, `NOT IN`, `IS [NOT] NULL`, `IS [NOT] UNDEFINED`, 단항 마이너스, `+`, `-`, `*`, `/`, `%`로 표현식을 조합하세요. `IN`의 오른쪽 피연산자는 배열이며 ANSI SQL 하위 쿼리나 튜플이 아닙니다. `+`는 인수 중 하나라도 문자열이면 이어 붙입니다. 그렇지 않으면 두 피연산자가 모두 숫자여야 합니다. 정수 나눗셈은 0 방향으로 잘라냅니다. 숫자 연산에는 범위가 제한된 JSON 정수와 binary64 소수를 사용하며 AWS의 전체 34자리 십진수 범위는 지원하지 않습니다. 정수를 소수와 비교할 때 먼저 정수를 binary64로 반올림하지 않습니다.
- `CASE value WHEN x THEN y ... [ELSE z] END` 또는 `CASE WHEN condition THEN y ... [ELSE z] END`를 사용하세요. 처음으로 일치하는 분기를 선택합니다. 단순 CASE에서 비교할 값이 정의되지 않았거나, 일치하는 분기도 `ELSE`도 없으면 `Undefined`가 됩니다.
- `CAST(value AS type)`은 두 버전 모두에서 `STRING`, `NVARCHAR`, `TEXT`, `NTEXT`, `VARCHAR`, `INT`, `INTEGER`, `DOUBLE`을 받아들입니다. v2는 `DECIMAL`, `BOOL`, `BOOLEAN`도 받아들입니다. v2는 소수 연산 결과가 정수 값이고 정수로 정확히 표현할 수 있으면 정수로 정규화합니다. 호환되지 않는 형 변환은 `Undefined`를 반환합니다.

## 지원하는 내장 함수

| 용도 | 두 버전 공통 | v2 전용 |
| --- | --- | --- |
| 발행 메타데이터 | `topic()`, `topic(n)`(1부터 시작), `clientid()`, `accountid()`(페이로드 필드가 아니라 규칙 소유자의 계정), `timestamp()`(복제된 처리 시각, 밀리초 단위), `sql_version()` | |
| 속성과 기본값 | `get`, `nanvl` | `get_or_default`, `isNull`, `isUndefined` |
| 텍스트와 배열 | `chr`, `concat`, `endswith`, `lower`, `lpad`, `ltrim`, `replace`, `rpad`, `rtrim`, `startswith`, `substring`, `trim`, `upper` | `indexof`, `length`, `numbytes` |
| 정규 표현식 | `regexp_matches`, `regexp_substr`, `regexp_replace` | |
| 숫자 | `abs`, `acos`, `asin`, `atan`, `atan2`, `bitand`, `bitor`, `bitxor`, `ceil`, `cos`, `cosh`, `exp`, `floor`, `ln`, `log`(밑 10), `mod`, `power`, `remainder`, `round`, `sign`, `sin`, `sinh`, `sqrt`, `tan`, `tanh` | |
| 해시와 인코딩 | `md5`, `sha1`, `sha224`, `sha256`, `sha384`, `sha512` | `encode(value, 'base64')`, `decode(value, 'base64')` |

`substring(value, start[, end])`의 인덱스는 0부터 시작하고 끝 인덱스는 포함하지 않으며, 범위는 문자열 경계 안으로 잘라냅니다. 문자열 인덱스는 유니코드 문자 단위이고 `numbytes`는 UTF-8 바이트 수를 셉니다. 원시 바이트를 JSON 호환 문자열에 넣으려면 v2의 `encode(*, 'base64')`를 사용하세요. `decode`는 UTF-8로 디코딩되는 base64 텍스트를 받아들입니다. 디코딩한 값이 JSON이면 속성으로 조회할 수 있고, 그 외의 UTF-8은 문자열로 반환되며, 잘못된 데이터는 `NULL`을 반환합니다.

정규 표현식 함수는 입력의 모든 위치에서 일치 항목을 찾습니다. `regexp_substr`는 첫 번째 일치 항목을 반환하고, `regexp_replace`는 일치 항목을 모두 바꾸며 번호가 붙은 캡처 그룹(`$1`, `$2`, …)을 허용합니다. 패턴이나 캡처 참조가 잘못되었거나 일치하는 부분 문자열이 없으면 `Undefined`가 됩니다. 정규 표현식 엔진은 전후방 탐색과 패턴 내 역참조를 지원하지 않습니다. 패턴은 256바이트, 컴파일된 프로그램은 32 KiB, 치환 템플릿은 1 KiB로 제한됩니다. 리터럴 패턴은 파싱한 규칙마다 한 번 컴파일합니다. 동적 컴파일과 일치 검사도 발행 건의 작업량 한도에 포함됩니다.

## 제한과 지원하지 않는 기능

MQExtended는 규칙을 생성하거나 교체할 때 지원하지 않는 SQL을 거부합니다. 여기에는 `SET`, `EXISTS`와 그 밖의 하위 쿼리, 표에 없는 함수가 포함됩니다. 특히 SQL은 리소스나 비밀 정보를 가져올 수 없습니다(`aws_lambda`, `get_dynamodb`, `get_registry_data`, `get_thing_shadow`, `get_secret`, `decode(..., 'proto', ...)`). 외부 커넥터 액션은 SQL과 별개입니다. 무작위 데이터나 복제되지 않은 요청 데이터는 사용할 수 없습니다(`rand`, `newuuid`, `traceid`, `principal`, `sourceip`, `get_mqtt_property`, `get_user_properties`).

파서는 문을 4 KiB로 제한하고 토큰 개수와 중첩 깊이에도 한도를 둡니다. 평가 시 SQL과 치환은 발행 건별 작업량 한도를 공유합니다. 한도가 적용되는 입력, 중간 문자열, 실제로 만들어진 페이로드는 128 KiB로 제한하며, 발행 건당 출력은 최대 64개, 합계 1 MiB까지 허용합니다. 작업량 한도를 소진하면 해당 발행의 규칙 효과를 일괄 거부합니다. 조건이 일치하지 않는 것은 오류가 아닙니다. 규칙 액션이 메시지를 재발행해도 규칙을 다시 평가하지 않습니다.
