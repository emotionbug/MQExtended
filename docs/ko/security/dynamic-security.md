# Dynamic Security

MQExtended에는 Mosquitto의 Dynamic Security(동적 보안) 플러그인이 내장되어 있으므로 `mosquitto_ctrl dynsec`로 사용자, 그룹, 역할을 관리하는 배포는 변경 없이 계속 작동합니다. `plugins/dynamic-security`를 Rust로 이식한 것이며 C 플러그인 자체가 아닙니다. 플러그인 파일을 로드하지 않습니다.

## 활성화

[MQExtended 브로커 설정](../operate/configuration.md)에 내장 플러그인을 추가하세요. `path`의 파일 이름으로 구현을 선택하며 MQExtended는 공유 라이브러리를 열지 않습니다. 다음 전역 선언을 기존 설정에 추가하세요.

```json
{
  "plugins": [
    {
      "path": "mosquitto_dynamic_security.so",
      "options": { "config_file": "/var/lib/mqextended/dynamic-security.json" }
    }
  ]
}
```

- `options.config_file`은 클라이언트, 그룹, 역할, ACL이 들어 있는 별도의 정책 파일을 가리킵니다. Mosquitto의 Dynamic Security JSON 형식을 그대로 사용하므로 기존 파일을 변경 없이 로드할 수 있습니다. 정책 파일을 브로커의 `-c` 인수로 전달하지 마세요.
- 한 리스너에서 플러그인을 조합하기 전에 [지원하는 플러그인과 설정 제한](../reference/mosquitto-compatibility.md#플러그인)을 확인하세요.

인증과 ACL 검사는 플러그인이 정한 순서로 실행됩니다. Mosquitto에서 조합하는 방식 그대로 `password_file`과 `acl_file` 검사 뒤에 또는 이들과 함께 실행됩니다. `$CONTROL/dynamic-security/v1`의 제어 요청에는 Mosquitto와 같은 JSON 응답을 반환하므로 `mosquitto_ctrl`과 다른 도구를 변경할 필요가 없습니다.

## 정책 파일 없이 처음 시작할 때

설정한 정책 파일이 없으면 MQExtended는 원래 플러그인과 같은 방식으로 파일을 만들고, `admin` 클라이언트의 비밀번호를 다음 순서로 정합니다.

1. 플러그인의 `password_init_file` 옵션으로 지정한 파일의 첫 줄
2. `MOSQUITTO_DYNSEC_PASSWORD` 환경 변수
3. 자동 생성한 비밀번호. `<policy file>.pw`에 기록합니다.

정책 파일을 읽을 수 없거나 파일이 유효하지 않으면 브로커가 중지됩니다. Mosquitto는 빈 정책으로 계속 실행되지만 MQExtended는 접근 규칙 없이는 시작하지 않습니다.

## 클러스터에서

정책은 복제되는 상태입니다. `mosquitto_ctrl`을 통한 모든 변경은 로그를 거치므로 모든 노드가 같은 지점에서 변경된 정책을 적용하며, 각 노드는 자체 JSON 파일을 기록합니다. 요청을 받은 노드만 응답을 한 번 반환합니다. 비밀번호는 해시로 복제되며 평문으로는 복제되지 않습니다.

- 클러스터를 처음 시작할 때는 기존 `dynamic-security.json`을 ID가 가장 낮은 노드에 두세요. 이 노드가 한 번 가져오고 다른 노드들은 로그를 통해 받습니다.
- 모든 노드에 플러그인을 설정하고 `options.config_file`에는 쓸 수 있는 경로를 지정하세요.
- 부트스트랩 후에는 복제된 상태가 기준입니다. 정책을 변경하려면 `mosquitto_ctrl`을 사용하세요. 노드의 정책 파일을 편집해도 반영되지 않습니다.

## C 플러그인과의 차이

- 저장된 정책과 응답에서 JSON 키의 순서와 공백은 다를 수 있지만 내용은 같습니다. 정책 파일의 객체에서 키가 반복되거나 대소문자만 다른 같은 키가 나오면 Mosquitto와 마찬가지로 처음 나온 항목을 사용합니다. 이는 브로커 설정의 중복 키 규칙과 다릅니다.
- `getClient`와 상세 모드의 `listClients`는 응답하는 노드의 연결을 보고합니다. 이 노드는 요청이 도착할 때 자체 정책을 바탕으로 상세 응답 페이지에 넣을 클라이언트를 고릅니다. 다른 관리자가 동시에 변경하여 해당 페이지에 새로 들어온 클라이언트는 그 응답에 연결이 없는 것으로 표시됩니다.
- 명령별 감사 로그 줄은 재현하지 않습니다.
