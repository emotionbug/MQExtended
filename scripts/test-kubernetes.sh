#!/usr/bin/env bash
# Only for a disposable kind cluster named mqx-chart, with the image loaded.
set -euo pipefail
cd "$(dirname "$0")/.."
ns=mqx-chart-smoke
context=kind-mqx-chart
k=(kubectl --context "$context" -n "$ns")
h=(helm --kube-context "$context" -n "$ns")
chart=deploy/helm/mqextended
work=$(mktemp -d)
forward=
stop_forward() {
    if [[ -n $forward ]]; then kill "$forward" 2>/dev/null || :; wait "$forward" 2>/dev/null || :; forward=; fi
}
trap 'stop_forward; rm -rf "$work"' EXIT
umask 077
# Refuse to reuse an existing namespace: this test deliberately stops and restarts brokers.
"${k[@]}" create namespace "$ns"
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mqx-test-ca \
    -keyout "$work/ca.key" -out "$work/ca.crt" 2>/dev/null
printf '%s\n' 'subjectAltName=DNS:localhost,DNS:db,IP:127.0.0.1' 'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth' > "$work/extensions"
leaf() {
    openssl req -new -newkey rsa:2048 -nodes -subj /CN=localhost \
        -keyout "$work/$1.key" -out "$work/$1.csr" 2>/dev/null
    openssl x509 -req -in "$work/$1.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" \
        -CAcreateserial -days 2 -extfile "$work/extensions" -out "$work/$1.crt" 2>/dev/null
}
listener_secret() {
    "${k[@]}" create secret tls client-listener --cert="$work/$1.crt" --key="$work/$1.key" \
        --dry-run=client -o yaml | "${k[@]}" apply -f -
}
leaf first; leaf renewed
listener_secret first
mosquitto_passwd -c -b "$work/password_file" device chart-test-password
printf 'user device\ntopic readwrite charts/#\n' > "$work/acl_file"
"${k[@]}" create secret generic policies --from-file="$work/password_file" --from-file="$work/acl_file"
# The disposable database has a verified TLS hostname; no plaintext exception for pod networks.
leaf db
"${k[@]}" create secret tls db-tls --cert="$work/db.crt" --key="$work/db.key"
password=$(openssl rand -hex 24)
printf 'host=db dbname=mqx user=mqx password=%s\n' "$password" >"$work/database.conf"
"${k[@]}" create secret generic database --from-file="$work/database.conf" --from-file="$work/ca.crt" --from-literal=password="$password"
"${k[@]}" apply -f - <<'YAML'
apiVersion: v1
kind: Pod
metadata:
  name: db
  labels: {app: db}
spec:
  securityContext: {fsGroup: 70}
  containers:
    - name: postgres
      image: postgres:18-alpine
      args: [postgres, -c, ssl=on, -c, ssl_cert_file=/tls/tls.crt, -c, ssl_key_file=/tls/tls.key]
      env:
        - {name: POSTGRES_USER, value: mqx}
        - name: POSTGRES_PASSWORD
          valueFrom: {secretKeyRef: {name: database, key: password}}
      volumeMounts: [{name: tls, mountPath: /tls, readOnly: true}]
      readinessProbe:
        exec: {command: [pg_isready, -h, 127.0.0.1, -U, mqx]}
  volumes:
    - name: tls
      secret: {secretName: db-tls, defaultMode: 0440}
YAML
"${k[@]}" expose pod db --port=5432
"${k[@]}" wait --for=condition=Ready pod/db --timeout=180s
# Apply the release SQL once, outside the broker Pods.
for sql in crates/mqx-broker/sql/postgresql/*.sql; do
    "${k[@]}" exec -i db -- psql -X -U mqx -d mqx -v ON_ERROR_STOP=1 <"$sql"
done
values=(--set-string image.repository=mqextended --set-string image.tag=chart-test \
    --set-string auth.existingSecret=policies --set-string mqttTLS.existingSecret=client-listener --set database.existingSecret=database,database.useCA=true),database.schemaMode=manual
if "${h[@]}" template invalid "$chart" "${values[@]}" --set-string brokerOptions.sys_interval=11 >"$work/invalid-config" 2>&1; then
    echo 'Helm accepted a string for numeric brokerOptions.sys_interval' >&2
    exit 1
fi
grep -F 'sys_interval' "$work/invalid-config"
# Client transport for the current release: TLS on 8883 or plain MQTT on 1883.
port=8883
transport=(-h 127.0.0.1 -p 29883 --cafile "$work/ca.crt")
connect_to() {
    stop_forward
    # Truncate before starting: the background job's own redirection runs
    # later, and the previous forward's "Forwarding from" line would pass the wait.
    : >"$work/forward.log"
    "${k[@]}" port-forward --address 127.0.0.1 "$1" "29883:$port" >>"$work/forward.log" 2>&1 & forward=$!
    local end=$((SECONDS+20)) deadline=${2:-}
    if [[ -n $deadline ]] && (( deadline < end )); then end=$deadline; fi
    until grep -q 'Forwarding from' "$work/forward.log"; do
        if ! kill -0 "$forward" || (( SECONDS >= end )); then cat "$work/forward.log" >&2; return 1; fi
        sleep 0.2
    done
}
credentials=(-u device -P chart-test-password -q 1 -t charts/retained)
publish() { timeout 15 mosquitto_pub "${transport[@]}" "${credentials[@]}" -r -m "$1"; }
read_retained() {
    local payload budget=${2:-15}
    if (( budget > 15 )); then budget=15; fi
    payload=$(timeout --kill-after=2s "${budget}s" mosquitto_sub "${transport[@]}" "${credentials[@]}" \
        --retained-only -C 1 -W 12) || return
    if [[ $payload != "$1" ]]; then
        printf 'Expected retained payload %q, got %q\n' "$1" "$payload" >&2
        return 1
    fi
}
wait_retained() {
    local target=$1 expected=$2 end=$((SECONDS+$3)) remaining
    while (( SECONDS < end )); do
        # A Pod restart can interrupt port-forward. Reconnect for each read.
        if connect_to "$target" "$end"; then
            remaining=$((end-SECONDS))
            if (( remaining > 0 )) && read_retained "$expected" "$remaining"; then return 0; fi
        fi
        if (( SECONDS < end )); then sleep 1; fi
    done
    printf '%s did not serve retained payload %q within %ss\n' "$target" "$expected" "$3" >&2
    return 1
}
served_certificate() {
    openssl s_client -connect 127.0.0.1:29883 -servername localhost -CAfile "$work/ca.crt" </dev/null 2>/dev/null |
        openssl x509 -noout -fingerprint -sha256
}
"${h[@]}" install single "$chart" "${values[@]}" --wait --timeout 4m
for id in 0 1; do
    "${k[@]}" exec "single-$id" -- cat /run/mqextended/mqextended.json | jq -e --argjson id "$((id+1))" '
        .shared_database.node_id == $id and .shared_database.engine == "postgresql"
        and .shared_database.schema_mode == "manual"
        and .shared_database.cafile == "/etc/mqextended/database/ca.crt"'
done
connect_to pod/single-1
publish single
connect_to pod/single-0
read_retained single
if timeout 10 mosquitto_pub "${transport[@]}" -t charts/retained -m anonymous; then exit 1; fi
# A renewed listener certificate is served without restarting the broker.
pod_uid=$("${k[@]}" get pod single-0 -o jsonpath='{.metadata.uid}')
before=$(served_certificate)
[[ $before == $(openssl x509 -in "$work/first.crt" -noout -fingerprint -sha256) ]]
listener_secret renewed
renewed=$(openssl x509 -in "$work/renewed.crt" -noout -fingerprint -sha256)
end=$((SECONDS+240))
until [[ $(served_certificate) == "$renewed" ]]; do
    if (( SECONDS >= end )); then echo 'renewed listener certificate was not served' >&2; exit 1; fi
    sleep 5
done
[[ $("${k[@]}" get pod single-0 -o jsonpath='{.metadata.uid} {.status.containerStatuses[0].restartCount}') == "$pod_uid 0" ]]
read_retained single
stop_forward
"${h[@]}" upgrade single "$chart" "${values[@]}" --set brokerOptions.sys_interval=11 --wait
wait_retained pod/single-1 single 30
stop_forward
"${k[@]}" scale statefulset/single --replicas=1
"${k[@]}" wait --for=delete pod/single-1 --timeout=90s
connect_to pod/single-0
publish survivor
stop_forward
"${k[@]}" scale statefulset/single --replicas=2
"${k[@]}" rollout status statefulset/single --timeout=180s
wait_retained pod/single-1 survivor 30
