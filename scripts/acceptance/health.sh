#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
NAME=menshen-health; HNET=$NAME; W=$S/health; BASE=http://127.0.0.1:28081/api/v1; JAR=$W/cookies.txt; KEEP=${KEEP:-0}; FAILED=0
IMAGE=${IMAGE:-ghcr.io/evanlin1704/menshen:dev}; HELPER=scripts/acceptance/health-helper.mjs; CONTAINERS=("$NAME" "$NAME-receiver" "$NAME-web" "$NAME-tcp")
clean() { docker rm -f "${CONTAINERS[@]}" > /dev/null 2>&1 || true; docker network rm "$HNET" > /dev/null 2>&1 || true; rm -rf "$W"; }
finish() { if [[ $KEEP == 0 ]]; then clean; else echo "kept: $NAME on 28081, files in $W"; fi; }
trap finish EXIT
check() { if [[ $2 == "$3" ]]; then echo "PASS $1: $2"; else echo "FAIL $1: got $2, want $3"; FAILED=1; fi; }
get() { bun -e 'const r=await Bun.stdin.json(); const v=new Function("r", "return " + process.argv[1])(r); console.log(typeof v === "string" ? v : JSON.stringify(v))' "$1"; }
messages() { bun "$HELPER" messages "$W/out"; }
count() { messages | grep "^$1" | grep -c "$2" || true; }
states() { api GET /health-checks | get 'r.items.map((i)=>`${i.kind}${i.id}=${i.state}${i.error ? ":" + i.error : ""}`).join(" ")'; }
until_count() {
    local label=$1 pattern=$2 want=$3 limit=$4 started=$SECONDS
    while (( $(count telegram "$pattern") < want || $(count mail "$pattern") < want )); do
        if (( SECONDS - started > limit )); then echo "FAIL $label: $(count telegram "$pattern") Telegram and $(count mail "$pattern") mail after $limit s, want $want"; FAILED=1; return; fi
        sleep 1
    done
    echo "PASS $label: $want in both channels after $((SECONDS - started)) s"
}
healthy() { for _ in $(seq 1 60); do if curl -fsS -m 2 http://127.0.0.1:28081/healthz > /dev/null 2>&1; then return; fi; sleep 1; done; docker logs --tail 20 "$NAME"; exit 1; }
helper() { local suffix=$1 ip=$2; shift 2; docker run -d --name "$NAME-$suffix" --network "$HNET" --ip "$ip" --sysctl net.ipv4.ip_unprivileged_port_start=0 --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    -v "$REPO/$HELPER:/helper.mjs:ro" -v "$W/out:/out" -v "$W/certs:/certs:ro" "$BUN_IMAGE" bun /helper.mjs "$@" /out > /dev/null; }

clean; mkdir -p "$W/data" "$W/out" "$W/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=Health acceptance CA" -keyout "$W/certs/ca-key.pem" -out "$W/certs/ca.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=receiver" -keyout "$W/certs/leaf-key.pem" -out "$W/certs/leaf.csr" 2> /dev/null
openssl x509 -req -in "$W/certs/leaf.csr" -CA "$W/certs/ca.pem" -CAkey "$W/certs/ca-key.pem" -CAcreateserial -days 2 -out "$W/certs/leaf.pem" -extfile <(echo "subjectAltName=DNS:api.telegram.org,DNS:mail.health.test") 2> /dev/null
docker network create --subnet 198.18.23.0/24 "$HNET" > /dev/null
helper receiver 198.18.23.10 receiver; helper web 198.18.23.11 web; helper tcp 198.18.23.12 tcp
docker run -d --name "$NAME" --network "$HNET" --ip 198.18.23.2 --user "$(id -u):$(id -g)" --read-only --tmpfs /run --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 \
    -e TZ=Asia/Taipei -e NODE_EXTRA_CA_CERTS=/certs/ca.pem --add-host api.telegram.org:198.18.23.10 --add-host mail.health.test:198.18.23.10 \
    -p 127.0.0.1:28081:81 -v "$W/data:/data" -v "$W/certs/ca.pem:/certs/ca.pem:ro" "$IMAGE" > /dev/null
healthy; BOOT=$SECONDS
api POST /setup "{\"email\":\"$EMAIL\",\"name\":\"Acceptance\",\"password\":\"$PASSWORD\"}" > "$W/setup.json"; login
ROUTING=$(bun -e 'import {defaultRouting} from "./shared/src/index.ts"; console.log(JSON.stringify(defaultRouting))')
COMMON="\"enabled\":true,\"threshold\":\"critical\",\"digestHour\":8,\"quietFrom\":0,\"quietTo\":1439,\"routing\":$ROUTING"
TG=$(api POST /notifications/channels "{\"kind\":\"telegram\",\"name\":\"Fake Telegram\",\"config\":{\"chatId\":\"1000\",\"threadId\":null},\"secret\":\"100000000:$(printf 'A%.0s' {1..35})\",$COMMON}" | get r.id)
MAIL=$(api POST /notifications/channels "{\"kind\":\"email\",\"name\":\"Fake mail\",\"config\":{\"host\":\"mail.health.test\",\"port\":465,\"security\":\"tls\",\"username\":null,\"from\":\"menshen@health.test\",\"recipients\":{\"critical\":[\"ops@health.test\"],\"high\":[],\"medium\":[],\"low\":[]}},$COMMON}" | get r.id)
for channel in "$TG" "$MAIL"; do check "test message on channel $channel" "$(api POST "/notifications/channels/$channel/test" '' | get r.ok)" true; done
proxy() { api POST /proxy-hosts "{\"domainNames\":[\"$1\"],\"forwardScheme\":\"$2\",\"forwardHost\":\"$3\",\"forwardPort\":$4,\"certificateId\":null,\"sslForced\":false,\"http3\":false,\"hstsEnabled\":false,\"hstsSubdomains\":false,\"allowWebsocketUpgrade\":true,\"blockExploits\":false,\"cachingEnabled\":false,\"accessListId\":null,\"advancedConfig\":\"\",\"enabled\":true,\"locations\":[],\"healthCheck\":$5,\"healthCheckPath\":\"$6\"}" | get r.apply.status; }
check "website" "$(proxy shop.health.test http "$NAME-web" 8080 true /healthz)" applied
check "website that will answer 503" "$(proxy flaky.health.test http 198.18.23.10 8080 true /)" applied
check "HTTPS website with an internal certificate" "$(proxy nas.health.test https 198.18.23.10 443 true /)" applied
check "website that never existed" "$(proxy missing.health.test http "$NAME-missing" 80 true /)" applied
check "website without a check" "$(proxy unchecked.health.test http "$NAME-missing" 80 false /)" applied
check "TCP stream" "$(api POST /streams '{"incomingPort":15432,"forwardingHost":"198.18.23.12","forwardingPort":5432,"tcpForwarding":true,"udpForwarding":false,"enabled":true,"healthCheck":true}' | get r.apply.status)" applied
sleep 3; echo "states: $(states)"
check "states after creation" "$(states)" "proxy1=up proxy2=up proxy3=up proxy4=pending:name_not_found stream1=up"
check "request seen by the website" "$(head -1 "$W/out/probe.jsonl" | get '[r.path, r.host, r.agent].join(" ")')" "/healthz shop.health.test Menshen-HealthCheck"
until_count "outage of the missing website" "missing.*沒有正常回應" 1 200; echo "  $((SECONDS - BOOT)) s after start"

echo "=== stopping the website and the TCP service, the third one answers 503"
docker stop -t 1 "$NAME-web" "$NAME-tcp" > /dev/null & touch "$W/out/broken"; wait $!; DOWN=$SECONDS
until_count "outages" "沒有正常回應" 4 150
echo "states: $(states)"; check "states while down" "$(states | sed 's/stream1=down:.*/stream1=down/')" "proxy1=down:name_not_found proxy2=down:http_status proxy3=up proxy4=down:name_not_found stream1=down"
echo "=== restart of Menshen during the outage"
SINCE=$(api GET /health-checks | get 'r.items.map((i)=>i.since).join()'); docker restart -t 20 "$NAME" > /dev/null; healthy; login
check "outage start kept over the restart" "$(api GET /health-checks | get 'r.items.map((i)=>i.since).join()')" "$SINCE"
sleep 40; check "no repeated message" "$(count telegram '沒有正常回應')/$(count mail '沒有正常回應')" 4/4
rm "$W/out/broken"; docker start "$NAME-web" "$NAME-tcp" > /dev/null; UP=$SECONDS
echo "=== services are back after $((UP - DOWN)) s"
until_count "recoveries" "已恢復" 3 150
check "states after recovery" "$(states)" "proxy1=up proxy2=up proxy3=up proxy4=down:name_not_found stream1=up"
sleep 5; check "messages in total" "$(messages | grep -c '^telegram')/$(messages | grep -c '^mail')" 8/8
messages | tee "$LOGS/health-messages.txt"
check "errors in the server log" "$(docker logs "$NAME" 2>&1 | grep -c '"level":"error"' || true)" 0
if [[ $FAILED == 0 ]]; then echo "HEALTH ACCEPTANCE PASS"; else echo "HEALTH ACCEPTANCE FAIL"; exit 1; fi
