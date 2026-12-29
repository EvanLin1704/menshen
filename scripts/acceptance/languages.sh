#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
NAME=menshen-lang; LNET=$NAME; W=$S/languages; FAILED=0; HELPER=scripts/acceptance/health-helper.mjs
IMAGE=${IMAGE:-ghcr.io/evanlin1704/menshen:dev}; CONTAINERS=("$NAME-receiver" "$NAME-ja" "$NAME-en" "$NAME-zh")
clean() { docker rm -f "${CONTAINERS[@]}" > /dev/null 2>&1 || true; docker network rm "$LNET" > /dev/null 2>&1 || true; rm -rf "$W"; }
trap clean EXIT
get() { bun -e 'const r=await Bun.stdin.json(); const v=new Function("r", "return " + process.argv[1])(r); console.log(typeof v === "string" ? v : JSON.stringify(v))' "$1"; }
clean; mkdir -p "$W/out" "$W/certs"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj "/CN=Language acceptance CA" -keyout "$W/certs/ca-key.pem" -out "$W/certs/ca.pem" 2> /dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=receiver" -keyout "$W/certs/leaf-key.pem" -out "$W/certs/leaf.csr" 2> /dev/null
openssl x509 -req -in "$W/certs/leaf.csr" -CA "$W/certs/ca.pem" -CAkey "$W/certs/ca-key.pem" -CAcreateserial -days 2 -out "$W/certs/leaf.pem" -extfile <(echo "subjectAltName=DNS:api.telegram.org,DNS:mail.lang.test") 2> /dev/null
docker network create --subnet 198.18.24.0/24 "$LNET" > /dev/null
docker run -d --name "$NAME-receiver" --network "$LNET" --ip 198.18.24.10 --sysctl net.ipv4.ip_unprivileged_port_start=0 --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    -v "$REPO/$HELPER:/helper.mjs:ro" -v "$W/out:/out" -v "$W/certs:/certs:ro" "$BUN_IMAGE" bun /helper.mjs receiver /out > /dev/null
instance() {
    local suffix=$1 port=$2; mkdir -p "$W/data-$suffix"
    docker run -d --name "$NAME-$suffix" --network "$LNET" --user "$(id -u):$(id -g)" --read-only --tmpfs /run --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 \
        -e TZ=Asia/Tokyo -e NODE_EXTRA_CA_CERTS=/certs/ca.pem --add-host api.telegram.org:198.18.24.10 --add-host mail.lang.test:198.18.24.10 \
        -p "127.0.0.1:$port:81" -v "$W/data-$suffix:/data" -v "$W/certs/ca.pem:/certs/ca.pem:ro" "$IMAGE" > /dev/null
    for _ in $(seq 1 60); do if curl -fsS -m 2 "http://127.0.0.1:$port/healthz" > /dev/null 2>&1; then return; fi; sleep 1; done
    docker logs --tail 20 "$NAME-$suffix"; return 1
}
setup() { instance "$1" "$2" && bun scripts/acceptance/language-setup.mjs "http://127.0.0.1:$2" "$3" "$4" "$EMAIL" "$PASSWORD"; }
setup ja 28091 "ja-JP,ja,en" ja & A=$!
setup en 28092 "fr-FR,fr" en & B=$!
setup zh 28093 "zh-HK,zh,en" zh-TW & C=$!
for job in "$A" "$B" "$C"; do wait "$job" || FAILED=1; done

echo "=== notifications of the Japanese instance"
BASE=http://127.0.0.1:28091/api/v1; JAR=$W/cookies.txt; login
ROUTING=$(bun -e 'import {defaultRouting} from "./shared/src/index.ts"; console.log(JSON.stringify(defaultRouting))')
COMMON="\"enabled\":true,\"threshold\":\"low\",\"digestHour\":8,\"quietFrom\":null,\"quietTo\":null,\"routing\":$ROUTING"
TG=$(api POST /notifications/channels "{\"kind\":\"telegram\",\"name\":\"Fake Telegram\",\"config\":{\"chatId\":\"1000\",\"threadId\":null},\"secret\":\"100000000:$(printf 'A%.0s' {1..35})\",$COMMON}" | get r.id)
MAIL=$(api POST /notifications/channels "{\"kind\":\"email\",\"name\":\"Fake mail\",\"config\":{\"host\":\"mail.lang.test\",\"port\":465,\"security\":\"tls\",\"username\":null,\"from\":\"menshen@lang.test\",\"recipients\":{\"critical\":[\"ops@lang.test\"],\"high\":[],\"medium\":[],\"low\":[]}},$COMMON}" | get r.id)
for channel in "$TG" "$MAIL"; do api POST "/notifications/channels/$channel/test" '' | get '"test sent: " + r.ok'; done
api POST /proxy-hosts '{"domainNames":["missing.lang.test"],"forwardScheme":"http","forwardHost":"menshen-lang-missing","forwardPort":80,"certificateId":null,"sslForced":false,"http3":false,"hstsEnabled":false,"hstsSubdomains":false,"allowWebsocketUpgrade":true,"blockExploits":false,"cachingEnabled":false,"accessListId":null,"advancedConfig":"","enabled":true,"locations":[],"healthCheck":true,"healthCheckPath":"/"}' > "$W/host.json" || cat "$W/host.json"
STARTED=$SECONDS
until bun "$HELPER" messages "$W/out" | grep -q "missing"; do if (( SECONDS - STARTED > 240 )); then echo "FAIL no outage message"; FAILED=1; break; fi; sleep 2; done
sleep 2; bun "$HELPER" messages "$W/out"
exit "$FAILED"
